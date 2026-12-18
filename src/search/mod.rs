pub mod arms;
pub mod ast;
pub mod expand;
pub mod feeds;
pub mod gatekeeper;
pub mod providers;
pub mod surfaces;
pub mod url_norm;

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use reqwest::Client;
use tokio::sync::mpsc;
use tokio::task::JoinSet;

use crate::cache::TtlLruCache;
use crate::compress::bpe::BpeCounter;
use crate::compress::stream_batch::StreamingBatchCompressor;
use crate::config::{
    BATCH_DEADLINE_SECS, COMPRESS_BUDGET_MS, ENGINE_NAME, ENGINE_VERSION,
    LIVE_SEARCH_CACHE_TTL_SECS, MAX_URLS_PER_REQUEST, SEARCH_CACHE_TTL_SECS,
};
use crate::extract::extract_one_url_with_options;
use crate::types::ExtractionOptions;
use crate::index::LocalSearchIndex;
use crate::metrics::MetricsRegistry;
use crate::net::robots::HostPolicyManager;
use crate::cpesc::{compute_rm3_expansion, run_cpesc};
use crate::rank::{rank_and_filter_zfp_rne_with_context, CandidateForRanking};
use crate::search::arms::synthesize_orthogonal_arms;
use crate::search::ast::QueryAst;
use crate::search::expand::expand_query_deterministic;
use crate::search::feeds::poll_sitemap_or_feed;
use crate::search::gatekeeper::{apply_pre_crawl_gatekeeper, DiscoveryCandidate};
use crate::search::surfaces::{
    build_surface_tasks, discover_common_crawl_dynamic, fetch_and_parse_surface,
    fetch_with_ewma_hedge, SurfaceTask,
};
use crate::supervisor::Supervisor;
use crate::types::{
    ExtractedPage, PipelineTelemetry, SearchAndExtractRequest, SearchPipelineResponse, StreamEvent,
};

pub struct EngineState {
    pub client: Client,
    pub supervisor: Arc<Supervisor>,
    pub search_cache: TtlLruCache<SearchPipelineResponse>,
    pub page_cache: TtlLruCache<ExtractedPage>,
    pub collinfo_cache: TtlLruCache<String>,
    pub feed_cache: TtlLruCache<(Option<String>, Option<String>, Vec<DiscoveryCandidate>)>,
    pub local_index: LocalSearchIndex,
    pub host_policy: HostPolicyManager,
    pub metrics: MetricsRegistry,
    pub crawl_jobs: crate::crawl::CrawlJobStore,
    pub auth_store: crate::security::AuthAndAnalyticsStore,
    pub allow_loopback_for_test: bool,
}

impl EngineState {
    pub fn production() -> Arc<Self> {
        let db_path = std::env::var("ARIX_DB_PATH").unwrap_or_else(|_| "arix_index.db".to_string());
        let db_opt = if db_path == ":memory:" { None } else { Some(std::path::Path::new(&db_path)) };
        let local_index = if db_path == ":memory:" {
            LocalSearchIndex::open_in_memory().expect("in-memory SQLite index")
        } else {
            LocalSearchIndex::open_file(&db_path)
                .unwrap_or_else(|_| LocalSearchIndex::open_in_memory().expect("fallback SQLite"))
        };
        let crawl_jobs = crate::crawl::CrawlJobStore::open(db_opt)
            .unwrap_or_else(|_| crate::crawl::CrawlJobStore::open(None).expect("fallback crawl store"));
        crawl_jobs.reclaim_expired_leases();
        let auth_store = db_opt
            .and_then(|p| crate::security::AuthAndAnalyticsStore::open(p).ok())
            .unwrap_or_else(|| crate::security::AuthAndAnalyticsStore::open_in_memory().expect("fallback auth store"));
        Arc::new(Self {
            client: crate::net::global_client().clone(),
            supervisor: Supervisor::with_db(db_opt),
            search_cache: TtlLruCache::new(crate::config::SEARCH_CACHE_MAX_ENTRIES),
            page_cache: TtlLruCache::new(crate::config::PAGE_CACHE_MAX_ENTRIES),
            collinfo_cache: TtlLruCache::new(16),
            feed_cache: TtlLruCache::new(128),
            local_index,
            host_policy: HostPolicyManager::new(),
            metrics: MetricsRegistry::new(),
            crawl_jobs,
            auth_store,
            allow_loopback_for_test: false,
        })
    }

    pub fn for_testing() -> Arc<Self> {
        let client = crate::net::build_pooled_client(
            crate::net::SafeDnsResolver::for_testing(),
            crate::config::PAGE_FETCH_TIMEOUT,
        )
        .expect("test client");
        Arc::new(Self {
            client,
            supervisor: Supervisor::new(),
            search_cache: TtlLruCache::new(64),
            page_cache: TtlLruCache::new(64),
            collinfo_cache: TtlLruCache::new(8),
            feed_cache: TtlLruCache::new(32),
            local_index: LocalSearchIndex::open_in_memory().expect("test SQLite index"),
            host_policy: HostPolicyManager::new(),
            metrics: MetricsRegistry::new(),
            crawl_jobs: crate::crawl::CrawlJobStore::open(None).expect("test crawl store"),
            auth_store: crate::security::AuthAndAnalyticsStore::open_in_memory().expect("test auth store"),
            allow_loopback_for_test: true,
        })
    }
}

/// Runs the complete unified Arix v4 Zero-AI pipeline with:
/// - Sub-50ms SQLite FTS5 local index pre-seeding
/// - Multi-surface keyless discovery + SearXNG + Common Crawl + direct sitemap/RSS feeds
/// - Zero-key deterministic query expansion when primary arms yield `< 20` qualified URLs
/// - Concurrent SS-DPE extraction + SQLite indexing + PageDiff + citation anchors
/// - ZFP-RNE ranking with persistent Global IDF, phrase-order, authority/freshness, and `debug: true` trace
/// - Streaming incremental DB-TLGC batch compression with BLAKE3-256 verification
pub async fn run_search_and_extract_pipeline(
    state: &Arc<EngineState>,
    req: &SearchAndExtractRequest,
    stream_tx: Option<mpsc::Sender<StreamEvent>>,
) -> SearchPipelineResponse {
    state.metrics.total_requests.fetch_add(1, Ordering::Relaxed);
    let total_start = Instant::now();
    let deep = req.deep || req.mode.eq_ignore_ascii_case("deep");
    let cap = if deep {
        MAX_URLS_PER_REQUEST
    } else {
        crate::config::DEFAULT_MAX_URLS_CAP
    };
    let count = req.count.clamp(1, cap);
    let should_extract = req.extract_pages.unwrap_or(true);

    let cache_key = format!(
        "{}|{}|{}|{}|{}|{:?}|{}|{}|{}|{}|{}|{:?}|{:?}",
        req.query.trim().to_ascii_lowercase(),
        count,
        deep,
        req.mode.to_ascii_lowercase(),
        req.content_type.to_ascii_lowercase(),
        req.region,
        req.compress,
        req.include_common_crawl,
        should_extract,
        req.debug,
        req.use_local_index,
        req.max_text,
        req.seed_feeds
    );
    let cache_key = format!("{}|{}|{:?}|{:?}|{:?}", cache_key, req.redact_pii, req.domain_allowlist, req.domain_denylist, req.rerank);

    let swr_hit = match state.search_cache.get_swr(&cache_key, Duration::from_secs(300)) {
        crate::cache::SwrLookup::Fresh(v) => Some((v, false)),
        crate::cache::SwrLookup::Stale(v) => Some((v, true)),
        crate::cache::SwrLookup::Miss => None,
    };
    if let Some((mut cached, is_stale)) = swr_hit {
        if is_stale {
            cached.warnings.push("stale_while_revalidate_hit".into());
        }
        cached.telemetry.cache_hit = true;
        cached.telemetry.total_ms = total_start.elapsed().as_millis();
        if let Some(ref tx) = stream_tx {
            let _ = tx
                .send(StreamEvent::Plan {
                    query: cached.query.clone(),
                    intent: cached.intent.clone(),
                    query_arms: cached.query_arms.clone(),
                })
                .await;
            let _ = tx
                .send(StreamEvent::Discovery {
                    raw_candidates: cached.telemetry.raw_candidates,
                    pre_crawl_dropped: cached.telemetry.pre_crawl_dropped,
                    qualified_urls: cached.telemetry.qualified_urls,
                    search_ms: cached.telemetry.search_ms,
                })
                .await;
            for src in &cached.results {
                let _ = tx.send(StreamEvent::Source { source: src.clone() }).await;
            }
            let _ = tx
                .send(StreamEvent::Complete {
                    ok: cached.ok,
                    telemetry: cached.telemetry.clone(),
                    rejected_noise: cached.rejected_noise,
                    collapsed_duplicates: cached.collapsed_duplicates,
                    failed_extractions: cached.failed_extractions,
                    batch_compression: cached.batch_compression.clone(),
                    batch_compressed_payload: cached.batch_compressed_payload.clone(),
                    debug_trace: cached.debug_trace.clone(),
                    cpesc_summary: cached.cpesc_summary.clone(),
                    zfba_lhc_summary: cached.zfba_lhc_summary.clone(),
                    warnings: cached.warnings.clone(),
                })
                .await;
        }
        return cached;
    }

    let ast = QueryAst::parse(
        &req.query,
        &req.mode,
        &req.content_type,
        req.region.as_deref(),
    );
    let arms = synthesize_orthogonal_arms(&ast);
    let mut arm_strings: Vec<String> = arms.iter().map(|a| a.query.clone()).collect();

    if let Some(ref tx) = stream_tx {
        let _ = tx
            .send(StreamEvent::Plan {
                query: req.query.clone(),
                intent: ast.intent.clone(),
                query_arms: arm_strings.clone(),
            })
            .await;
    }

    let t_search = Instant::now();
    let mut raw_candidates = Vec::new();
    let mut local_index_hits = 0usize;

    // 0. Sub-50ms Persistent SQLite FTS5 Local Search Index lookup
    if req.use_local_index {
        let idx_cl = state.local_index.clone();
        let q_cl = req.query.clone();
        let lim = count.min(30);
        let local_hits = tokio::task::spawn_blocking(move || idx_cl.search_fts(&q_cl, lim))
            .await
            .unwrap_or_default();
        local_index_hits = local_hits.len();
        if local_index_hits > 0 {
            state
                .metrics
                .local_index_hits
                .fetch_add(local_index_hits as u64, Ordering::Relaxed);
        }
        for hit in local_hits {
            raw_candidates.push(DiscoveryCandidate {
                url: hit.url,
                title: hit.title,
                snippet: hit.snippet,
                providers: vec!["local-fts5".to_string()],
                published_at: hit.published_at,
                pre_crawl_score: 0.0,
            });
        }
    }

    // 0b. Optional pluggable API search providers (BRAVE_SEARCH_API_KEY / SERPER_API_KEY / EXA_API_KEY)
    {
        let opt_cands = crate::search::providers::fetch_optional_api_providers(
            &state.client,
            &state.supervisor,
            &ast,
            count,
        )
        .await;
        raw_candidates.extend(opt_cands);
    }

    // 1. Multi-Surface Parallel Discovery with cross-provider EWMA Hedging
    let tasks = build_surface_tasks(&ast, &arms, deep);
    let mut join_set: JoinSet<Vec<DiscoveryCandidate>> = JoinSet::new();

    let brave_backup: Option<SurfaceTask> = tasks
        .iter()
        .find(|t| t.provider == "brave")
        .cloned();

    let mut iter = tasks.into_iter();
    if let Some(first) = iter.next() {
        let client = state.client.clone();
        let sup = Arc::clone(&state.supervisor);
        if let Some(backup) = brave_backup {
            join_set
                .spawn(async move { fetch_with_ewma_hedge(&client, &sup, first, backup).await });
        } else {
            join_set.spawn(async move { fetch_and_parse_surface(&client, &sup, &first).await });
        }
    }
    for task in iter {
        let st = Arc::clone(state);
        join_set.spawn(async move {
            crate::search::surfaces::fetch_and_parse_surface_with_metrics(
                &st.client,
                &st.supervisor,
                Some(&st.metrics),
                &task,
            )
            .await
        });
    }

    if req.include_common_crawl {
        let client = state.client.clone();
        let sup = Arc::clone(&state.supervisor);
        let ast_clone = ast.clone();
        let state_clone = Arc::clone(state);
        join_set.spawn(async move {
            discover_common_crawl_dynamic(&client, &sup, &state_clone.collinfo_cache, &ast_clone)
                .await
        });
    }

    // Optional direct sitemap.xml / RSS / Atom seed feeds with ETag / Last-Modified conditional caching
    for feed_url in req.seed_feeds.iter().take(6).cloned() {
        let st = Arc::clone(state);
        join_set.spawn(async move {
            let cached = st.feed_cache.get(&feed_url);
            let prev_etag = cached.as_ref().and_then(|(e, _, _)| e.clone());
            let prev_lm = cached.as_ref().and_then(|(_, l, _)| l.clone());
            let polled = poll_sitemap_or_feed(
                &st.client,
                &feed_url,
                prev_etag.as_deref(),
                prev_lm.as_deref(),
                20,
                st.allow_loopback_for_test,
            )
            .await;
            if polled.not_modified {
                return cached.map(|(_, _, u)| u).unwrap_or_default();
            }
            if !polled.urls.is_empty() {
                st.feed_cache.insert(
                    feed_url,
                    (polled.etag, polled.last_modified, polled.urls.clone()),
                    Duration::from_secs(600),
                );
            }
            polled.urls
        });
    }

    while let Some(res) = join_set.join_next().await {
        if let Ok(mut batch) = res {
            raw_candidates.append(&mut batch);
        }
    }

    // Stage 2: HP-MSPG Hard Pre-Crawl Gatekeeper
    let t_gate = Instant::now();
    let mut gate = apply_pre_crawl_gatekeeper(&ast, raw_candidates.clone(), count, state.allow_loopback_for_test);

    // Zero-Key Deterministic Query Expansion when primary arms yield < 20 qualified URLs
    let mut query_expanded = false;
    let mut expanded_terms: Vec<String> = Vec::new();
    if gate.qualified.len() < 20.min(count) {
        let (extra_arms, exp_terms) = expand_query_deterministic(&ast);
        if !extra_arms.is_empty() {
            query_expanded = true;
            expanded_terms = exp_terms;
            let mut exp_set: JoinSet<Vec<DiscoveryCandidate>> = JoinSet::new();
            for q_arm in extra_arms {
                arm_strings.push(q_arm.clone());
                let client = state.client.clone();
                let sup = Arc::clone(&state.supervisor);
                let encoded: String = percent_encoding::utf8_percent_encode(
                    &q_arm,
                    percent_encoding::NON_ALPHANUMERIC,
                )
                .to_string();
                let task = SurfaceTask {
                    provider: "bing-rss",
                    url: format!("https://www.bing.com/search?format=rss&q={encoded}"),
                };
                exp_set.spawn(async move { fetch_and_parse_surface(&client, &sup, &task).await });
            }
            while let Some(res) = exp_set.join_next().await {
                if let Ok(mut batch) = res {
                    raw_candidates.append(&mut batch);
                }
            }
            gate = apply_pre_crawl_gatekeeper(&ast, raw_candidates, count, state.allow_loopback_for_test);
        }
    }

    let search_ms = t_search.elapsed().as_millis();
    let gatekeeper_ms = t_gate.elapsed().as_millis();
    state.metrics.record_search_ms(search_ms);
    state.metrics.record_gatekeeper_ms(gatekeeper_ms);

    if let Some(ref tx) = stream_tx {
        let _ = tx
            .send(StreamEvent::Discovery {
                raw_candidates: gate.raw_total,
                pre_crawl_dropped: gate.dropped,
                qualified_urls: gate.qualified.len(),
                search_ms,
            })
            .await;
    }

    // Stage 3: SS-DPE Concurrent Extraction under DF-SHS AIMD + JoinSet + Batch Deadline
    let t_extract = Instant::now();
    let mut for_ranking: Vec<CandidateForRanking> = Vec::with_capacity(gate.qualified.len());
    let mut failed_extractions = 0usize;
    let mut rate_limit_or_timeout_hits = 0usize;

    if should_extract && !gate.qualified.is_empty() {
        let mut extract_set: JoinSet<(DiscoveryCandidate, ExtractedPage)> = JoinSet::new();
        for cand in gate.qualified.iter().cloned() {
            let state_c = Arc::clone(state);
            let max_text = req.max_text;
            let ext_opts = ExtractionOptions { redact_pii: req.redact_pii, domain_allowlist: req.domain_allowlist.clone(), domain_denylist: req.domain_denylist.clone(), ..Default::default() };
            let compress = req.compress;
            extract_set.spawn(async move {
                let _permit = state_c.supervisor.aimd.acquire().await;
                let page = extract_one_url_with_options(&state_c.client, &state_c.supervisor, &state_c.page_cache, Some(&state_c.local_index), Some(&state_c.host_policy), Some(&state_c.metrics), &cand.url, max_text, compress, state_c.allow_loopback_for_test, &ext_opts)
                .await;
                (cand, page)
            });
        }

        let batch_deadline = tokio::time::Instant::now() + Duration::from_secs(BATCH_DEADLINE_SECS);
        loop {
            match tokio::time::timeout_at(batch_deadline, extract_set.join_next()).await {
                Ok(Some(Ok((cand, mut page)))) => {
                    if page.ok && page.word_count > 0 && page.method != "failed" {
                        if page.metadata.published_at.is_none() && cand.published_at.is_some() {
                            page.metadata.published_at = cand.published_at.clone();
                        }
                        for_ranking.push(CandidateForRanking {
                            url: cand.url,
                            snippet: cand.snippet,
                            providers: cand.providers,
                            pre_crawl_score: cand.pre_crawl_score,
                            page,
                        });
                    } else {
                        failed_extractions += 1;
                        if let Some(ref err) = page.error {
                            if err.retryable {
                                rate_limit_or_timeout_hits += 1;
                            }
                        }
                    }
                }
                Ok(Some(Err(_))) => {
                    failed_extractions += 1;
                }
                Ok(None) => break,
                Err(_) => {
                    let timed_out = extract_set.len();
                    extract_set.abort_all();
                    failed_extractions += timed_out;
                    rate_limit_or_timeout_hits += timed_out.max(1);
                    break;
                }
            }
        }
    } else if !should_extract {
        for cand in gate.qualified.iter().cloned() {
            let text = format!("{} — {}", cand.title, cand.snippet);
            let wc = text.split_whitespace().count();
            let cc = text.chars().count();
            for_ranking.push(CandidateForRanking {
                url: cand.url.clone(),
                snippet: cand.snippet.clone(),
                providers: cand.providers.clone(),
                pre_crawl_score: cand.pre_crawl_score,
                page: ExtractedPage {
                    ok: true,
                    url: cand.url.clone(),
                    final_url: Some(cand.url),
                    title: Some(cand.title),
                    description: Some(cand.snippet),
                    language: Some("en".into()),
                    content_type: Some("text/plain".into()),
                    text: Some(text),
                    compressed_text: None,
                    compression: None,
                    word_count: wc,
                    character_count: cc,
                    source_bytes: cc,
                    quality: 75,
                    method: "discovery_metadata_only".into(),
                    latency_ms: 0,
                    stages: Default::default(),
                    metadata: crate::types::StructuredMetadata {
                        published_at: cand.published_at,
                        ..Default::default()
                    },
                    etag: None,
                    last_modified: None,
                    citation_spans: Vec::new(),
                    page_diff: None,
                    structured_data: None,
                    fetch_tier: None,
                    pii_redactions: 0,
                    prompt_injections_stripped: 0,
                    warnings: vec!["extract_pages_false".into()],
                    error: None,
                },
            });
        }
    }
    let extract_ms = t_extract.elapsed().as_millis();

    let (extracted_ok, snippet_fallbacks) = if should_extract {
        (for_ranking.len(), 0)
    } else {
        (0, for_ranking.len())
    };
    let total_attempted = extracted_ok + failed_extractions;
    if should_extract && total_attempted > 0 {
        let err_rate = rate_limit_or_timeout_hits as f64 / total_attempted as f64;
        if err_rate > 0.12 {
            state.supervisor.aimd.record_congestion_spike();
        } else if rate_limit_or_timeout_hits == 0 {
            state.supervisor.aimd.record_clean_batch();
        }
    }

    // Stage 4: Algorithm 2 (ZFP-RNE) with Persistent Global IDF + Phrase-Order + Authority/Freshness + Debug Trace
    let t_rank = Instant::now();
    let global_idf = {
        let idx_cl = state.local_index.clone();
        let terms_cl = ast.core_terms.clone();
        tokio::task::spawn_blocking(move || idx_cl.global_idf_stats(&terms_cl))
            .await
            .unwrap_or_else(|_| (0, std::collections::HashMap::new()))
    };
    let mut ranked_out = rank_and_filter_zfp_rne_with_context(
        &ast,
        for_ranking,
        count,
        Some(global_idf.clone()),
        req.debug,
        query_expanded,
        expanded_terms,
    );

    // Stage 4.5: Algorithm 6 (CP-ESC) — strictly additive post-retrieval verification,
    // conditional RM3-Anchored Pass-2 (when |D_k*| >= 3, D_JS <= 0.45, and results < count),
    // OrigSource-Flow provenance DAG + Canonical ID Resolver, KF-Consensus, and Exactness Certificate.
    let rm3_plan = compute_rm3_expansion(&ast, &ranked_out.ranked);
    let mut pass2_used = false;
    if should_extract
        && rm3_plan.triggered
        && ranked_out.ranked.len() < count
        && ast.site_constraints.is_empty()
        && ast.filetype_constraint.is_none()
    {
        if let Some(ref p2_query) = rm3_plan.pass2_query {
            let encoded: String = percent_encoding::utf8_percent_encode(
                p2_query,
                percent_encoding::NON_ALPHANUMERIC,
            )
            .to_string();
            let p2_task = SurfaceTask {
                provider: "bing-rss",
                url: format!("https://www.bing.com/search?format=rss&q={encoded}"),
            };
            let p2_raw = fetch_and_parse_surface(&state.client, &state.supervisor, &p2_task).await;
            let existing_urls: std::collections::HashSet<String> = ranked_out
                .ranked
                .iter()
                .map(|r| r.final_url.clone())
                .collect();
            let p2_needed = count.saturating_sub(ranked_out.ranked.len()).min(6);
            let p2_gate = apply_pre_crawl_gatekeeper(
                &ast,
                p2_raw,
                p2_needed,
                state.allow_loopback_for_test,
            );
            let p2_new: Vec<DiscoveryCandidate> = p2_gate
                .qualified
                .into_iter()
                .filter(|c| !existing_urls.contains(&c.url))
                .take(p2_needed)
                .collect();
            if !p2_new.is_empty() {
                let mut p2_set: JoinSet<(DiscoveryCandidate, ExtractedPage)> = JoinSet::new();
                for cand in p2_new {
                    let state_c = Arc::clone(state);
                    let max_text = req.max_text;
            let ext_opts = ExtractionOptions { redact_pii: req.redact_pii, domain_allowlist: req.domain_allowlist.clone(), domain_denylist: req.domain_denylist.clone(), ..Default::default() };
                    let compress = req.compress;
                    p2_set.spawn(async move {
                        let _permit = state_c.supervisor.aimd.acquire().await;
                        let page = extract_one_url_with_options(&state_c.client, &state_c.supervisor, &state_c.page_cache, Some(&state_c.local_index), Some(&state_c.host_policy), Some(&state_c.metrics), &cand.url, max_text, compress, state_c.allow_loopback_for_test, &ext_opts)
                        .await;
                        (cand, page)
                    });
                }
                let mut p2_for_rank = Vec::new();
                let p2_deadline = tokio::time::Instant::now() + Duration::from_secs(6);
                loop {
                    match tokio::time::timeout_at(p2_deadline, p2_set.join_next()).await {
                        Ok(Some(Ok((cand, mut page)))) => {
                            if page.ok && page.word_count > 0 && page.method != "failed" {
                                if page.metadata.published_at.is_none()
                                    && cand.published_at.is_some()
                                {
                                    page.metadata.published_at = cand.published_at.clone();
                                }
                                p2_for_rank.push(CandidateForRanking {
                                    url: cand.url,
                                    snippet: cand.snippet,
                                    providers: cand.providers,
                                    pre_crawl_score: cand.pre_crawl_score,
                                    page,
                                });
                            }
                        }
                        Ok(Some(Err(_))) => {}
                        Ok(None) | Err(_) => {
                            p2_set.abort_all();
                            break;
                        }
                    }
                }
                if !p2_for_rank.is_empty() {
                    let p2_ranked = rank_and_filter_zfp_rne_with_context(
                        &ast,
                        p2_for_rank,
                        p2_needed,
                        Some(global_idf.clone()),
                        false,
                        false,
                        Vec::new(),
                    );
                    let mut seen_urls = existing_urls;
                    for r in &ranked_out.ranked {
                        seen_urls.insert(r.url.clone());
                    }
                    let mut dom_counts: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
                    for r in &ranked_out.ranked {
                        *dom_counts.entry(r.domain.clone()).or_insert(0) += 1;
                    }
                    let explicit_wiki = ast.site_constraints.iter().any(|s| s.contains("wikipedia.org"));
                    for extra in p2_ranked.ranked {
                        if ranked_out.ranked.len() >= count {
                            break;
                        }
                        let extra_sh = u64::from_str_radix(&extra.simhash, 16).unwrap_or(0);
                        let is_near_dup = extra_sh != 0 && ranked_out.ranked.iter().any(|r| {
                            let sh = u64::from_str_radix(&r.simhash, 16).unwrap_or(0);
                            sh != 0 && crate::rank::hamming_distance(sh, extra_sh) <= 3
                        });
                        if is_near_dup {
                            continue;
                        }
                        let dcnt = *dom_counts.get(&extra.domain).unwrap_or(&0);
                        if !explicit_wiki && extra.domain.ends_with("wikipedia.org") && dcnt >= 2 {
                            continue;
                        }
                        if ast.site_constraints.is_empty() && dcnt >= 3 {
                            continue;
                        }
                        if seen_urls.insert(extra.final_url.clone()) && seen_urls.insert(extra.url.clone()) {
                            *dom_counts.entry(extra.domain.clone()).or_insert(0) += 1;
                            ranked_out.ranked.push(extra);
                            pass2_used = true;
                        }
                    }
                }
            }
        }
    }

    let cpesc_out = run_cpesc(&ast, ranked_out.ranked, Some(&rm3_plan), pass2_used, req.debug);
    ranked_out.ranked = cpesc_out.results;
    let cpesc_summary = Some(cpesc_out.summary);

    let rank_ms = t_rank.elapsed().as_millis();
    state.metrics.record_rank_ms(rank_ms);

    // Stage 5: Streaming Incremental DB-TLGC Batch Compression
    let run_stage2_rerank = req.rerank.unwrap_or(cfg!(feature = "rerank"));
    if run_stage2_rerank && ranked_out.ranked.len() > 1 {
        crate::rank::rerank::apply_hybrid_rerank(
            &req.query,
            &mut ranked_out.ranked,
            crate::rank::rerank::RerankWeights::default(),
        );
    }

    let t_comp = Instant::now();
    let mut batch_compression = None;
    let mut batch_compressed_payload = None;
    let mut zfba_lhc_summary = None;

    if req.compress && !ranked_out.ranked.is_empty() {
        let doc_owned: Vec<String> = ranked_out
            .ranked
            .iter()
            .filter_map(|r| r.text.clone())
            .filter(|t| !t.is_empty())
            .collect();
        if !doc_owned.is_empty() {
            let budget = (COMPRESS_BUDGET_MS * 3).max(60);
            if let Ok(packed) = tokio::task::spawn_blocking(move || {
                let bpe = BpeCounter::cl100k();
                let mut stream_comp = StreamingBatchCompressor::new(bpe, budget);
                for doc in &doc_owned {
                    stream_comp.push_doc(doc);
                }
                stream_comp.finish(budget)
            })
            .await
            {
                state
                    .metrics
                    .record_compression_tier(&packed.info.tier, packed.info.saved_tokens);
                batch_compression = Some(packed.info);
                batch_compressed_payload = Some(packed.text);
            }
        }
        // Algorithm 7 (ZFBA-LHC) additive batch telemetry & lossless verification
        let zfba_docs: Vec<String> = ranked_out
            .ranked
            .iter()
            .filter_map(|r| r.text.clone())
            .filter(|t| !t.is_empty())
            .collect();
        if !zfba_docs.is_empty() {
            if let Ok(zfba_encoded) = tokio::task::spawn_blocking(move || {
                let bpe = BpeCounter::o200k();
                let limits = crate::zfba_lhc::LhcLimits::default();
                let refs: Vec<&str> = zfba_docs.iter().map(|s| s.as_str()).collect();
                crate::zfba_lhc::encode_batch_zfba_lhc(&refs, &bpe, &limits)
            })
            .await
            {
                let mut z_reports = Vec::with_capacity(zfba_encoded.len());
                let mut z_iter = zfba_encoded.into_iter();
                for src in &mut ranked_out.ranked {
                    if src.text.as_ref().is_some_and(|t| !t.is_empty()) {
                        if let Some(enc) = z_iter.next() {
                            z_reports.push(enc.report.clone());
                            src.zfba_lhc_report = Some(enc.report);
                        }
                    }
                }
                zfba_lhc_summary = crate::zfba_lhc::aggregate_zfba_reports(&z_reports);
            }
        }
        // Battery & bandwidth optimization: omit redundant raw `text` when `compressed_text` is present
        for src in &mut ranked_out.ranked {
            if src.compressed_text.is_some() {
                src.text = None;
            }
        }
    }
    let compress_ms = t_comp.elapsed().as_millis();
    if compress_ms > 0 {
        state.metrics.record_compress_ms(compress_ms);
    }

    // Stream ranked sources immediately as they complete
    if let Some(ref tx) = stream_tx {
        for src in &ranked_out.ranked {
            if tx.send(StreamEvent::Source { source: src.clone() }).await.is_err() {
                break;
            }
        }
    }

    let mut warnings = Vec::new();
    if ranked_out.ranked.is_empty() && gate.qualified.is_empty() {
        warnings.push("no_qualified_urls_discovered_from_search_surfaces".into());
    }
    if query_expanded {
        warnings.push("deterministic_query_expansion_applied".into());
    }

    let telemetry = PipelineTelemetry {
        search_ms,
        gatekeeper_ms,
        extract_ms,
        rank_ms,
        compress_ms,
        total_ms: total_start.elapsed().as_millis(),
        raw_candidates: gate.raw_total,
        pre_crawl_dropped: gate.dropped,
        qualified_urls: gate.qualified.len(),
        extracted_ok,
        extracted_failed: failed_extractions,
        aimd_permits: state.supervisor.aimd.current_ceiling(),
        cache_hit: false,
        local_index_hits,
        snippet_fallbacks,
        runtime: "rust-native".to_string(),
    };

    if let Some(ref tx) = stream_tx {
        let _ = tx
            .send(StreamEvent::Complete {
                ok: !ranked_out.ranked.is_empty() || failed_extractions == 0,
                telemetry: telemetry.clone(),
                rejected_noise: ranked_out.rejected_noise,
                collapsed_duplicates: ranked_out.collapsed_duplicates,
                failed_extractions,
                batch_compression: batch_compression.clone(),
                batch_compressed_payload: batch_compressed_payload.clone(),
                debug_trace: ranked_out.debug_trace.clone(),
                cpesc_summary: cpesc_summary.clone(),
                zfba_lhc_summary: zfba_lhc_summary.clone(),
                warnings: warnings.clone(),
            })
            .await;
    }



    let response = SearchPipelineResponse {
        ok: !ranked_out.ranked.is_empty() || failed_extractions == 0,
        engine: format!("{ENGINE_NAME} v{ENGINE_VERSION} (Zero-AI)"),
        query: req.query.clone(),
        intent: ast.intent.clone(),
        query_arms: arm_strings,
        telemetry,
        results: ranked_out.ranked,
        rejected_noise: ranked_out.rejected_noise,
        collapsed_duplicates: ranked_out.collapsed_duplicates,
        failed_extractions,
        batch_compression,
        batch_compressed_payload,
        debug_trace: ranked_out.debug_trace,
        cpesc_summary,
        zfba_lhc_summary,
        warnings,
    };

    let ttl = if ast.intent.news >= 0.25 || !ast.temporal_tokens.is_empty() {
        Duration::from_secs(LIVE_SEARCH_CACHE_TTL_SECS)
    } else {
        Duration::from_secs(SEARCH_CACHE_TTL_SECS)
    };
    let intent_ttl = crate::cache::intent_ttl_for(&ast.intent);
    let effective_ttl = if ast.intent.news >= 0.25 || !ast.temporal_tokens.is_empty() || req.mode.eq_ignore_ascii_case("live") {
        Duration::from_secs(LIVE_SEARCH_CACHE_TTL_SECS)
    } else {
        intent_ttl.max(ttl)
    };
    if !response.results.is_empty() {
        state.search_cache.insert(cache_key, response.clone(), effective_ttl);
    }

    response
}
