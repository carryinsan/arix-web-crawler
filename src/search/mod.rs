pub mod arms;
pub mod ast;
pub mod gatekeeper;
pub mod surfaces;
pub mod url_norm;

use std::sync::Arc;
use std::time::{Duration, Instant};

use reqwest::Client;
use tokio::sync::mpsc;
use tokio::task::JoinSet;

use crate::cache::TtlLruCache;
use crate::compress::bpe::BpeCounter;
use crate::compress::compress_batch_poka_yoke;
use crate::config::{
    BATCH_DEADLINE_SECS, COMPRESS_BUDGET_MS, ENGINE_NAME, ENGINE_VERSION,
    LIVE_SEARCH_CACHE_TTL_SECS, MAX_URLS_PER_REQUEST, SEARCH_CACHE_TTL_SECS,
};
use crate::extract::extract_one_url;
use crate::rank::{rank_and_filter_zfp_rne, CandidateForRanking};
use crate::search::arms::synthesize_orthogonal_arms;
use crate::search::ast::QueryAst;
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
    pub allow_loopback_for_test: bool,
}

impl EngineState {
    pub fn production() -> Arc<Self> {
        Arc::new(Self {
            client: crate::net::global_client().clone(),
            supervisor: Supervisor::new(),
            search_cache: TtlLruCache::new(crate::config::SEARCH_CACHE_MAX_ENTRIES),
            page_cache: TtlLruCache::new(crate::config::PAGE_CACHE_MAX_ENTRIES),
            collinfo_cache: TtlLruCache::new(16),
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
            allow_loopback_for_test: true,
        })
    }
}

/// Runs the complete unified Arix v4 Zero-AI pipeline, emitting incremental `StreamEvent`s
/// when `stream_tx` is provided (true real-time NDJSON streaming without buffering).
pub async fn run_search_and_extract_pipeline(
    state: &Arc<EngineState>,
    req: &SearchAndExtractRequest,
    stream_tx: Option<mpsc::Sender<StreamEvent>>,
) -> SearchPipelineResponse {
    let total_start = Instant::now();
    let count = req.count.clamp(1, MAX_URLS_PER_REQUEST);
    let deep = req.mode.eq_ignore_ascii_case("deep") || count > 40;
    let should_extract = req.extract_pages.unwrap_or(true);

    let cache_key = format!(
        "{}|{}|{}|{}|{:?}|{}|{}|{}",
        req.query.trim().to_ascii_lowercase(),
        count,
        req.mode.to_ascii_lowercase(),
        req.content_type.to_ascii_lowercase(),
        req.region,
        req.compress,
        req.include_common_crawl,
        should_extract
    );

    if let Some(mut cached) = state.search_cache.get(&cache_key) {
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
    let arm_strings: Vec<String> = arms.iter().map(|a| a.query.clone()).collect();

    if let Some(ref tx) = stream_tx {
        let _ = tx
            .send(StreamEvent::Plan {
                query: req.query.clone(),
                intent: ast.intent.clone(),
                query_arms: arm_strings.clone(),
            })
            .await;
    }

    let tasks = build_surface_tasks(&ast, &arms, deep);

    // Stage 1: Multi-Surface Parallel Discovery with cross-provider EWMA Hedging
    // Clones a Brave backup task for the primary Bing task without dropping Bing page 1!
    let t_search = Instant::now();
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
        let client = state.client.clone();
        let sup = Arc::clone(&state.supervisor);
        join_set.spawn(async move { fetch_and_parse_surface(&client, &sup, &task).await });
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

    let mut raw_candidates = Vec::new();
    while let Some(res) = join_set.join_next().await {
        if let Ok(mut batch) = res {
            raw_candidates.append(&mut batch);
        }
    }
    let search_ms = t_search.elapsed().as_millis();

    // Stage 2: HP-MSPG Hard Pre-Crawl Gatekeeper (strict <= 180 cap, <= 4 per domain)
    let t_gate = Instant::now();
    let gate = apply_pre_crawl_gatekeeper(&ast, raw_candidates, count, state.allow_loopback_for_test);
    let gatekeeper_ms = t_gate.elapsed().as_millis();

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
            let compress = req.compress;
            extract_set.spawn(async move {
                let _permit = state_c.supervisor.aimd.acquire().await;
                let page = extract_one_url(
                    &state_c.client,
                    &state_c.supervisor,
                    &state_c.page_cache,
                    &cand.url,
                    max_text,
                    compress,
                    state_c.allow_loopback_for_test,
                )
                .await;
                (cand, page)
            });
        }

        let batch_deadline = tokio::time::Instant::now() + Duration::from_secs(BATCH_DEADLINE_SECS);
        loop {
            match tokio::time::timeout_at(batch_deadline, extract_set.join_next()).await {
                Ok(Some(Ok((cand, page)))) => {
                    if page.ok {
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
                            if err.code == "PAGE_TIMEOUT" || err.message.contains("429") {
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
                    extract_set.abort_all();
                    break;
                }
            }
        }

        let total_attempted = for_ranking.len() + failed_extractions;
        if total_attempted > 0
            && (rate_limit_or_timeout_hits as f64 / total_attempted as f64) > 0.25
        {
            state.supervisor.aimd.record_congestion_spike();
        } else if !for_ranking.is_empty() {
            state.supervisor.aimd.record_clean_batch();
        }
    } else {
        for cand in &gate.qualified {
            let synthetic = ExtractedPage {
                ok: true,
                url: cand.url.clone(),
                final_url: Some(cand.url.clone()),
                title: Some(cand.title.clone()),
                description: Some(cand.snippet.clone()),
                language: None,
                content_type: Some("text/metadata".into()),
                text: Some(format!("{}\n{}", cand.title, cand.snippet)),
                compressed_text: None,
                compression: None,
                word_count: cand.snippet.split_whitespace().count()
                    + cand.title.split_whitespace().count(),
                character_count: cand.snippet.len() + cand.title.len(),
                source_bytes: 0,
                quality: 60,
                method: "metadata-only".into(),
                latency_ms: 0,
                stages: Default::default(),
                metadata: Default::default(),
                etag: None,
                warnings: Vec::new(),
                error: None,
            };
            for_ranking.push(CandidateForRanking {
                url: cand.url.clone(),
                snippet: cand.snippet.clone(),
                providers: cand.providers.clone(),
                pre_crawl_score: cand.pre_crawl_score,
                page: synthetic,
            });
        }
    }
    let extract_ms = t_extract.elapsed().as_millis();
    let extracted_ok = for_ranking.len();

    // Stage 4: ZFP-RNE Zero-FP Residual Noise Eliminator & Greedy MMR Ranker
    let t_rank = Instant::now();
    let mut rank_out = rank_and_filter_zfp_rne(&ast, for_ranking, count);
    let rank_ms = t_rank.elapsed().as_millis();

    // Stage 5: Optional Batch-Level DB-TLGC Poka-Yoke Lossless Compression (in spawn_blocking)
    let t_comp = Instant::now();
    let (batch_compression, batch_compressed_payload) = if req.compress && !rank_out.ranked.is_empty()
    {
        let owned_docs: Vec<String> = rank_out
            .ranked
            .iter()
            .filter_map(|r| r.text.clone())
            .collect();
        if !owned_docs.is_empty() {
            let packed = tokio::task::spawn_blocking(move || {
                let slices: Vec<&str> = owned_docs.iter().map(String::as_str).collect();
                let bpe = BpeCounter::cl100k();
                compress_batch_poka_yoke(&slices, &bpe, COMPRESS_BUDGET_MS * 4)
            })
            .await
            .ok();
            // Eliminate triple-payload bandwidth amplification: omit raw `text` on each source
            // when `compressed_text` is already present!
            for src in &mut rank_out.ranked {
                if src.compressed_text.is_some() {
                    src.text = None;
                }
            }
            match packed {
                Some(p) => (Some(p.info), Some(p.text)),
                None => (None, None),
            }
        } else {
            (None, None)
        }
    } else {
        (None, None)
    };
    let compress_ms = t_comp.elapsed().as_millis();

    let mut warnings = Vec::new();
    if gate.qualified.is_empty() {
        warnings.push("no_candidates_passed_pre_crawl_gate".into());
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
    };

    if let Some(ref tx) = stream_tx {
        for src in &rank_out.ranked {
            if tx.send(StreamEvent::Source { source: src.clone() }).await.is_err() {
                break;
            }
        }
        let _ = tx
            .send(StreamEvent::Complete {
                ok: true,
                telemetry: telemetry.clone(),
                rejected_noise: rank_out.rejected_noise,
                collapsed_duplicates: rank_out.collapsed_duplicates,
                failed_extractions,
                batch_compression: batch_compression.clone(),
                batch_compressed_payload: batch_compressed_payload.clone(),
                warnings: warnings.clone(),
            })
            .await;
    }

    let response = SearchPipelineResponse {
        ok: true,
        engine: format!("{ENGINE_NAME} v{ENGINE_VERSION} (Zero-AI)"),
        query: req.query.clone(),
        intent: ast.intent.clone(),
        query_arms: arm_strings,
        telemetry,
        results: rank_out.ranked,
        rejected_noise: rank_out.rejected_noise,
        collapsed_duplicates: rank_out.collapsed_duplicates,
        failed_extractions,
        batch_compression,
        batch_compressed_payload,
        warnings,
    };

    let ttl = if ast.intent.news >= 0.25 {
        Duration::from_secs(LIVE_SEARCH_CACHE_TTL_SECS)
    } else {
        Duration::from_secs(SEARCH_CACHE_TTL_SECS)
    };
    state.search_cache.insert(cache_key, response.clone(), ttl);

    response
}
