use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::StreamExt;
use once_cell::sync::Lazy;
use regex::Regex;
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use reqwest::Client;
use scraper::{Html, Selector};

use crate::cache::TtlLruCache;
use crate::config::{
    COMMON_CRAWL_COLLINFO_TTL_SECS, MAX_SEARCH_BODY_BYTES, SEARCH_REQUEST_TIMEOUT,
};
use crate::net::fetch_with_safe_redirects;
use crate::search::arms::QueryArm;
use crate::search::ast::QueryAst;
use crate::search::gatekeeper::DiscoveryCandidate;
use crate::search::url_norm::unwrap_and_canonicalize;
use crate::supervisor::Supervisor;


static SEL_BING_LI: Lazy<Selector> = Lazy::new(|| Selector::parse("li.b_algo").unwrap());
static SEL_BING_A: Lazy<Selector> = Lazy::new(|| Selector::parse("h2 a[href], a[href]").unwrap());
static SEL_BING_P: Lazy<Selector> = Lazy::new(|| Selector::parse("p, .b_caption p").unwrap());
static SEL_A_HREF: Lazy<Selector> = Lazy::new(|| Selector::parse("a[href]").unwrap());
static SEL_DDG_RES: Lazy<Selector> = Lazy::new(|| Selector::parse(".result, .web-result").unwrap());
static SEL_DDG_A: Lazy<Selector> = Lazy::new(|| Selector::parse("a.result__a[href], a[href]").unwrap());
static SEL_DDG_SNIP: Lazy<Selector> = Lazy::new(|| Selector::parse(".result__snippet").unwrap());

static RE_RSS_ITEM: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?is)<item\b[^>]*>(.*?)</item>").unwrap());
static RE_ATOM_ENTRY: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?is)<entry\b[^>]*>(.*?)</entry>").unwrap());
static RE_XML_TITLE: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?is)<title[^>]*>(.*?)</title>").unwrap());
static RE_XML_LINK: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?is)<link[^>]*>(.*?)</link>").unwrap());
static RE_XML_DESC: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?is)<description[^>]*>(.*?)</description>").unwrap());
static RE_XML_PUBDATE: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?is)<pubDate[^>]*>(.*?)</pubDate>").unwrap());
static RE_XML_ID: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?is)<id[^>]*>(.*?)</id>").unwrap());
static RE_XML_SUM: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?is)<summary[^>]*>(.*?)</summary>").unwrap());
static RE_XML_PUB: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?is)<published[^>]*>(.*?)</published>").unwrap());
static RE_HTML_TAGS: Lazy<Regex> = Lazy::new(|| Regex::new(r"<[^>]+>").unwrap());

#[derive(Debug, Clone)]
pub struct SurfaceTask {
    pub provider: &'static str,
    pub url: String,
}

fn enc(s: &str) -> String {
    utf8_percent_encode(s, NON_ALPHANUMERIC).to_string()
}

/// Builds the parallel multi-surface discovery plan across:
/// - Bing HTML & Bing RSS
/// - Brave Search HTML
/// - DuckDuckGo HTML
/// - Google News RSS (when live/news intent is active)
/// - arXiv Atom API + Crossref API + OpenAlex API (when academic intent is active)
/// - GitHub / MDN docs surfaces (when docs/code intent is active)
/// One-way provider domain matching: returns true iff a provider serving `domain`
/// is equal to or a subdomain of at least one `site:` constraint.
/// Prevents `site:docs.github.com` from wastefully activating `github.com` repo search.
pub fn site_allows(ast: &QueryAst, domain: &str) -> bool {
    if ast.site_constraints.is_empty() {
        return true;
    }
    let d_low = domain.to_ascii_lowercase();
    let d = d_low.trim_end_matches('.').trim_start_matches("www.");
    ast.site_constraints.iter().any(|raw_s| {
        let s_low = raw_s.to_ascii_lowercase();
        let s = s_low.trim_end_matches('.').trim_start_matches("www.");
        d == s || d.ends_with(&format!(".{s}"))
    })
}

pub fn build_surface_tasks(ast: &QueryAst, arms: &[QueryArm], deep: bool) -> Vec<SurfaceTask> {
    let mut tasks = Vec::with_capacity(24);
    let primary = arms.first().map(|a| a.query.as_str()).unwrap_or(&ast.raw_query);

    let region_suffix = match ast.region_code.as_deref() {
        Some(cc) => format!("&cc={cc}"),
        None => String::new(),
    };
    let lang_suffix = match ast.language.as_deref() {
        Some(l) if l.len() >= 2 && l.len() <= 3 && l.chars().all(|c| c.is_ascii_lowercase()) => {
            format!("&setlang={l}")
        }
        _ => String::new(),
    };

    // Bing HTML (paginated for high recall up to 180 URLs)
    let bing_pages = if deep { 3 } else { 2 };
    for page in 0..bing_pages {
        tasks.push(SurfaceTask {
            provider: "bing",
            url: format!(
                "https://www.bing.com/search?q={}&count=20&first={}{}{}",
                enc(primary),
                page * 20 + 1,
                region_suffix,
                lang_suffix
            ),
        });
    }
    tasks.push(SurfaceTask {
        provider: "bing-rss",
        url: format!(
            "https://www.bing.com/search?format=rss&q={}{}{}",
            enc(primary),
            region_suffix,
            lang_suffix
        ),
    });

    // Brave & DuckDuckGo HTML across orthogonal query arms
    for (i, arm) in arms.iter().take(if deep { 4 } else { 3 }).enumerate() {
        tasks.push(SurfaceTask {
            provider: "brave",
            url: format!("https://search.brave.com/search?q={}&source=web", enc(&arm.query)),
        });
        if i < 2 {
            tasks.push(SurfaceTask {
                provider: "ddg",
                url: format!("https://html.duckduckgo.com/html/?q={}", enc(&arm.query)),
            });
        }
    }

    let has_filetype = ast.filetype_constraint.is_some();

    // Google News RSS (query-driven region & language)
    if (ast.intent.news >= 0.18 || !ast.temporal_tokens.is_empty()) && !has_filetype {
        let lang = ast.language.as_deref().unwrap_or("en");
        let news_geo = match ast.region_code.as_deref() {
            Some(cc) => {
                let up = cc.to_ascii_uppercase();
                format!("&hl={lang}-{up}&gl={up}&ceid={up}:{lang}")
            }
            None if ast.language.is_some() => format!("&hl={lang}"),
            None => String::new(),
        };
        let news_q = if ast.site_constraints.is_empty() {
            &ast.cleaned_query
        } else {
            primary
        };
        tasks.push(SurfaceTask {
            provider: "google-news",
            url: format!(
                "https://news.google.com/rss/search?q={}{}",
                enc(news_q),
                news_geo
            ),
        });
    }

    // Academic surfaces: arXiv Atom API + Crossref REST API + OpenAlex API
    if ast.intent.academic >= 0.20 || ast.intent.pdf >= 0.30 {
        let q = enc(&ast.cleaned_query);
        if site_allows(ast, "arxiv.org") {
            tasks.push(SurfaceTask {
                provider: "arxiv",
                url: format!(
                    "https://export.arxiv.org/api/query?search_query=all:{q}&start=0&max_results=20"
                ),
            });
        }
        if ast.site_constraints.is_empty() {
            tasks.push(SurfaceTask {
                provider: "crossref",
                url: format!("https://api.crossref.org/works?query={q}&rows=15"),
            });
            tasks.push(SurfaceTask {
                provider: "openalex",
                url: format!("https://api.openalex.org/works?search={q}&per-page=15"),
            });
        }
    }

    // Docs / Code surfaces: GitHub Repositories API + MDN Search API (skipped if site:/filetype: excludes them)
    if (ast.intent.docs_code >= 0.20 || (!ast.site_constraints.is_empty() && (site_allows(ast, "github.com") || site_allows(ast, "developer.mozilla.org")))) && !has_filetype {
        let q = enc(&ast.cleaned_query);
        if site_allows(ast, "github.com") {
            let gh_q = match ast.code_language.as_deref() {
                Some(cl) => enc(&format!("{} language:{cl}", ast.cleaned_query)),
                None => q.clone(),
            };
            tasks.push(SurfaceTask {
                provider: "github",
                url: format!(
                    "https://api.github.com/search/repositories?q={gh_q}&sort=stars&order=desc&per_page=15"
                ),
            });
        }
        if site_allows(ast, "developer.mozilla.org") {
            tasks.push(SurfaceTask {
                provider: "mdn",
                url: format!("https://developer.mozilla.org/api/v1/search?q={q}&size=10"),
            });
        }
    }

    // Optional Self-Hosted SearXNG Sidecar (SEARXNG_URL env var — zero API key, 70+ engines)
    if let Ok(searx_base) = std::env::var("SEARXNG_URL") {
        let base = searx_base.trim().trim_end_matches('/');
        if !base.is_empty() {
            let lang_param = ast
                .language
                .as_deref()
                .map(|l| format!("&language={l}"))
                .unwrap_or_default();
            tasks.push(SurfaceTask {
                provider: "searxng",
                url: format!("{base}/search?q={}&format=json{}", enc(primary), lang_param),
            });
        }
    }

    // Keyless Direct Public APIs: Language-aware Wikipedia (capped at 5 results) & Hacker News Algolia
    let q_clean = enc(&ast.cleaned_query);
    let site_wiki_lang = ast.site_constraints.iter().find_map(|s| {
        s.strip_suffix(".wikipedia.org")
            .filter(|p| (2..=3).contains(&p.len()) && p.chars().all(|c| c.is_ascii_lowercase()))
    });
    let wiki_lang = site_wiki_lang
        .or_else(|| {
            ast.language
                .as_deref()
                .filter(|l| (2..=3).contains(&l.len()) && l.chars().all(|c| c.is_ascii_lowercase()))
        })
        .unwrap_or("en");
    let wiki_host = format!("{wiki_lang}.wikipedia.org");
    if !has_filetype && site_allows(ast, &wiki_host) {
        let srlimit = if ast.site_constraints.iter().any(|s| s.contains("wikipedia.org")) {
            10
        } else {
            5
        };
        tasks.push(SurfaceTask {
            provider: "wikipedia",
            url: format!(
                "https://{wiki_lang}.wikipedia.org/w/api.php?action=query&list=search&srsearch={q_clean}&utf8=1&format=json&srlimit={srlimit}"
            ),
        });
    }
    if !has_filetype && ast.site_constraints.is_empty() {
        tasks.push(SurfaceTask {
            provider: "hn-algolia",
            url: format!("https://hn.algolia.com/api/v1/search?query={q_clean}&hitsPerPage=10"),
        });
    }

    // Academic expanded keyless APIs: Semantic Scholar + PubMed E-utilities
    if (ast.intent.academic >= 0.20 || ast.intent.pdf >= 0.30) && ast.site_constraints.is_empty() {
        tasks.push(SurfaceTask {
            provider: "semanticscholar",
            url: format!(
                "https://api.semanticscholar.org/graph/v1/paper/search?query={q_clean}&limit=12&fields=title,url,abstract,year,openAccessPdf"
            ),
        });
        if !has_filetype {
            tasks.push(SurfaceTask {
                provider: "pubmed",
                url: format!(
                    "https://eutils.ncbi.nlm.nih.gov/entrez/eutils/esearch.fcgi?db=pubmed&term={q_clean}&retmode=json&retmax=10"
                ),
            });
        }
    }

    // Docs / Code / Registry / Standards keyless APIs (skipped when site:/filetype: excludes them)
    if (ast.intent.docs_code >= 0.20 || deep) && !has_filetype {
        if site_allows(ast, "stackoverflow.com") {
            tasks.push(SurfaceTask {
                provider: "stackexchange",
                url: format!(
                    "https://api.stackexchange.com/2.3/search/advanced?order=desc&sort=relevance&q={q_clean}&site=stackoverflow&pagesize=10"
                ),
            });
        }
        if site_allows(ast, "crates.io") {
            tasks.push(SurfaceTask {
                provider: "crates-io",
                url: format!("https://crates.io/api/v1/crates?q={q_clean}&per_page=8"),
            });
        }
        if site_allows(ast, "npmjs.com") {
            tasks.push(SurfaceTask {
                provider: "npm",
                url: format!("https://registry.npmjs.org/-/v1/search?text={q_clean}&size=8"),
            });
        }
        if site_allows(ast, "pypi.org") {
            if let Some(pkg) = ast.core_terms.first() {
                if pkg.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
                    tasks.push(SurfaceTask {
                        provider: "pypi",
                        url: format!("https://pypi.org/pypi/{}/json", enc(pkg)),
                    });
                }
            }
        }
        if site_allows(ast, "datatracker.ietf.org") {
            tasks.push(SurfaceTask {
                provider: "ietf",
                url: format!(
                    "https://datatracker.ietf.org/api/v1/doc/document/?name__icontains={q_clean}&limit=8&format=json"
                ),
            });
        }
        if site_allows(ast, "w3.org") {
            tasks.push(SurfaceTask {
                provider: "w3c",
                url: format!("https://api.w3.org/specifications?q={q_clean}&items=8"),
            });
        }
    }

    tasks
}

/// Executes a single search surface task with DF-SHS Circuit Breaker + EWMA latency tracking.
pub async fn fetch_and_parse_surface(
    client: &Client,
    supervisor: &Arc<Supervisor>,
    task: &SurfaceTask,
) -> Vec<DiscoveryCandidate> {
    fetch_and_parse_surface_with_metrics(client, supervisor, None, task).await
}

pub async fn fetch_and_parse_surface_with_metrics(
    client: &Client,
    supervisor: &Arc<Supervisor>,
    metrics: Option<&crate::metrics::MetricsRegistry>,
    task: &SurfaceTask,
) -> Vec<DiscoveryCandidate> {
    let Some(guard) = supervisor.circuit_breakers.try_acquire(task.provider) else {
        return Vec::new();
    };

    let started = Instant::now();
    let accept = match task.provider {
        "crossref" | "openalex" | "github" | "mdn" | "searxng" | "wikipedia" | "hn-algolia" | "semanticscholar" | "pubmed" | "stackexchange" | "crates-io" | "npm" | "pypi" | "ietf" | "w3c" => "application/json",
        "bing-rss" | "google-news" | "arxiv" => "application/xml,application/rss+xml,text/xml",
        _ => "text/html,application/xhtml+xml;q=0.9,*/*;q=0.1",
    };

    let (status, bytes) = if task.provider == "searxng" {
        let Ok(parsed_url) = crate::net::validate_sidecar_url(&task.url) else {
            guard.mark_failure();
            return Vec::new();
        };
        let Ok(resp) = crate::net::sidecar_client()
            .get(parsed_url)
            .timeout(SEARCH_REQUEST_TIMEOUT)
            .header(reqwest::header::ACCEPT, accept)
            .send()
            .await
        else {
            guard.mark_failure();
            return Vec::new();
        };
        let st = resp.status();
        if !st.is_success() {
            if st.as_u16() == 429 || st.is_server_error() {
                guard.mark_failure();
            } else {
                guard.mark_success();
            }
            return Vec::new();
        }
        let Ok(b) = crate::net::read_body_capped(resp, MAX_SEARCH_BODY_BYTES).await else {
            guard.mark_failure();
            return Vec::new();
        };
        (st, b)
    } else {
        let fetched = match fetch_with_safe_redirects(
            client,
            &task.url,
            SEARCH_REQUEST_TIMEOUT,
            Some(accept),
            None,
            false,
        )
        .await
        {
            Ok(f) => f,
            Err(_) => {
                guard.mark_failure();
                return Vec::new();
            }
        };

        let st = fetched.response.status();
        if !st.is_success() {
            if st.as_u16() == 429 || st.is_server_error() {
                guard.mark_failure();
            } else {
                guard.mark_success();
            }
            return Vec::new();
        }

        let mut stream = fetched.response.bytes_stream();
        let mut b = Vec::with_capacity(65_536);
        while let Some(Ok(chunk)) = stream.next().await {
            let room = MAX_SEARCH_BODY_BYTES.saturating_sub(b.len());
            if room == 0 {
                break;
            }
            b.extend_from_slice(&chunk[..chunk.len().min(room)]);
        }
        (st, b)
    };

    let body = String::from_utf8_lossy(&bytes);

    // Smart Anti-Block: auto-trip circuit breaker if HTML search surface serves CAPTCHA/interstitial
    if matches!(task.provider, "bing" | "brave" | "ddg")
        && crate::net::robots::looks_like_captcha_or_block(status.as_u16(), &body)
    {
        if let Some(m) = metrics {
            m.captcha_blocks
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        guard.mark_failure();
        return Vec::new();
    }

    let elapsed = started.elapsed().as_millis() as f64;
    supervisor.hedge_tracker.record_latency(task.provider, elapsed);
    guard.mark_success();

    match task.provider {
        "bing" => parse_bing_html(&body),
        "brave" => parse_brave_html(&body),
        "ddg" => parse_ddg_html(&body),
        "bing-rss" | "google-news" => parse_rss_xml(&body, task.provider),
        "arxiv" => parse_arxiv_atom(&body),
        "crossref" => parse_crossref_json(&body),
        "openalex" => parse_openalex_json(&body),
        "github" => parse_github_json(&body),
        "mdn" => parse_mdn_json(&body),
        "searxng" => parse_searxng_json(&body),
        "wikipedia" => parse_wikipedia_json(&body, &task.url),
        "hn-algolia" => parse_hn_algolia_json(&body),
        "semanticscholar" => parse_semanticscholar_json(&body),
        "pubmed" => parse_pubmed_json(&body),
        "stackexchange" => parse_stackexchange_json(&body),
        "crates-io" => parse_crates_json(&body),
        "npm" => parse_npm_json(&body),
        "pypi" => parse_pypi_json(&body),
        "ietf" => parse_ietf_json(&body),
        "w3c" => parse_w3c_json(&body),
        _ => Vec::new(),
    }
}

/// Executes a primary surface with EWMA p90 Hedged Backup Request if the primary exceeds its p90 threshold.
pub async fn fetch_with_ewma_hedge(
    client: &Client,
    supervisor: &Arc<Supervisor>,
    primary: SurfaceTask,
    backup: SurfaceTask,
) -> Vec<DiscoveryCandidate> {
    let p90 = supervisor.hedge_tracker.p90_threshold(primary.provider);
    let prim_fut = fetch_and_parse_surface(client, supervisor, &primary);
    tokio::pin!(prim_fut);

    tokio::select! {
        res = &mut prim_fut => res,
        _ = tokio::time::sleep(p90) => {
            // Primary exceeded p90 threshold without returning: fire hedged backup in parallel
            let backup_fut = fetch_and_parse_surface(client, supervisor, &backup);
            tokio::pin!(backup_fut);
            tokio::select! {
                res_p = &mut prim_fut => {
                    if !res_p.is_empty() { res_p } else { backup_fut.await }
                }
                res_b = &mut backup_fut => {
                    if !res_b.is_empty() { res_b } else { prim_fut.await }
                }
            }
        }
    }
}

/// Dynamically resolves the latest Common Crawl CDX index from `collinfo.json` (cached 24h)
/// and queries matching URLs for domain/topic discovery.
pub async fn discover_common_crawl_dynamic(
    client: &Client,
    supervisor: &Arc<Supervisor>,
    collinfo_cache: &TtlLruCache<String>,
    ast: &QueryAst,
) -> Vec<DiscoveryCandidate> {
    let Some(cc_guard) = supervisor.circuit_breakers.try_acquire("commoncrawl") else {
        return Vec::new();
    };

    let cdx_api = if let Some(cached) = collinfo_cache.get("latest_cdx_api") {
        cached
    } else {
        match fetch_with_safe_redirects(
            client,
            "https://index.commoncrawl.org/collinfo.json",
            Duration::from_secs(3),
            Some("application/json"),
            None,
            false,
        )
        .await
        {
            Ok(f) if f.response.status().is_success() => {
                let text = f.response.text().await.unwrap_or_default();
                let resolved = serde_json::from_str::<serde_json::Value>(&text)
                    .ok()
                    .and_then(|v| {
                        v.as_array()?
                            .first()?
                            .get("cdx-api")?
                            .as_str()
                            .map(str::to_string)
                    });
                if let Some(api_url) = resolved {
                    collinfo_cache.insert(
                        "latest_cdx_api".to_string(),
                        api_url.clone(),
                        Duration::from_secs(COMMON_CRAWL_COLLINFO_TTL_SECS),
                    );
                    api_url
                } else {
                    return Vec::new();
                }
            }
            _ => {
                cc_guard.mark_failure();
                return Vec::new();
            }
        }
    };

    // Query CDX for explicit site constraint or top proper-noun domain pattern
    let pattern = if let Some(site) = ast.site_constraints.first() {
        format!("{site}/*")
    } else if let Some(term) = ast.core_terms.first() {
        format!("*.org/*{term}*")
    } else {
        return Vec::new();
    };

    let url = format!("{cdx_api}?url={}&output=json&filter=status:200&limit=12", enc(&pattern));
    let Ok(f) = fetch_with_safe_redirects(
        client,
        &url,
        Duration::from_millis(2200),
        Some("application/json"),
        None,
        false,
    )
    .await
    else {
        cc_guard.mark_failure();
        return Vec::new();
    };

    let cc_status = f.response.status();
    if !cc_status.is_success() {
        if cc_status.as_u16() == 429 || cc_status.is_server_error() {
            cc_guard.mark_failure();
        } else {
            cc_guard.mark_success();
        }
        return Vec::new();
    }
    cc_guard.mark_success();

    let text = f.response.text().await.unwrap_or_default();
    let mut out = Vec::new();
    for line in text.lines().take(12) {
        if let Ok(row) = serde_json::from_str::<serde_json::Value>(line) {
            if let Some(u_str) = row.get("url").and_then(|v| v.as_str()) {
                if let Some(clean_u) = unwrap_and_canonicalize(u_str, None) {
                    out.push(DiscoveryCandidate {
                        url: clean_u.to_string(),
                        title: clean_u.path().replace(['/', '-', '_'], " ").trim().to_string(),
                        snippet: format!(
                            "Common Crawl archive snapshot {}",
                            row.get("timestamp").and_then(|v| v.as_str()).unwrap_or("")
                        ),
                        providers: vec!["commoncrawl".to_string()],
                        published_at: None,
                        pre_crawl_score: 0.0,
                    });
                }
            }
        }
    }
    out
}

pub fn parse_bing_html(html: &str) -> Vec<DiscoveryCandidate> {
    let doc = Html::parse_document(html);
    let mut out = Vec::new();
    let (li_sel, a_sel, p_sel) = (&*SEL_BING_LI, &*SEL_BING_A, &*SEL_BING_P);

    for li in doc.select(&li_sel).take(30) {
        let Some(a) = li.select(&a_sel).next() else { continue };
        let Some(href) = a.value().attr("href") else { continue };
        let Some(u) = unwrap_and_canonicalize(href, Some("https://www.bing.com/")) else {
            continue;
        };
        let title = a.text().collect::<Vec<_>>().join(" ").split_whitespace().collect::<Vec<_>>().join(" ");
        let snippet = li
            .select(&p_sel)
            .next()
            .map(|p| p.text().collect::<Vec<_>>().join(" ").split_whitespace().collect::<Vec<_>>().join(" "))
            .unwrap_or_default();
        if !title.is_empty() {
            out.push(DiscoveryCandidate {
                url: u.to_string(),
                title,
                snippet,
                providers: vec!["bing".to_string()],
                published_at: None,
                pre_crawl_score: 0.0,
            });
        }
    }
    out
}

pub fn parse_brave_html(html: &str) -> Vec<DiscoveryCandidate> {
    let doc = Html::parse_document(html);
    let mut out = Vec::new();
    let a_sel = &*SEL_A_HREF;
    for a in doc.select(&a_sel) {
        if out.len() >= 30 {
            break;
        }
        let Some(href) = a.value().attr("href") else { continue };
        if !href.starts_with("http://") && !href.starts_with("https://") {
            continue;
        }
        let Some(u) = unwrap_and_canonicalize(href, Some("https://search.brave.com/")) else {
            continue;
        };
        let host = u.host_str().unwrap_or("");
        if host.contains("brave.com") {
            continue;
        }
        let title = a.text().collect::<Vec<_>>().join(" ").split_whitespace().collect::<Vec<_>>().join(" ");
        if title.len() >= 6 {
            out.push(DiscoveryCandidate {
                url: u.to_string(),
                title,
                snippet: String::new(),
                providers: vec!["brave".to_string()],
                published_at: None,
                pre_crawl_score: 0.0,
            });
        }
    }
    out
}

pub fn parse_ddg_html(html: &str) -> Vec<DiscoveryCandidate> {
    let doc = Html::parse_document(html);
    let mut out = Vec::new();
    let (res_sel, a_sel, snip_sel) = (&*SEL_DDG_RES, &*SEL_DDG_A, &*SEL_DDG_SNIP);

    for block in doc.select(&res_sel).take(30) {
        let Some(a) = block.select(&a_sel).next() else { continue };
        let Some(href) = a.value().attr("href") else { continue };
        let Some(u) = unwrap_and_canonicalize(href, Some("https://html.duckduckgo.com/")) else {
            continue;
        };
        let title = a.text().collect::<Vec<_>>().join(" ").split_whitespace().collect::<Vec<_>>().join(" ");
        let snippet = block
            .select(&snip_sel)
            .next()
            .map(|s| s.text().collect::<Vec<_>>().join(" ").split_whitespace().collect::<Vec<_>>().join(" "))
            .unwrap_or_default();
        if !title.is_empty() {
            out.push(DiscoveryCandidate {
                url: u.to_string(),
                title,
                snippet,
                providers: vec!["ddg".to_string()],
                published_at: None,
                pre_crawl_score: 0.0,
            });
        }
    }
    out
}

pub fn parse_rss_xml(xml: &str, provider: &str) -> Vec<DiscoveryCandidate> {
    let mut out = Vec::new();
    let (item_re, title_re, link_re, desc_re, pub_re) = (&*RE_RSS_ITEM, &*RE_XML_TITLE, &*RE_XML_LINK, &*RE_XML_DESC, &*RE_XML_PUBDATE);

    for cap in item_re.captures_iter(xml).take(40) {
        let body = &cap[1];
        let title = title_re
            .captures(body)
            .map(|c| strip_cdata_and_tags(&c[1]))
            .unwrap_or_default();
        let link = link_re
            .captures(body)
            .map(|c| strip_cdata_and_tags(&c[1]))
            .unwrap_or_default();
        let snippet = desc_re
            .captures(body)
            .map(|c| strip_cdata_and_tags(&c[1]))
            .unwrap_or_default();
        let pub_date = pub_re
            .captures(body)
            .map(|c| strip_cdata_and_tags(&c[1]))
            .filter(|s| !s.is_empty());

        if let Some(u) = unwrap_and_canonicalize(&link, None) {
            if !title.is_empty() {
                out.push(DiscoveryCandidate {
                    url: u.to_string(),
                    title,
                    snippet,
                    providers: vec![provider.to_string()],
                    published_at: pub_date,
                    pre_crawl_score: 0.0,
                });
            }
        }
    }
    out
}

pub fn parse_arxiv_atom(xml: &str) -> Vec<DiscoveryCandidate> {
    let mut out = Vec::new();
    let (entry_re, title_re, id_re, sum_re, pub_re) = (&*RE_ATOM_ENTRY, &*RE_XML_TITLE, &*RE_XML_ID, &*RE_XML_SUM, &*RE_XML_PUB);

    for cap in entry_re.captures_iter(xml).take(20) {
        let body = &cap[1];
        let title = title_re
            .captures(body)
            .map(|c| strip_cdata_and_tags(&c[1]))
            .unwrap_or_default();
        let id_url = id_re
            .captures(body)
            .map(|c| strip_cdata_and_tags(&c[1]))
            .unwrap_or_default();
        let snippet = sum_re
            .captures(body)
            .map(|c| strip_cdata_and_tags(&c[1]))
            .unwrap_or_default();
        let pub_date = pub_re
            .captures(body)
            .map(|c| strip_cdata_and_tags(&c[1]))
            .filter(|s| !s.is_empty());

        if let Some(u) = unwrap_and_canonicalize(&id_url, None) {
            out.push(DiscoveryCandidate {
                url: u.to_string(),
                title,
                snippet,
                providers: vec!["arxiv".to_string()],
                published_at: pub_date,
                pre_crawl_score: 0.0,
            });
        }
    }
    out
}

pub fn parse_crossref_json(body: &str) -> Vec<DiscoveryCandidate> {
    let mut out = Vec::new();
    let Ok(v) = serde_json::from_str::<serde_json::Value>(body) else {
        return out;
    };
    let Some(items) = v
        .get("message")
        .and_then(|m| m.get("items"))
        .and_then(|i| i.as_array())
    else {
        return out;
    };

    for item in items.iter().take(15) {
        let Some(url_str) = item.get("URL").and_then(|x| x.as_str()) else { continue };
        let title = item
            .get("title")
            .and_then(|t| t.as_array())
            .and_then(|a| a.first())
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .to_string();
        if let Some(u) = unwrap_and_canonicalize(url_str, None) {
            if !title.is_empty() {
                out.push(DiscoveryCandidate {
                    url: u.to_string(),
                    title,
                    snippet: item
                        .get("container-title")
                        .and_then(|c| c.as_array())
                        .and_then(|a| a.first())
                        .and_then(|s| s.as_str())
                        .unwrap_or("")
                        .to_string(),
                    providers: vec!["crossref".to_string()],
                    published_at: None,
                    pre_crawl_score: 0.0,
                });
            }
        }
    }
    out
}

pub fn parse_openalex_json(body: &str) -> Vec<DiscoveryCandidate> {
    let mut out = Vec::new();
    let Ok(v) = serde_json::from_str::<serde_json::Value>(body) else {
        return out;
    };
    let Some(items) = v.get("results").and_then(|i| i.as_array()) else {
        return out;
    };

    for item in items.iter().take(15) {
        let url_str = item
            .get("primary_location")
            .and_then(|l| l.get("landing_page_url"))
            .and_then(|x| x.as_str())
            .or_else(|| item.get("doi").and_then(|x| x.as_str()));
        let Some(url_str) = url_str else { continue };
        let title = item
            .get("title")
            .and_then(|t| t.as_str())
            .unwrap_or("")
            .to_string();
        if let Some(u) = unwrap_and_canonicalize(url_str, None) {
            if !title.is_empty() {
                out.push(DiscoveryCandidate {
                    url: u.to_string(),
                    title,
                    snippet: String::new(),
                    providers: vec!["openalex".to_string()],
                    published_at: item
                        .get("publication_date")
                        .and_then(|d| d.as_str())
                        .map(str::to_string),
                    pre_crawl_score: 0.0,
                });
            }
        }
    }
    out
}

pub fn parse_github_json(body: &str) -> Vec<DiscoveryCandidate> {
    let mut out = Vec::new();
    let Ok(v) = serde_json::from_str::<serde_json::Value>(body) else {
        return out;
    };
    let Some(items) = v.get("items").and_then(|i| i.as_array()) else {
        return out;
    };

    for item in items.iter().take(15) {
        let Some(url_str) = item.get("html_url").and_then(|x| x.as_str()) else { continue };
        let title = item
            .get("full_name")
            .and_then(|t| t.as_str())
            .unwrap_or("")
            .to_string();
        let snippet = item
            .get("description")
            .and_then(|d| d.as_str())
            .unwrap_or("")
            .to_string();
        if let Some(u) = unwrap_and_canonicalize(url_str, None) {
            if !title.is_empty() {
                out.push(DiscoveryCandidate {
                    url: u.to_string(),
                    title,
                    snippet,
                    providers: vec!["github".to_string()],
                    published_at: item
                        .get("updated_at")
                        .and_then(|d| d.as_str())
                        .map(str::to_string),
                    pre_crawl_score: 0.0,
                });
            }
        }
    }
    out
}

pub fn parse_mdn_json(body: &str) -> Vec<DiscoveryCandidate> {
    let mut out = Vec::new();
    let Ok(v) = serde_json::from_str::<serde_json::Value>(body) else {
        return out;
    };
    let Some(docs) = v.get("documents").and_then(|i| i.as_array()) else {
        return out;
    };

    for doc in docs.iter().take(10) {
        let Some(mdn_url) = doc.get("mdn_url").and_then(|x| x.as_str()) else { continue };
        let full = format!("https://developer.mozilla.org{mdn_url}");
        let title = doc.get("title").and_then(|t| t.as_str()).unwrap_or("").to_string();
        let snippet = doc.get("summary").and_then(|s| s.as_str()).unwrap_or("").to_string();
        if let Some(u) = unwrap_and_canonicalize(&full, None) {
            if !title.is_empty() {
                out.push(DiscoveryCandidate {
                    url: u.to_string(),
                    title,
                    snippet,
                    providers: vec!["mdn".to_string()],
                    published_at: None,
                    pre_crawl_score: 0.0,
                });
            }
        }
    }
    out
}

fn strip_cdata_and_tags(raw: &str) -> String {
    let s = raw
        .trim()
        .strip_prefix("<![CDATA[")
        .and_then(|x| x.strip_suffix("]]>"))
        .unwrap_or(raw);
    let no_tags = RE_HTML_TAGS.replace_all(s, " ");
    no_tags
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn parse_searxng_json(body: &str) -> Vec<DiscoveryCandidate> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(body) else {
        return Vec::new();
    };
    let Some(items) = v.get("results").and_then(|x| x.as_array()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in items.iter().take(30) {
        let Some(u) = item.get("url").and_then(|x| x.as_str()) else { continue };
        let Some(clean) = unwrap_and_canonicalize(u, None) else { continue };
        let title = item.get("title").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let snippet = item.get("content").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let published_at = item.get("publishedDate").and_then(|x| x.as_str()).map(str::to_string);
        out.push(DiscoveryCandidate {
            url: clean.to_string(),
            title,
            snippet,
            providers: vec!["searxng".into()],
            published_at,
            pre_crawl_score: 0.0,
        });
    }
    out
}

fn parse_wikipedia_json(body: &str, source_url: &str) -> Vec<DiscoveryCandidate> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(body) else {
        return Vec::new();
    };
    let Some(items) = v.pointer("/query/search").and_then(|x| x.as_array()) else {
        return Vec::new();
    };
    let wiki_host = url::Url::parse(source_url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_else(|| "en.wikipedia.org".to_string());
    let mut out = Vec::new();
    for item in items.iter().take(10) {
        let Some(title) = item.get("title").and_then(|x| x.as_str()) else { continue };
        let slug = title.replace(' ', "_");
        let url = format!("https://{wiki_host}/wiki/{}", enc(&slug));
        let snippet = item.get("snippet").and_then(|x| x.as_str()).unwrap_or("").replace(r#"<span class="searchmatch">"#, "").replace("</span>", "");
        let published_at = item.get("timestamp").and_then(|x| x.as_str()).map(str::to_string);
        out.push(DiscoveryCandidate {
            url,
            title: title.to_string(),
            snippet,
            providers: vec!["wikipedia".into()],
            published_at,
            pre_crawl_score: 0.0,
        });
    }
    out
}

fn parse_hn_algolia_json(body: &str) -> Vec<DiscoveryCandidate> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(body) else {
        return Vec::new();
    };
    let Some(hits) = v.get("hits").and_then(|x| x.as_array()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for hit in hits.iter().take(10) {
        let raw_u = hit
            .get("url")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                hit.get("objectID")
                    .and_then(|id| id.as_str())
                    .map(|id| format!("https://news.ycombinator.com/item?id={id}"))
            });
        let Some(u) = raw_u else { continue };
        let Some(clean) = unwrap_and_canonicalize(&u, None) else { continue };
        let title = hit.get("title").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let pts = hit.get("points").and_then(|x| x.as_u64()).unwrap_or(0);
        let published_at = hit.get("created_at").and_then(|x| x.as_str()).map(str::to_string);
        out.push(DiscoveryCandidate {
            url: clean.to_string(),
            title,
            snippet: format!("Hacker News discussion ({pts} points)"),
            providers: vec!["hn-algolia".into()],
            published_at,
            pre_crawl_score: 0.0,
        });
    }
    out
}

fn parse_semanticscholar_json(body: &str) -> Vec<DiscoveryCandidate> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(body) else {
        return Vec::new();
    };
    let Some(items) = v.get("data").and_then(|x| x.as_array()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in items.iter().take(12) {
        let u = item
            .pointer("/openAccessPdf/url")
            .and_then(|x| x.as_str())
            .or_else(|| item.get("url").and_then(|x| x.as_str()));
        let Some(u) = u else { continue };
        let Some(clean) = unwrap_and_canonicalize(u, None) else { continue };
        let title = item.get("title").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let snippet = item.get("abstract").and_then(|x| x.as_str()).unwrap_or("").chars().take(240).collect();
        let published_at = item.get("year").and_then(|x| x.as_u64()).map(|y| format!("{y}-01-01"));
        out.push(DiscoveryCandidate {
            url: clean.to_string(),
            title,
            snippet,
            providers: vec!["semanticscholar".into()],
            published_at,
            pre_crawl_score: 0.0,
        });
    }
    out
}

fn parse_pubmed_json(body: &str) -> Vec<DiscoveryCandidate> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(body) else {
        return Vec::new();
    };
    let Some(ids) = v.pointer("/esearchresult/idlist").and_then(|x| x.as_array()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for id_val in ids.iter().take(10) {
        let Some(pmid) = id_val.as_str() else { continue };
        out.push(DiscoveryCandidate {
            url: format!("https://pubmed.ncbi.nlm.nih.gov/{pmid}/"),
            title: format!("PubMed Article PMID {pmid}"),
            snippet: "Peer-reviewed biomedical publication indexed in NCBI PubMed".into(),
            providers: vec!["pubmed".into()],
            published_at: None,
            pre_crawl_score: 0.0,
        });
    }
    out
}

fn parse_stackexchange_json(body: &str) -> Vec<DiscoveryCandidate> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(body) else {
        return Vec::new();
    };
    let Some(items) = v.get("items").and_then(|x| x.as_array()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in items.iter().take(10) {
        let Some(u) = item.get("link").and_then(|x| x.as_str()) else { continue };
        let Some(clean) = unwrap_and_canonicalize(u, None) else { continue };
        let title = item.get("title").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let score = item.get("score").and_then(|x| x.as_i64()).unwrap_or(0);
        let answers = item.get("answer_count").and_then(|x| x.as_u64()).unwrap_or(0);
        out.push(DiscoveryCandidate {
            url: clean.to_string(),
            title,
            snippet: format!("Stack Overflow Q&A (score {score}, {answers} answers)"),
            providers: vec!["stackexchange".into()],
            published_at: None,
            pre_crawl_score: 0.0,
        });
    }
    out
}

fn parse_crates_json(body: &str) -> Vec<DiscoveryCandidate> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(body) else {
        return Vec::new();
    };
    let Some(items) = v.get("crates").and_then(|x| x.as_array()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in items.iter().take(8) {
        let Some(name) = item.get("name").and_then(|x| x.as_str()) else { continue };
        let url = item
            .get("documentation")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("https://crates.io/crates/{name}"));
        let Some(clean) = unwrap_and_canonicalize(&url, None) else { continue };
        let desc = item.get("description").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let updated = item.get("updated_at").and_then(|x| x.as_str()).map(str::to_string);
        out.push(DiscoveryCandidate {
            url: clean.to_string(),
            title: format!("Rust crate: {name}"),
            snippet: desc,
            providers: vec!["crates-io".into()],
            published_at: updated,
            pre_crawl_score: 0.0,
        });
    }
    out
}

fn parse_npm_json(body: &str) -> Vec<DiscoveryCandidate> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(body) else {
        return Vec::new();
    };
    let Some(objs) = v.get("objects").and_then(|x| x.as_array()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for o in objs.iter().take(8) {
        let Some(pkg) = o.get("package") else { continue };
        let Some(name) = pkg.get("name").and_then(|x| x.as_str()) else { continue };
        let url = pkg
            .pointer("/links/npm")
            .and_then(|x| x.as_str())
            .map(str::to_string)
            .unwrap_or_else(|| format!("https://www.npmjs.com/package/{name}"));
        let Some(clean) = unwrap_and_canonicalize(&url, None) else { continue };
        let desc = pkg.get("description").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let date = pkg.get("date").and_then(|x| x.as_str()).map(str::to_string);
        out.push(DiscoveryCandidate {
            url: clean.to_string(),
            title: format!("npm package: {name}"),
            snippet: desc,
            providers: vec!["npm".into()],
            published_at: date,
            pre_crawl_score: 0.0,
        });
    }
    out
}

fn parse_pypi_json(body: &str) -> Vec<DiscoveryCandidate> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(body) else {
        return Vec::new();
    };
    let Some(info) = v.get("info") else {
        return Vec::new();
    };
    let Some(name) = info.get("name").and_then(|x| x.as_str()) else {
        return Vec::new();
    };
    let url = info
        .get("package_url")
        .and_then(|x| x.as_str())
        .map(str::to_string)
        .unwrap_or_else(|| format!("https://pypi.org/project/{name}/"));
    let Some(clean) = unwrap_and_canonicalize(&url, None) else {
        return Vec::new();
    };
    let summary = info.get("summary").and_then(|x| x.as_str()).unwrap_or("").to_string();
    vec![DiscoveryCandidate {
        url: clean.to_string(),
        title: format!("PyPI package: {name}"),
        snippet: summary,
        providers: vec!["pypi".into()],
        published_at: None,
        pre_crawl_score: 0.0,
    }]
}

fn parse_ietf_json(body: &str) -> Vec<DiscoveryCandidate> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(body) else {
        return Vec::new();
    };
    let Some(objs) = v.get("objects").and_then(|x| x.as_array()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for o in objs.iter().take(8) {
        let Some(name) = o.get("name").and_then(|x| x.as_str()) else { continue };
        let url = format!("https://datatracker.ietf.org/doc/html/{name}");
        let title = o.get("title").and_then(|x| x.as_str()).unwrap_or(name).to_string();
        let abs = o.get("abstract").and_then(|x| x.as_str()).unwrap_or("").chars().take(220).collect();
        let time = o.get("time").and_then(|x| x.as_str()).map(str::to_string);
        out.push(DiscoveryCandidate {
            url,
            title,
            snippet: abs,
            providers: vec!["ietf".into()],
            published_at: time,
            pre_crawl_score: 0.0,
        });
    }
    out
}

fn parse_w3c_json(body: &str) -> Vec<DiscoveryCandidate> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(body) else {
        return Vec::new();
    };
    let Some(items) = v.pointer("/_links/specifications").and_then(|x| x.as_array()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in items.iter().take(8) {
        let Some(u) = item.get("href").and_then(|x| x.as_str()) else { continue };
        let Some(clean) = unwrap_and_canonicalize(u, None) else { continue };
        let title = item.get("title").and_then(|x| x.as_str()).unwrap_or("W3C Specification").to_string();
        out.push(DiscoveryCandidate {
            url: clean.to_string(),
            title,
            snippet: "Official W3C web standard specification".into(),
            providers: vec!["w3c".into()],
            published_at: None,
            pre_crawl_score: 0.0,
        });
    }
    out
}
