//! Pillar 3: Scored Provider Registry & Optional Pluggable Discovery Adapters
//! (SearXNG, Brave Search API, Serper API, Exa API).

use std::sync::Arc;
use std::time::{Duration, Instant};

use reqwest::Client;

use crate::config::MAX_SEARCH_BODY_BYTES;
use crate::net::read_body_capped;
use crate::search::ast::QueryAst;
use crate::search::gatekeeper::DiscoveryCandidate;
use crate::search::url_norm::unwrap_and_canonicalize;
use crate::supervisor::{BreakerState, Supervisor};
use crate::types::IntentVector;

/// Scored provider descriptor used to prioritize and budget discovery surfaces.
#[derive(Debug, Clone)]
pub struct ProviderScore {
    pub id: &'static str,
    pub health_weight: f64,
    pub latency_budget_ms: u64,
    pub intent_affinity: f64,
    pub composite_score: f64,
}

/// Computes health-weighted, intent-affinity scores for known discovery providers.
pub fn score_providers(intent: &IntentVector, supervisor: &Supervisor) -> Vec<ProviderScore> {
    let defs: &[(&'static str, u64, f64)] = &[
        ("searxng", 2200, 0.95),
        ("brave-api", 1800, 0.92),
        ("serper-api", 1800, 0.92),
        ("exa-api", 2500, 0.85 + intent.academic * 0.15 + intent.docs_code * 0.10),
        ("bing", 2500, 0.80 + intent.general * 0.15),
        ("bing-rss", 2000, 0.72 + intent.news * 0.20),
        ("brave", 2500, 0.78 + intent.general * 0.15),
        ("ddg", 2500, 0.74),
        ("google-news", 1800, 0.25 + intent.news * 0.75),
        ("arxiv", 2200, 0.15 + intent.academic * 0.85),
        ("crossref", 2200, 0.15 + intent.academic * 0.80),
        ("openalex", 2200, 0.15 + intent.academic * 0.80),
        ("github", 2000, 0.15 + intent.docs_code * 0.85),
        ("mdn", 1800, 0.10 + intent.docs_code * 0.85),
        ("wikipedia", 1500, 0.50 + intent.general * 0.30),
        ("hn-algolia", 1800, 0.30 + intent.docs_code * 0.50),
    ];

    let ewma = supervisor.hedge_tracker.ewma_snapshot();
    let mut out: Vec<ProviderScore> = defs
        .iter()
        .map(|&(id, budget_ms, affinity)| {
            let breaker = supervisor.circuit_breakers.state_of(id);
            let health_weight = match breaker {
                BreakerState::Closed => 1.0,
                BreakerState::HalfOpen => 0.4,
                BreakerState::Open => 0.0,
            };
            let latency_penalty = ewma
                .get(id)
                .map(|ms| (budget_ms as f64 / (*ms).max(200.0)).clamp(0.3, 1.2))
                .unwrap_or(1.0);
            let composite = health_weight * affinity.clamp(0.0, 1.0) * latency_penalty;
            ProviderScore {
                id,
                health_weight,
                latency_budget_ms: budget_ms,
                intent_affinity: affinity.clamp(0.0, 1.0),
                composite_score: (composite * 1000.0).round() / 1000.0,
            }
        })
        .collect();

    out.sort_by(|a, b| {
        b.composite_score
            .partial_cmp(&a.composite_score)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    out
}

/// Executes optional operator-configured API search adapters (`BRAVE_SEARCH_API_KEY`,
/// `SERPER_API_KEY`, `EXA_API_KEY`) concurrently. Returns empty if no optional keys are set.
pub async fn fetch_optional_api_providers(
    client: &Client,
    supervisor: &Arc<Supervisor>,
    ast: &QueryAst,
    count: usize,
) -> Vec<DiscoveryCandidate> {
    let brave_key = std::env::var("BRAVE_SEARCH_API_KEY")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let serper_key = std::env::var("SERPER_API_KEY")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let exa_key = std::env::var("EXA_API_KEY")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    if brave_key.is_none() && serper_key.is_none() && exa_key.is_none() {
        return Vec::new();
    }

    let q = ast.raw_query.clone();
    let limit = count.clamp(5, 20);

    let (b_res, s_res, e_res) = tokio::join!(
        async {
            if let Some(key) = brave_key {
                fetch_brave_api(client, supervisor, &key, &q, limit).await
            } else {
                Vec::new()
            }
        },
        async {
            if let Some(key) = serper_key {
                fetch_serper_api(client, supervisor, &key, &q, limit).await
            } else {
                Vec::new()
            }
        },
        async {
            if let Some(key) = exa_key {
                fetch_exa_api(client, supervisor, &key, &q, limit).await
            } else {
                Vec::new()
            }
        }
    );

    let mut all = Vec::with_capacity(b_res.len() + s_res.len() + e_res.len());
    all.extend(b_res);
    all.extend(s_res);
    all.extend(e_res);
    all
}

async fn fetch_brave_api(
    client: &Client,
    supervisor: &Arc<Supervisor>,
    api_key: &str,
    query: &str,
    limit: usize,
) -> Vec<DiscoveryCandidate> {
    let Some(guard) = supervisor.circuit_breakers.try_acquire("brave-api") else {
        return Vec::new();
    };
    let started = Instant::now();
    let resp = match client
        .get("https://api.search.brave.com/res/v1/web/search")
        .timeout(Duration::from_secs(6))
        .query(&[("q", query), ("count", &limit.to_string())])
        .header("X-Subscription-Token", api_key)
        .header("Accept", "application/json")
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => r,
        _ => {
            guard.mark_failure();
            return Vec::new();
        }
    };
    let Ok(bytes) = read_body_capped(resp, MAX_SEARCH_BODY_BYTES).await else {
        guard.mark_failure();
        return Vec::new();
    };
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        guard.mark_failure();
        return Vec::new();
    };
    guard.mark_success();
    supervisor
        .hedge_tracker
        .record_latency("brave-api", started.elapsed().as_millis() as f64);

    let mut out = Vec::new();
    if let Some(results) = val.pointer("/web/results").and_then(|v| v.as_array()) {
        for item in results.iter() {
            let Some(raw_url) = item.get("url").and_then(|v| v.as_str()) else {
                continue;
            };
            let Some(canon) = unwrap_and_canonicalize(raw_url, None).map(|u| u.to_string()) else {
                continue;
            };
            let title = item
                .get("title")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let snippet = item
                .get("description")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let pub_date = item
                .get("page_age")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            out.push(DiscoveryCandidate {
                url: canon,
                title,
                snippet,
                providers: vec!["brave-api".to_string()],
                pre_crawl_score: 0.0,
                published_at: pub_date,
            });
        }
    }
    out
}

async fn fetch_serper_api(
    client: &Client,
    supervisor: &Arc<Supervisor>,
    api_key: &str,
    query: &str,
    limit: usize,
) -> Vec<DiscoveryCandidate> {
    let Some(guard) = supervisor.circuit_breakers.try_acquire("serper-api") else {
        return Vec::new();
    };
    let started = Instant::now();
    let resp = match client
        .post("https://google.serper.dev/search")
        .timeout(Duration::from_secs(6))
        .header("X-API-KEY", api_key)
        .json(&serde_json::json!({ "q": query, "num": limit }))
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => r,
        _ => {
            guard.mark_failure();
            return Vec::new();
        }
    };
    let Ok(bytes) = read_body_capped(resp, MAX_SEARCH_BODY_BYTES).await else {
        guard.mark_failure();
        return Vec::new();
    };
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        guard.mark_failure();
        return Vec::new();
    };
    guard.mark_success();
    supervisor
        .hedge_tracker
        .record_latency("serper-api", started.elapsed().as_millis() as f64);

    let mut out = Vec::new();
    if let Some(results) = val.get("organic").and_then(|v| v.as_array()) {
        for item in results.iter() {
            let Some(raw_url) = item.get("link").and_then(|v| v.as_str()) else {
                continue;
            };
            let Some(canon) = unwrap_and_canonicalize(raw_url, None).map(|u| u.to_string()) else {
                continue;
            };
            let title = item
                .get("title")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let snippet = item
                .get("snippet")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let pub_date = item.get("date").and_then(|v| v.as_str()).map(str::to_string);
            out.push(DiscoveryCandidate {
                url: canon,
                title,
                snippet,
                providers: vec!["serper-api".to_string()],
                pre_crawl_score: 0.0,
                published_at: pub_date,
            });
        }
    }
    out
}

async fn fetch_exa_api(
    client: &Client,
    supervisor: &Arc<Supervisor>,
    api_key: &str,
    query: &str,
    limit: usize,
) -> Vec<DiscoveryCandidate> {
    let Some(guard) = supervisor.circuit_breakers.try_acquire("exa-api") else {
        return Vec::new();
    };
    let started = Instant::now();
    let resp = match client
        .post("https://api.exa.ai/search")
        .timeout(Duration::from_secs(7))
        .header("x-api-key", api_key)
        .json(&serde_json::json!({ "query": query, "numResults": limit, "type": "auto" }))
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => r,
        _ => {
            guard.mark_failure();
            return Vec::new();
        }
    };
    let Ok(bytes) = read_body_capped(resp, MAX_SEARCH_BODY_BYTES).await else {
        guard.mark_failure();
        return Vec::new();
    };
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        guard.mark_failure();
        return Vec::new();
    };
    guard.mark_success();
    supervisor
        .hedge_tracker
        .record_latency("exa-api", started.elapsed().as_millis() as f64);

    let mut out = Vec::new();
    if let Some(results) = val.get("results").and_then(|v| v.as_array()) {
        for item in results.iter() {
            let Some(raw_url) = item.get("url").and_then(|v| v.as_str()) else {
                continue;
            };
            let Some(canon) = unwrap_and_canonicalize(raw_url, None).map(|u| u.to_string()) else {
                continue;
            };
            let title = item
                .get("title")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let snippet = item
                .get("text")
                .or_else(|| item.get("summary"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let pub_date = item
                .get("publishedDate")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            out.push(DiscoveryCandidate {
                url: canon,
                title,
                snippet,
                providers: vec!["exa-api".to_string()],
                pre_crawl_score: 0.0,
                published_at: pub_date,
            });
        }
    }
    out
}
