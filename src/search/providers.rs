//! Pillar 3: Scored Provider Registry for 100% Keyless & Self-Hosted Discovery Surfaces
//! (Zero external paid search API keys — only keyless public surfaces + optional self-hosted SearXNG).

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

/// Computes health-weighted, intent-affinity scores for keyless & self-hosted discovery providers.
pub fn score_providers(intent: &IntentVector, supervisor: &Supervisor) -> Vec<ProviderScore> {
    let defs: &[(&'static str, u64, f64)] = &[
        ("searxng", 2200, 0.95),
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
