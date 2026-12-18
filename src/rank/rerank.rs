//! Pillar 3: Stage 2 Hybrid Reranker (configurable 0.55 semantic + 0.25 lexical +
//! 0.15 authority + 0.05 freshness) and Recall@10 / MRR@10 / NDCG@10 evaluation harness.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::types::RankedSource;

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct RerankWeights {
    pub semantic: f64,
    pub lexical: f64,
    pub authority: f64,
    pub freshness: f64,
}

impl Default for RerankWeights {
    fn default() -> Self {
        Self {
            semantic: 0.55,
            lexical: 0.25,
            authority: 0.15,
            freshness: 0.05,
        }
    }
}

/// Builds a normalized character 3-gram + word-bigram vector for fast, deterministic
/// local semantic similarity when no external cross-encoder sidecar is configured.
fn char_trigram_vector(text: &str) -> HashMap<u64, f64> {
    let lower: String = text
        .chars()
        .map(|c| {
            if c.is_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                ' '
            }
        })
        .collect();

    let mut vec: HashMap<u64, f64> = HashMap::new();
    let bytes = lower.as_bytes();
    if bytes.len() >= 3 {
        for w in bytes.windows(3) {
            if w == b"   " {
                continue;
            }
            let h = fnv64(w);
            *vec.entry(h).or_insert(0.0) += 1.0;
        }
    }
    let words: Vec<&str> = lower.split_whitespace().collect();
    for w in &words {
        if w.len() >= 2 {
            *vec.entry(fnv64(w.as_bytes()) ^ 0x9e3779b97f4a7c15).or_insert(0.0) += 2.0;
        }
    }
    for pair in words.windows(2) {
        let mut buf = String::with_capacity(pair[0].len() + pair[1].len() + 1);
        buf.push_str(pair[0]);
        buf.push('_');
        buf.push_str(pair[1]);
        *vec.entry(fnv64(buf.as_bytes()) ^ 0x517cc1b727220a95).or_insert(0.0) += 2.5;
    }

    let norm = vec.values().map(|v| v * v).sum::<f64>().sqrt();
    if norm > 0.0 {
        for v in vec.values_mut() {
            *v /= norm;
        }
    }
    vec
}

fn cosine_sim(a: &HashMap<u64, f64>, b: &HashMap<u64, f64>) -> f64 {
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let (small, large) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    let mut dot = 0.0f64;
    for (k, v) in small {
        if let Some(ov) = large.get(k) {
            dot += v * ov;
        }
    }
    dot.clamp(0.0, 1.0)
}

fn fnv64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// Applies Stage 2 hybrid reranking over the top-K Stage 1 candidates using
/// `0.55 * semantic + 0.25 * lexical + 0.15 * authority + 0.05 * freshness`.
pub fn apply_hybrid_rerank(query: &str, sources: &mut [RankedSource], weights: RerankWeights) {
    if sources.len() <= 1 {
        return;
    }
    let q_vec = char_trigram_vector(query);
    let max_lex = sources
        .iter()
        .map(|s| s.bm25f_score.max(0.0))
        .fold(0.0001f64, f64::max);

    for src in sources.iter_mut() {
        let mut doc_head = String::with_capacity(1200);
        doc_head.push_str(&src.title);
        doc_head.push(' ');
        doc_head.push_str(&src.snippet);
        if let Some(ref t) = src.text {
            let take = t.len().min(1000);
            let mut end = take;
            while end > 0 && !t.is_char_boundary(end) {
                end -= 1;
            }
            doc_head.push(' ');
            doc_head.push_str(&t[..end]);
        }
        let d_vec = char_trigram_vector(&doc_head);
        let semantic = cosine_sim(&q_vec, &d_vec);
        let lexical = (src.bm25f_score.max(0.0) / max_lex).clamp(0.0, 1.0);
        let authority = src.authority_score.clamp(0.0, 1.0);
        let freshness = src.freshness_score.clamp(0.0, 1.0);

        let blended = weights.semantic * semantic
            + weights.lexical * lexical
            + weights.authority * authority
            + weights.freshness * freshness;

        // Blend cleanly with Stage 1 score so exact structural/CPESC signals are preserved
        src.final_score = ((0.65 * blended + 0.35 * src.final_score.clamp(0.0, 1.0)) * 10000.0)
            .round()
            / 10000.0;
    }

    sources.sort_by(|a, b| {
        b.final_score
            .partial_cmp(&a.final_score)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    for (i, src) in sources.iter_mut().enumerate() {
        src.rank = i + 1;
    }
}

/// Computes Recall@K, MRR@K, and NDCG@K for IR benchmark evaluation (`benches/eval_100.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvalMetrics {
    pub recall_at_k: f64,
    pub mrr_at_k: f64,
    pub ndcg_at_k: f64,
}

pub fn evaluate_ranking_at_k(
    retrieved_domains: &[String],
    expected_domains: &[String],
    k: usize,
) -> EvalMetrics {
    if expected_domains.is_empty() || k == 0 {
        return EvalMetrics {
            recall_at_k: 0.0,
            mrr_at_k: 0.0,
            ndcg_at_k: 0.0,
        };
    }
    let expected: HashSet<String> = expected_domains
        .iter()
        .map(|d| d.to_ascii_lowercase().trim_start_matches("www.").to_string())
        .collect();

    let mut matched = HashSet::new();
    let mut mrr = 0.0f64;
    let mut dcg = 0.0f64;

    for (idx, dom) in retrieved_domains.iter().take(k).enumerate() {
        let norm = dom.to_ascii_lowercase();
        let clean = norm.trim_start_matches("www.");
        if let Some(matched_exp) = expected
            .iter()
            .find(|e| clean == *e || clean.ends_with(&format!(".{e}")))
        {
            if mrr == 0.0 {
                mrr = 1.0 / (idx as f64 + 1.0);
            }
            if matched.insert(matched_exp.clone()) {
                dcg += 1.0 / ((idx as f64) + 2.0).log2();
            }
        }
    }

    let recall = matched.len() as f64 / expected.len() as f64;
    let ideal_hits = expected.len().min(k);
    let mut idcg = 0.0f64;
    for i in 0..ideal_hits {
        idcg += 1.0 / ((i as f64) + 2.0).log2();
    }
    let ndcg = if idcg > 0.0 { dcg / idcg } else { 0.0 };

    EvalMetrics {
        recall_at_k: (recall * 10000.0).round() / 10000.0,
        mrr_at_k: (mrr * 10000.0).round() / 10000.0,
        ndcg_at_k: (ndcg * 10000.0).round() / 10000.0,
    }
}
