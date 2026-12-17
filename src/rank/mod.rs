use std::collections::{HashMap, HashSet};

use url::Url;

use crate::net::ssrf::normalize_host;
use crate::search::ast::QueryAst;
use crate::types::{ExtractedPage, RankedSource};

#[derive(Debug, Clone)]
pub struct CandidateForRanking {
    pub url: String,
    pub snippet: String,
    pub providers: Vec<String>,
    pub pre_crawl_score: f64,
    pub page: ExtractedPage,
}

#[derive(Debug)]
pub struct RankingOutput {
    pub ranked: Vec<RankedSource>,
    pub rejected_noise: usize,
    pub collapsed_duplicates: usize,
}

/// Tokenizes text into normalized lowercase alphanumeric tokens (computed ONCE per field,
/// fixing WEB-CRAWLER's O(|T|*|D|) inner-loop rebuild bug).
pub fn tokenize_normalized(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for ch in s.chars() {
        if ch.is_alphanumeric() {
            for lc in ch.to_lowercase() {
                cur.push(lc);
            }
        } else if !cur.is_empty() {
            if cur.len() > 1 {
                out.push(std::mem::take(&mut cur));
            } else {
                cur.clear();
            }
        }
    }
    if cur.len() > 1 {
        out.push(cur);
    }
    out
}

/// Deterministic 64-bit Character 4-Gram SimHash using FNV-1a 64-bit hashing.
pub fn compute_simhash_4gram(text: &str) -> u64 {
    let norm: Vec<char> = text
        .chars()
        .filter(|c| c.is_alphanumeric() || c.is_whitespace())
        .flat_map(|c| c.to_lowercase())
        .collect();

    if norm.len() < 4 {
        return fnv1a_64(text.as_bytes());
    }

    let mut weights = [0i64; 64];
    let mut buf = [0u8; 16];

    for win in norm.windows(4) {
        let mut len = 0usize;
        for &ch in win {
            let enc = ch.encode_utf8(&mut buf[len..]);
            len += enc.len();
        }
        let h = fnv1a_64(&buf[..len]);
        for bit in 0..64 {
            if ((h >> bit) & 1) == 1 {
                weights[bit] += 1;
            } else {
                weights[bit] -= 1;
            }
        }
    }

    let mut fp = 0u64;
    for bit in 0..64 {
        if weights[bit] > 0 {
            fp |= 1u64 << bit;
        }
    }
    fp
}

pub fn hamming_distance(a: u64, b: u64) -> u32 {
    (a ^ b).count_ones()
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// Min-Span Proximity & Cohesion Score:
/// Finds the tightest token window W_min containing >= 70% of core query terms.
pub fn min_span_proximity_score(doc_tokens: &[String], query_terms: &[String]) -> f64 {
    if query_terms.is_empty() || doc_tokens.is_empty() {
        return 0.0;
    }
    let unique_q: Vec<&String> = {
        let mut seen = HashSet::new();
        query_terms.iter().filter(|t| seen.insert((*t).as_str())).collect()
    };
    let target = ((unique_q.len() as f64) * 0.70).ceil().max(1.0) as usize;
    let q_set: HashSet<&str> = unique_q.iter().map(|s| s.as_str()).collect();

    let mut counts: HashMap<&str, usize> = HashMap::new();
    let mut matched_distinct = 0usize;
    let mut left = 0usize;
    let mut min_window = usize::MAX;

    for right in 0..doc_tokens.len() {
        let tok = doc_tokens[right].as_str();
        if q_set.contains(tok) {
            let c = counts.entry(tok).or_insert(0);
            if *c == 0 {
                matched_distinct += 1;
            }
            *c += 1;
        }

        while matched_distinct >= target && left <= right {
            let win = right - left + 1;
            if win < min_window {
                min_window = win;
            }
            let ltok = doc_tokens[left].as_str();
            if let Some(c) = counts.get_mut(ltok) {
                *c -= 1;
                if *c == 0 {
                    matched_distinct -= 1;
                }
            }
            left += 1;
        }
    }

    if min_window == usize::MAX {
        return 0.0;
    }
    let excess = min_window.saturating_sub(target) as f64;
    (-excess / 40.0).exp()
}

/// Computes Structural Integrity score Q_struct(d) in [0.0, 1.0].
/// Evaluates soft-404 signatures, bot-challenge shells, unique sentence ratio (<40%), and boilerplate.
pub fn structural_integrity_score(page: &ExtractedPage) -> f64 {
    let text = page.text.as_deref().unwrap_or("");
    let words = page.word_count;
    if words == 0 {
        return 0.0;
    }
    let lower = text.to_ascii_lowercase();
    let mut score = 1.0f64;

    // Soft-404 signatures
    if (lower.contains("page not found")
        || lower.contains("404 not found")
        || lower.contains("error 404")
        || lower.contains("cannot be found"))
        && words < 200
    {
        score -= 0.65;
    }

    // Bot-challenge / JS-required shell
    if lower.contains("checking your browser")
        || lower.contains("verify you are human")
        || lower.contains("enable javascript and cookies")
        || lower.contains("just a moment...")
    {
        score -= 0.70;
    }

    // Unique sentence ratio check (< 40% unique sentences indicates boilerplate/spam)
    let sentences: Vec<&str> = text
        .split(['.', '!', '?', '\n'])
        .map(str::trim)
        .filter(|s| s.len() >= 20)
        .collect();
    if sentences.len() >= 5 {
        let unique_count: HashSet<&str> = sentences.iter().copied().collect();
        let ratio = unique_count.len() as f64 / sentences.len() as f64;
        if ratio < 0.40 {
            score -= 0.45;
        }
    }

    if words < 25 {
        score -= 0.40;
    }

    score.clamp(0.0, 1.0)
}

/// Algorithm 2: Zero-False-Positive Residual Noise Eliminator & Ranker (ZFP-RNE).
/// 1. Multi-Field BM25F (Title 4.5, H1-H3 3.0, Lead250 2.5, URL 2.0, Body 1.0)
/// 2. Min-Span Proximity & Cohesion
/// 3. 64-bit 4-gram SimHash Near-Duplicate Collapse (Hamming <= 3)
/// 4. Neyman-Pearson Dual-Threshold Rejection + Recall Safety Net
/// 5. Greedy MMR Domain-Diversity Reranking (lambda = 0.78 relevance, 0.22 diversity)
pub fn rank_and_filter_zfp_rne(
    ast: &QueryAst,
    candidates: Vec<CandidateForRanking>,
    max_results: usize,
) -> RankingOutput {
    if candidates.is_empty() {
        return RankingOutput {
            ranked: Vec::new(),
            rejected_noise: 0,
            collapsed_duplicates: 0,
        };
    }

    let query_terms = &ast.core_terms;
    let n_docs = candidates.len() as f64;

    // Pre-tokenize all 5 fields ONCE per document (zero O(|T|*|D|) recomputation)
    struct PreDoc {
        cand: CandidateForRanking,
        title_toks: Vec<String>,
        heading_toks: Vec<String>,
        lead_toks: Vec<String>,
        url_toks: Vec<String>,
        body_toks: Vec<String>,
        lead500_set: HashSet<String>,
        simhash: u64,
    }

    let pre_docs: Vec<PreDoc> = candidates
        .into_iter()
        .map(|cand| {
            let title_str = cand.page.title.as_deref().unwrap_or("");
            let headings_str = cand.page.metadata.headings.join(" ");
            let body_str = cand.page.text.as_deref().unwrap_or("");
            let url_path = Url::parse(&cand.url)
                .map(|u| u.path().to_string())
                .unwrap_or_default();

            let title_toks = tokenize_normalized(title_str);
            let heading_toks = tokenize_normalized(&headings_str);
            let body_toks = tokenize_normalized(body_str);
            let lead_toks: Vec<String> = body_toks.iter().take(250).cloned().collect();
            let url_toks = tokenize_normalized(&url_path);

            let mut lead500_set = HashSet::new();
            for t in title_toks
                .iter()
                .chain(heading_toks.iter())
                .chain(body_toks.iter().take(500))
            {
                lead500_set.insert(t.clone());
            }

            let simhash = compute_simhash_4gram(body_str);
            PreDoc {
                cand,
                title_toks,
                heading_toks,
                lead_toks,
                url_toks,
                body_toks,
                lead500_set,
                simhash,
            }
        })
        .collect();

    // Compute average field lengths and document frequencies for BM25F
    let avg_t = (pre_docs.iter().map(|d| d.title_toks.len()).sum::<usize>() as f64 / n_docs).max(1.0);
    let avg_h = (pre_docs.iter().map(|d| d.heading_toks.len()).sum::<usize>() as f64 / n_docs).max(1.0);
    let avg_l = (pre_docs.iter().map(|d| d.lead_toks.len()).sum::<usize>() as f64 / n_docs).max(1.0);
    let avg_u = (pre_docs.iter().map(|d| d.url_toks.len()).sum::<usize>() as f64 / n_docs).max(1.0);
    let avg_b = (pre_docs.iter().map(|d| d.body_toks.len()).sum::<usize>() as f64 / n_docs).max(1.0);

    let mut df_map: HashMap<&str, usize> = HashMap::new();
    for term in query_terms {
        let df = pre_docs
            .iter()
            .filter(|d| {
                d.lead500_set.contains(term)
                    || d.body_toks.iter().any(|x| x == term)
            })
            .count();
        df_map.insert(term.as_str(), df);
    }

    // Score & apply Neyman-Pearson Dual-Threshold Rejection (Zero-FP Guarantee)
    const TAU_L: f64 = 0.18;
    const TAU_Q: f64 = 0.55;
    const K1: f64 = 1.2;

    struct ScoredDoc {
        pre: PreDoc,
        bm25f: f64,
        min_span: f64,
        l_score: f64,
        q_struct: f64,
        combined: f64,
        domain: String,
    }

    let mut survivors: Vec<ScoredDoc> = Vec::new();
    let mut rejected_noise = 0usize;

    for pre in pre_docs {
        // Build term-frequency maps per field
        let tf_t = count_tf(&pre.title_toks);
        let tf_h = count_tf(&pre.heading_toks);
        let tf_l = count_tf(&pre.lead_toks);
        let tf_u = count_tf(&pre.url_toks);
        let tf_b = count_tf(&pre.body_toks);

        let mut bm25f = 0.0f64;
        for term in query_terms {
            let df = *df_map.get(term.as_str()).unwrap_or(&0) as f64;
            let idf = ((n_docs - df + 0.5) / (df + 0.5) + 1.0).ln();

            let norm_tf = |tf: usize, w: f64, len: usize, avg: f64, b: f64| -> f64 {
                if tf == 0 {
                    return 0.0;
                }
                w * (tf as f64) / ((1.0 - b) + b * (len as f64 / avg))
            };

            let pseudo_tf = norm_tf(*tf_t.get(term.as_str()).unwrap_or(&0), 4.5, pre.title_toks.len(), avg_t, 0.50)
                + norm_tf(*tf_h.get(term.as_str()).unwrap_or(&0), 3.0, pre.heading_toks.len(), avg_h, 0.50)
                + norm_tf(*tf_l.get(term.as_str()).unwrap_or(&0), 2.5, pre.lead_toks.len(), avg_l, 0.40)
                + norm_tf(*tf_u.get(term.as_str()).unwrap_or(&0), 2.0, pre.url_toks.len(), avg_u, 0.30)
                + norm_tf(*tf_b.get(term.as_str()).unwrap_or(&0), 1.0, pre.body_toks.len(), avg_b, 0.65);

            if pseudo_tf > 0.0 {
                bm25f += idf * (pseudo_tf / (K1 + pseudo_tf));
            }
        }

        let min_span = min_span_proximity_score(&pre.body_toks, query_terms);
        let l_score = ((bm25f / (query_terms.len().max(1) as f64 * 1.4)).min(1.0) * 0.65
            + min_span * 0.35)
            .clamp(0.0, 1.0);
        let q_struct = structural_integrity_score(&pre.cand.page);

        // Count core entity hits in Title U H1..3 U Lead500
        let entity_hits = query_terms
            .iter()
            .filter(|t| pre.lead500_set.contains(t.as_str()))
            .count();

        let domain = Url::parse(&pre.cand.url)
            .map(|u| normalize_host(&u))
            .unwrap_or_default();

        // Recall Safety Net: protect concise official PDFs/docs with high entity density in Title/Lead
        // while requiring non-broken structural integrity (q_struct >= 0.45) so soft-404s/bot-shells are still rejected.
        let is_pdf_or_official = pre.cand.page.method.starts_with("native-rust-pdf")
            || domain.ends_with(".gov")
            || domain.ends_with(".gov.in")
            || domain.ends_with(".gov.uk")
            || domain.ends_with(".edu")
            || domain.starts_with("docs.");
        let recall_safety_net = is_pdf_or_official && entity_hits >= 1 && q_struct >= 0.45;

        // Neyman-Pearson Dual-Threshold Rejection:
        // Reject(d) <=> [ (L_score < tau_L) AND (Q_struct < tau_Q) ] OR [ EntityHits(Title U H1..3 U Lead500) == 0 ]
        let dual_fail = l_score < TAU_L && q_struct < TAU_Q;
        let topic_mismatch = !query_terms.is_empty() && entity_hits == 0;

        if (dual_fail || topic_mismatch) && !recall_safety_net {
            rejected_noise += 1;
            continue;
        }

        let authority = domain_authority(&domain);
        let combined = (l_score * 62.0)
            + (q_struct * 18.0)
            + (authority * 10.0)
            + (pre.cand.pre_crawl_score.min(100.0) * 0.10);

        survivors.push(ScoredDoc {
            pre,
            bm25f,
            min_span,
            l_score,
            q_struct,
            combined,
            domain,
        });
    }

    // Sort by combined score descending before SimHash near-duplicate collapse
    survivors.sort_by(|a, b| {
        b.combined
            .partial_cmp(&a.combined)
            .unwrap_or(std::cmp::Ordering::Equal)
    });

    // 64-bit Character 4-Gram SimHash Near-Duplicate Collapse (Hamming <= 3 bits)
    let mut deduped: Vec<ScoredDoc> = Vec::with_capacity(survivors.len());
    let mut collapsed_duplicates = 0usize;
    for doc in survivors {
        let is_dup = deduped
            .iter()
            .any(|kept| hamming_distance(kept.pre.simhash, doc.pre.simhash) <= 3);
        if is_dup {
            collapsed_duplicates += 1;
        } else {
            deduped.push(doc);
        }
    }

    // Greedy MMR Domain-Diversity Reranking (lambda = 0.78 relevance, 0.22 diversity)
    // Fixes WEB-CRAWLER's broken post-sort domainCounts bug!
    const LAMBDA: f64 = 0.78;
    let max_score = deduped
        .first()
        .map(|d| d.combined)
        .unwrap_or(1.0)
        .max(1e-6);

    let mut remaining: Vec<Option<ScoredDoc>> = deduped.into_iter().map(Some).collect();
    let mut domain_counts: HashMap<String, usize> = HashMap::new();
    let mut selected: Vec<RankedSource> = Vec::with_capacity(max_results.min(remaining.len()));

    while selected.len() < max_results {
        let mut best_idx = None;
        let mut best_mmr = f64::NEG_INFINITY;

        for (i, slot) in remaining.iter().enumerate() {
            let Some(doc) = slot else { continue };
            let rel = doc.combined / max_score;
            let seen_dom = *domain_counts.get(&doc.domain).unwrap_or(&0) as f64;
            let sim_to_selected = if seen_dom == 0.0 {
                0.0
            } else {
                (seen_dom / (seen_dom + 1.0)).min(1.0)
            };
            let mmr = LAMBDA * rel - (1.0 - LAMBDA) * sim_to_selected;
            if mmr > best_mmr {
                best_mmr = mmr;
                best_idx = Some(i);
            }
        }

        let Some(idx) = best_idx else { break };
        let doc = remaining[idx].take().unwrap();
        *domain_counts.entry(doc.domain.clone()).or_insert(0) += 1;

        let rank = selected.len() + 1;
        let p = doc.pre.cand.page;
        selected.push(RankedSource {
            rank,
            url: doc.pre.cand.url.clone(),
            final_url: p.final_url.unwrap_or(doc.pre.cand.url),
            domain: doc.domain,
            title: p.title.unwrap_or_else(|| "Untitled".to_string()),
            snippet: doc.pre.cand.snippet,
            providers: doc.pre.cand.providers,
            pre_crawl_score: round2(doc.pre.cand.pre_crawl_score),
            bm25f_score: round2(doc.bm25f),
            min_span_score: round2(doc.min_span),
            lexical_proximity: round2(doc.l_score),
            structural_integrity: round2(doc.q_struct),
            final_score: round2(doc.combined),
            simhash: format!("{:016x}", doc.pre.simhash),
            published_at: p.metadata.published_at,
            content_type: p.content_type,
            method: p.method,
            word_count: p.word_count,
            quality: p.quality,
            text: p.text,
            compressed_text: p.compressed_text,
            compression: p.compression,
            warnings: p.warnings,
        });
    }

    RankingOutput {
        ranked: selected,
        rejected_noise,
        collapsed_duplicates,
    }
}

fn count_tf(tokens: &[String]) -> HashMap<&str, usize> {
    let mut map = HashMap::with_capacity(tokens.len().min(512));
    for t in tokens {
        *map.entry(t.as_str()).or_insert(0) += 1;
    }
    map
}

pub fn domain_authority(domain: &str) -> f64 {
    let d = domain.to_ascii_lowercase();
    if d.ends_with(".gov")
        || d.ends_with(".gov.in")
        || d.ends_with(".gov.uk")
        || d.ends_with(".edu")
        || d.ends_with(".ac.uk")
        || d.ends_with(".ac.in")
        || d == "arxiv.org"
        || d == "ietf.org"
        || d == "w3.org"
        || d == "developer.mozilla.org"
        || d == "docs.rs"
        || d == "github.com"
        || d == "nature.com"
        || d == "ieee.org"
        || d == "acm.org"
        || d == "who.int"
        || d == "un.org"
        || d == "europa.eu"
    {
        1.0
    } else if d.starts_with("docs.") || d.ends_with(".org") {
        0.8
    } else {
        0.55
    }
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}
