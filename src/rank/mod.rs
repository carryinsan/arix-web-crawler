pub mod rerank;

use std::collections::{HashMap, HashSet};

use url::Url;

use crate::net::ssrf::normalize_host;
use crate::search::ast::{normalize_unicode_lower, QueryAst};
use crate::search::gatekeeper::{
    contains_term_or_phrase, extract_iso_date, matches_site_constraints,
};
use crate::types::{Bm25fFieldScores, ExtractedPage, RankDebugTrace, RankedSource, UrlDebugTrace};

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
    pub debug_trace: Option<RankDebugTrace>,
}

/// Tokenizes text into normalized lowercase alphanumeric tokens (computed ONCE per field,
/// fixing WEB-CRAWLER's O(|T|*|D|) inner-loop rebuild bug).
pub fn tokenize_normalized(s: &str) -> Vec<String> {
    let norm = normalize_unicode_lower(s);
    let mut out = Vec::new();
    let mut cur = String::new();
    for ch in norm.chars() {
        if ch.is_alphanumeric() {
            cur.push(ch);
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
        query_terms
            .iter()
            .filter(|t| seen.insert((*t).as_str()))
            .collect()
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

    if (lower.contains("page not found")
        || lower.contains("404 not found")
        || lower.contains("error 404")
        || lower.contains("cannot be found"))
        && words < 200
    {
        score -= 0.65;
    }

    if lower.contains("checking your browser")
        || lower.contains("verify you are human")
        || lower.contains("enable javascript and cookies")
        || lower.contains("just a moment...")
    {
        score -= 0.70;
    }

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

/// Verifies all hard search operators against the ACTUAL extracted page content, final URL,
/// MIME `content_type`, `<title>`, full body, and extracted publication date.
/// Returns `Some("OPERATOR_*")` rejection reason if any hard constraint is violated.
fn check_post_extraction_operators(
    ast: &QueryAst,
    cand: &CandidateForRanking,
    title_toks: &[String],
    body_toks: &[String],
) -> Option<&'static str> {
    let effective_url = cand.page.final_url.as_deref().unwrap_or(&cand.url);
    let parsed_final = Url::parse(effective_url).ok();
    let final_host = parsed_final
        .as_ref()
        .map(normalize_host)
        .unwrap_or_default();

    // 1. Post-redirect site: enforcement
    if !matches_site_constraints(&final_host, &ast.site_constraints) {
        return Some("OPERATOR_SITE_MISMATCH");
    }

    // 2. Post-fetch filetype: enforcement (actual MIME type + method + final URL; skipped only for metadata-only mode)
    if let Some(ref ft) = ast.filetype_constraint {
        let method = cand.page.method.to_ascii_lowercase();
        if method != "discovery_metadata_only" {
            let ct = cand
                .page
                .content_type
                .as_deref()
                .unwrap_or("")
                .to_ascii_lowercase();
            let ct_essence = ct.split(';').next().unwrap_or("").trim();
            let is_html = ct_essence == "text/html" || ct_essence == "application/xhtml+xml";
            let path_l = parsed_final
                .as_ref()
                .map(|u| u.path().to_ascii_lowercase())
                .unwrap_or_default();

            let mime_ok = match ft.as_str() {
                "pdf" => {
                    ct_essence == "application/pdf"
                        || method.contains("pdf")
                        || (path_l.ends_with(".pdf") && !is_html)
                }
                "csv" => ct_essence == "text/csv" || (path_l.ends_with(".csv") && !is_html),
                "json" => ct_essence == "application/json" || (path_l.ends_with(".json") && !is_html),
                "xml" => {
                    (ct_essence == "application/xml" || ct_essence == "text/xml")
                        || (path_l.ends_with(".xml") && !is_html)
                }
                "docx" => {
                    ct_essence.contains("wordprocessingml")
                        || method.contains("docx")
                        || (path_l.ends_with(".docx") && !is_html)
                }
                "pptx" => {
                    ct_essence.contains("presentationml")
                        || method.contains("pptx")
                        || (path_l.ends_with(".pptx") && !is_html)
                }
                "txt" => ct_essence == "text/plain" || (path_l.ends_with(".txt") && !is_html),
                "md" => ct_essence.contains("markdown") || (path_l.ends_with(".md") && !is_html),
                other => {
                    let subtype = ct_essence.split('/').nth(1).unwrap_or("");
                    subtype == other || (path_l.ends_with(&format!(".{other}")) && !is_html)
                }
            };
            if !mime_ok {
                return Some("OPERATOR_FILETYPE_MIME_MISMATCH");
            }
        }
    }

    let title_str = cand.page.title.as_deref().unwrap_or("");
    let title_lower = normalize_unicode_lower(title_str);
    let body_str = cand.page.text.as_deref().unwrap_or("");
    let full_lower = format!("{} {}", title_lower, normalize_unicode_lower(body_str));

    // 3. intitle: enforcement on actual extracted <title> (word-boundary safe)
    if !ast.intitle_constraints.is_empty() {
        let missing_intitle = ast
            .intitle_constraints
            .iter()
            .any(|it| !contains_term_or_phrase(&title_lower, title_toks, it));
        if missing_intitle {
            return Some("OPERATOR_INTITLE_MISMATCH");
        }
    }

    // 4. Quoted phrase & mandatory anchor enforcement on full extracted title + body
    if !ast.quoted_phrases.is_empty() {
        let missing_quote = ast
            .quoted_phrases
            .iter()
            .any(|p| !full_lower.contains(&normalize_unicode_lower(p)));
        if missing_quote {
            return Some("OPERATOR_QUOTED_PHRASE_MISSING");
        }
    }
    if !ast.mandatory_anchors.is_empty() {
        let missing_anchor = ast
            .mandatory_anchors
            .iter()
            .any(|a| !full_lower.contains(&normalize_unicode_lower(a)));
        if missing_anchor {
            return Some("OPERATOR_MANDATORY_ANCHOR_MISSING");
        }
    }

    // 5. Exclusions (-term / -"phrase") on full extracted title + body
    if !ast.exclusions.is_empty() {
        let mut all_toks = Vec::with_capacity(title_toks.len() + body_toks.len());
        all_toks.extend_from_slice(title_toks);
        all_toks.extend_from_slice(body_toks);
        let violated = ast
            .exclusions
            .iter()
            .any(|ex| contains_term_or_phrase(&full_lower, &all_toks, ex));
        if violated {
            return Some("OPERATOR_EXCLUSION_VIOLATION");
        }
    }

    // 6. Recursive-descent Boolean expression AST (NOT > AND > OR with parentheses) on full title + body
    if let Some(ref expr) = ast.boolean_expr {
        let mut all_toks = Vec::with_capacity(title_toks.len() + body_toks.len());
        all_toks.extend_from_slice(title_toks);
        all_toks.extend_from_slice(body_toks);
        if !expr.evaluate(&full_lower, &all_toks) {
            return Some("OPERATOR_BOOLEAN_MISMATCH");
        }
    }

    // 7. Explicit lang: enforcement against extracted page language
    if let Some(ref req_lang) = ast.explicit_language {
        if let Some(ref page_lang) = cand.page.language {
            let primary_subtag = page_lang
                .split(['-', '_'])
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            if !primary_subtag.is_empty() && primary_subtag != *req_lang {
                return Some("OPERATOR_LANGUAGE_MISMATCH");
            }
        }
    }

    // 8. before: / after: date bounds on extracted published_at / modified_at (reject missing dates!)
    if ast.before_date.is_some() || ast.after_date.is_some() {
        let raw_date = cand
            .page
            .metadata
            .published_at
            .as_deref()
            .or(cand.page.metadata.modified_at.as_deref());
        let Some(iso) = raw_date.and_then(extract_iso_date) else {
            return Some("OPERATOR_DATE_MISSING");
        };
        if let Some(ref before) = ast.before_date {
            if iso.as_str() >= before.as_str() {
                return Some("OPERATOR_BEFORE_DATE_VIOLATION");
            }
        }
        if let Some(ref after) = ast.after_date {
            if iso.as_str() <= after.as_str() {
                return Some("OPERATOR_AFTER_DATE_VIOLATION");
            }
        }
    }

    None
}

/// Explicit 4-state DFA-Strict predicate verification status (used by CP-ESC Stage 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PredicateStatus {
    Pass,
    Reject(&'static str),
    Unknown(&'static str),
    Unverified(&'static str),
}

impl PredicateStatus {
    pub fn as_label(&self) -> String {
        match self {
            PredicateStatus::Pass => "Pass".to_string(),
            PredicateStatus::Reject(r) => format!("Reject:{r}"),
            PredicateStatus::Unknown(r) => format!("Unknown:{r}"),
            PredicateStatus::Unverified(r) => format!("Unverified:{r}"),
        }
    }
}

/// Evaluates all hard query predicates against a candidate, distinguishing Pass, Reject,
/// Unknown (missing date/language when explicitly required — never silently treated as Pass),
/// and Unverified (failed or metadata-only extraction).
pub fn evaluate_hard_predicates(
    ast: &QueryAst,
    cand: &CandidateForRanking,
    title_toks: &[String],
    body_toks: &[String],
) -> PredicateStatus {
    let method = cand.page.method.to_ascii_lowercase();
    if !cand.page.ok || cand.page.word_count == 0 || method == "failed" {
        return PredicateStatus::Unverified("EXTRACTION_FAILED");
    }
    if method == "discovery_metadata_only" {
        if let Some(reason) = check_post_extraction_operators(ast, cand, title_toks, body_toks) {
            return PredicateStatus::Reject(reason);
        }
        return PredicateStatus::Unverified("METADATA_ONLY");
    }
    if ast.explicit_language.is_some() {
        let has_lang = cand
            .page
            .language
            .as_deref()
            .map(|l| !l.trim().is_empty())
            .unwrap_or(false);
        if !has_lang {
            return PredicateStatus::Unknown("LANGUAGE_UNKNOWN");
        }
    }
    if let Some(reason) = check_post_extraction_operators(ast, cand, title_toks, body_toks) {
        if reason == "OPERATOR_DATE_MISSING" {
            return PredicateStatus::Unknown("DATE_UNKNOWN");
        }
        return PredicateStatus::Reject(reason);
    }
    PredicateStatus::Pass
}

/// Algorithm 2: Zero-False-Positive Residual Noise Eliminator & Ranker (ZFP-RNE).
/// 1. Post-Extraction Hard Operator Enforcement (site, filetype MIME, intitle, quotes, exclusions, Boolean, dates)
/// 2. Multi-Field BM25F (Title 4.5, H1-H3 3.0, Lead250 2.5, URL 2.0, Body 1.0)
/// 3. Min-Span Proximity & Cohesion
/// 4. 64-bit 4-gram SimHash Near-Duplicate Collapse (Hamming <= 3)
/// 5. Neyman-Pearson Dual-Threshold Rejection + Recall Safety Net
/// 6. Greedy MMR Domain-Diversity Reranking (lambda = 0.78 relevance, 0.22 diversity, Wikipedia cap <= 2)
pub fn rank_and_filter_zfp_rne(
    ast: &QueryAst,
    candidates: Vec<CandidateForRanking>,
    max_results: usize,
) -> RankingOutput {
    rank_and_filter_zfp_rne_with_context(ast, candidates, max_results, None, false, false, Vec::new())
}

pub fn rank_and_filter_zfp_rne_with_context(
    ast: &QueryAst,
    candidates: Vec<CandidateForRanking>,
    max_results: usize,
    global_idf: Option<(usize, HashMap<String, usize>)>,
    debug: bool,
    query_expanded: bool,
    expanded_terms: Vec<String>,
) -> RankingOutput {
    let global_total_docs = global_idf.as_ref().map(|(n, _)| *n).unwrap_or(0);
    let global_df_map = global_idf.map(|(_, m)| m).unwrap_or_default();

    if candidates.is_empty() {
        return RankingOutput {
            ranked: Vec::new(),
            rejected_noise: 0,
            collapsed_duplicates: 0,
            debug_trace: if debug {
                Some(RankDebugTrace {
                    global_corpus_docs: global_total_docs,
                    query_expanded,
                    expanded_terms,
                    traces: Vec::new(),
                })
            } else {
                None
            },
        };
    }

    let query_terms = &ast.core_terms;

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

    let mut rejected_noise = 0usize;
    let mut debug_traces: Vec<UrlDebugTrace> = Vec::new();
    let mut pre_docs: Vec<PreDoc> = Vec::with_capacity(candidates.len());

    for cand in candidates {
        let title_str = cand.page.title.as_deref().unwrap_or("");
        let headings_str = cand.page.metadata.headings.join(" ");
        let body_str = cand.page.text.as_deref().unwrap_or("");
        let url_path = Url::parse(cand.page.final_url.as_deref().unwrap_or(&cand.url))
            .map(|u| u.path().to_string())
            .unwrap_or_default();

        let title_toks = tokenize_normalized(title_str);
        let heading_toks = tokenize_normalized(&headings_str);
        let body_toks = tokenize_normalized(body_str);

        // Enforce all hard search operators post-extraction BEFORE BM25F scoring
        if let Some(op_reason) = check_post_extraction_operators(ast, &cand, &title_toks, &body_toks)
        {
            rejected_noise += 1;
            if debug {
                debug_traces.push(UrlDebugTrace {
                    url: cand.url.clone(),
                    decision: "rejected".to_string(),
                    reason: op_reason.to_string(),
                    s_pre: round2(cand.pre_crawl_score),
                    bm25f_fields: None,
                    w_min: 0.0,
                    phrase_order: 0.0,
                    authority: 0.0,
                    freshness: 0.0,
                    final_score: 0.0,
                    simhash_cluster_leader: None,
                });
            }
            continue;
        }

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
        pre_docs.push(PreDoc {
            cand,
            title_toks,
            heading_toks,
            lead_toks,
            url_toks,
            body_toks,
            lead500_set,
            simhash,
        });
    }

    if pre_docs.is_empty() {
        return RankingOutput {
            ranked: Vec::new(),
            rejected_noise,
            collapsed_duplicates: 0,
            debug_trace: if debug {
                Some(RankDebugTrace {
                    global_corpus_docs: global_total_docs,
                    query_expanded,
                    expanded_terms,
                    traces: debug_traces,
                })
            } else {
                None
            },
        };
    }

    let n_docs = pre_docs.len() as f64;
    let avg_t = (pre_docs.iter().map(|d| d.title_toks.len()).sum::<usize>() as f64 / n_docs).max(1.0);
    let avg_h = (pre_docs.iter().map(|d| d.heading_toks.len()).sum::<usize>() as f64 / n_docs).max(1.0);
    let avg_l = (pre_docs.iter().map(|d| d.lead_toks.len()).sum::<usize>() as f64 / n_docs).max(1.0);
    let avg_u = (pre_docs.iter().map(|d| d.url_toks.len()).sum::<usize>() as f64 / n_docs).max(1.0);
    let avg_b = (pre_docs.iter().map(|d| d.body_toks.len()).sum::<usize>() as f64 / n_docs).max(1.0);

    let mut df_map: HashMap<&str, usize> = HashMap::new();
    for term in query_terms {
        let df = pre_docs
            .iter()
            .filter(|d| d.lead500_set.contains(term) || d.body_toks.iter().any(|x| x == term))
            .count();
        df_map.insert(term.as_str(), df);
    }

    const TAU_L: f64 = 0.18;
    const TAU_Q: f64 = 0.55;
    const K1: f64 = 1.2;

    struct ScoredDoc {
        pre: PreDoc,
        bm25f: f64,
        fields: Bm25fFieldScores,
        min_span: f64,
        phrase_order: f64,
        l_score: f64,
        q_struct: f64,
        authority: f64,
        freshness: f64,
        combined: f64,
        domain: String,
    }

    let mut survivors: Vec<ScoredDoc> = Vec::new();

    for pre in pre_docs {
        let tf_t = count_tf(&pre.title_toks);
        let tf_h = count_tf(&pre.heading_toks);
        let tf_l = count_tf(&pre.lead_toks);
        let tf_u = count_tf(&pre.url_toks);
        let tf_b = count_tf(&pre.body_toks);

        let mut bm25f = 0.0f64;
        let mut f_title = 0.0f64;
        let mut f_h1 = 0.0f64;
        let mut f_lead = 0.0f64;
        let mut f_url = 0.0f64;
        let mut f_body = 0.0f64;

        for term in query_terms {
            let batch_df = *df_map.get(term.as_str()).unwrap_or(&0) as f64;
            let batch_idf = ((n_docs - batch_df + 0.5) / (batch_df + 0.5) + 1.0).ln();

            let idf = if global_total_docs >= 10 {
                let g_df = *global_df_map.get(term.as_str()).unwrap_or(&0) as f64;
                let g_n = (global_total_docs as f64).max(g_df + 1.0);
                let g_idf = ((g_n - g_df + 0.5) / (g_df + 0.5) + 1.0).ln();
                0.55 * batch_idf + 0.45 * g_idf
            } else {
                batch_idf
            };

            let norm_tf = |tf: usize, w: f64, len: usize, avg: f64, b: f64| -> f64 {
                if tf == 0 {
                    return 0.0;
                }
                w * (tf as f64) / ((1.0 - b) + b * (len as f64 / avg))
            };

            let nt = norm_tf(*tf_t.get(term.as_str()).unwrap_or(&0), 4.5, pre.title_toks.len(), avg_t, 0.50);
            let nh = norm_tf(*tf_h.get(term.as_str()).unwrap_or(&0), 3.0, pre.heading_toks.len(), avg_h, 0.50);
            let nl = norm_tf(*tf_l.get(term.as_str()).unwrap_or(&0), 2.5, pre.lead_toks.len(), avg_l, 0.40);
            let nu = norm_tf(*tf_u.get(term.as_str()).unwrap_or(&0), 2.0, pre.url_toks.len(), avg_u, 0.30);
            let nb = norm_tf(*tf_b.get(term.as_str()).unwrap_or(&0), 1.0, pre.body_toks.len(), avg_b, 0.65);

            f_title += nt;
            f_h1 += nh;
            f_lead += nl;
            f_url += nu;
            f_body += nb;

            let pseudo_tf = nt + nh + nl + nu + nb;
            if pseudo_tf > 0.0 {
                bm25f += idf * (pseudo_tf / (K1 + pseudo_tf));
            }
        }

        let min_span = min_span_proximity_score(&pre.body_toks, query_terms);
        let phrase_order = compute_phrase_order_score(&pre.title_toks, &pre.body_toks, query_terms);
        let l_score = ((bm25f / (query_terms.len().max(1) as f64 * 1.4)).min(1.0) * 0.58
            + min_span * 0.27
            + phrase_order * 0.15)
            .clamp(0.0, 1.0);
        let q_struct = structural_integrity_score(&pre.cand.page);

        let entity_hits = query_terms
            .iter()
            .filter(|t| pre.lead500_set.contains(t.as_str()))
            .count();

        let domain = Url::parse(pre.cand.page.final_url.as_deref().unwrap_or(&pre.cand.url))
            .map(|u| normalize_host(&u))
            .unwrap_or_default();

        let is_pdf_or_official = pre.cand.page.method.contains("pdf")
            || domain.ends_with(".gov")
            || domain.ends_with(".gov.in")
            || domain.ends_with(".gov.uk")
            || domain.ends_with(".edu")
            || domain.starts_with("docs.");
        let recall_safety_net = is_pdf_or_official && entity_hits >= 1 && q_struct >= 0.45;

        let dual_fail = l_score < TAU_L && q_struct < TAU_Q;
        let topic_mismatch = !query_terms.is_empty() && entity_hits == 0;

        let fields = Bm25fFieldScores {
            title: round2(f_title),
            h1_h3: round2(f_h1),
            lead500: round2(f_lead),
            body: round2(f_body),
            url: round2(f_url),
        };

        let authority = deterministic_authority_score(&pre.cand, &domain);
        let freshness = deterministic_freshness_score(&pre.cand.page);

        if (dual_fail || topic_mismatch) && !recall_safety_net {
            rejected_noise += 1;
            if debug {
                let reason = if topic_mismatch {
                    "NEYMAN_PEARSON_TOPIC_MISMATCH_ZERO_LEAD_HITS"
                } else {
                    "NEYMAN_PEARSON_DUAL_THRESHOLD_FAIL"
                };
                debug_traces.push(UrlDebugTrace {
                    url: pre.cand.url.clone(),
                    decision: "rejected".to_string(),
                    reason: reason.to_string(),
                    s_pre: round2(pre.cand.pre_crawl_score),
                    bm25f_fields: Some(fields),
                    w_min: round2(min_span),
                    phrase_order: round2(phrase_order),
                    authority: round2(authority),
                    freshness: round2(freshness),
                    final_score: 0.0,
                    simhash_cluster_leader: None,
                });
            }
            continue;
        }

        let combined = (l_score * 56.0)
            + (q_struct * 16.0)
            + (authority * 12.0)
            + (freshness * 6.0)
            + (pre.cand.pre_crawl_score.min(100.0) * 0.10);

        survivors.push(ScoredDoc {
            pre,
            bm25f,
            fields,
            min_span,
            phrase_order,
            l_score,
            q_struct,
            authority,
            freshness,
            combined,
            domain,
        });
    }

    survivors.sort_by(|a, b| {
        b.combined
            .partial_cmp(&a.combined)
            .unwrap_or(std::cmp::Ordering::Equal)
    });

    // 64-bit Character 4-Gram SimHash Near-Duplicate Collapse (Hamming <= 3 bits)
    let mut deduped: Vec<ScoredDoc> = Vec::with_capacity(survivors.len());
    let mut collapsed_duplicates = 0usize;
    for doc in survivors {
        if let Some(leader) = deduped
            .iter()
            .find(|kept| hamming_distance(kept.pre.simhash, doc.pre.simhash) <= 3)
        {
            collapsed_duplicates += 1;
            if debug {
                debug_traces.push(UrlDebugTrace {
                    url: doc.pre.cand.url.clone(),
                    decision: "collapsed_duplicate".to_string(),
                    reason: "SIMHASH_HAMMING_LE_3".to_string(),
                    s_pre: round2(doc.pre.cand.pre_crawl_score),
                    bm25f_fields: Some(doc.fields),
                    w_min: round2(doc.min_span),
                    phrase_order: round2(doc.phrase_order),
                    authority: round2(doc.authority),
                    freshness: round2(doc.freshness),
                    final_score: round2(doc.combined),
                    simhash_cluster_leader: Some(leader.pre.cand.url.clone()),
                });
            }
        } else {
            deduped.push(doc);
        }
    }

    // Greedy MMR Domain-Diversity Reranking (lambda = 0.78 relevance, 0.22 diversity)
    // Enforces Wikipedia cap <= 2 (unless site:wikipedia.org) and general domain cap <= 3 when alternatives exist.
    const LAMBDA: f64 = 0.78;
    let explicit_wiki = ast
        .site_constraints
        .iter()
        .any(|s| s.contains("wikipedia.org"));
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
            let seen = *domain_counts.get(&doc.domain).unwrap_or(&0);
            let is_wiki = doc.domain.ends_with("wikipedia.org");
            if is_wiki && !explicit_wiki && seen >= 2 {
                continue;
            }
            if ast.site_constraints.is_empty() && seen >= 3 {
                continue;
            }
            let rel = doc.combined / max_score;
            let seen_dom = seen as f64;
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
        if debug {
            debug_traces.push(UrlDebugTrace {
                url: doc.pre.cand.url.clone(),
                decision: format!("ranked_{rank}"),
                reason: "PASSED_ZFP_RNE_AND_MMR".to_string(),
                s_pre: round2(doc.pre.cand.pre_crawl_score),
                bm25f_fields: Some(doc.fields),
                w_min: round2(doc.min_span),
                phrase_order: round2(doc.phrase_order),
                authority: round2(doc.authority),
                freshness: round2(doc.freshness),
                final_score: round2(doc.combined),
                simhash_cluster_leader: None,
            });
        }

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
            phrase_order_score: round2(doc.phrase_order),
            authority_score: round2(doc.authority),
            freshness_score: round2(doc.freshness),
            final_score: round2(doc.combined),
            simhash: format!("{:016x}", doc.pre.simhash),
            published_at: p.metadata.published_at.or(p.metadata.modified_at),
            language: p.language,
            content_type: p.content_type,
            method: p.method,
            word_count: p.word_count,
            quality: p.quality,
            text: p.text,
            compressed_text: p.compressed_text,
            compression: p.compression,
            citation_spans: p.citation_spans,
            page_diff: p.page_diff,
            exactness_certificate: None,
                zfba_lhc_report: None,
            warnings: p.warnings,
        });
    }

    RankingOutput {
        ranked: selected,
        rejected_noise,
        collapsed_duplicates,
        debug_trace: if debug {
            Some(RankDebugTrace {
                global_corpus_docs: global_total_docs,
                query_expanded,
                expanded_terms,
                traces: debug_traces,
            })
        } else {
            None
        },
    }
}

/// Exact bigram & trigram phrase-order scoring in Title + Lead Body (0.0..=1.0).
pub fn compute_phrase_order_score(
    title_toks: &[String],
    body_toks: &[String],
    query_terms: &[String],
) -> f64 {
    if query_terms.len() < 2 {
        return 0.0;
    }
    let lead_slice = &body_toks[..body_toks.len().min(600)];
    let mut bigrams_total = 0usize;
    let mut bigrams_hit = 0usize;
    for w in query_terms.windows(2) {
        bigrams_total += 1;
        let in_title = title_toks.windows(2).any(|tw| tw == w);
        let in_body = lead_slice.windows(2).any(|bw| bw == w);
        if in_title || in_body {
            bigrams_hit += 1;
        }
    }
    let mut trigrams_total = 0usize;
    let mut trigrams_hit = 0usize;
    if query_terms.len() >= 3 {
        for w in query_terms.windows(3) {
            trigrams_total += 1;
            let in_title = title_toks.windows(3).any(|tw| tw == w);
            let in_body = lead_slice.windows(3).any(|bw| bw == w);
            if in_title || in_body {
                trigrams_hit += 1;
            }
        }
    }
    let bi_ratio = bigrams_hit as f64 / bigrams_total.max(1) as f64;
    let tri_ratio = if trigrams_total > 0 {
        trigrams_hit as f64 / trigrams_total as f64
    } else {
        bi_ratio
    };
    (0.60 * bi_ratio + 0.40 * tri_ratio).clamp(0.0, 1.0)
}

/// Deterministic verifiable authority score: HTTPS, rel="canonical", .gov/.edu/docs paths, cross-engine consensus.
fn deterministic_authority_score(cand: &CandidateForRanking, domain: &str) -> f64 {
    let mut score = domain_authority(domain) * 0.60;
    let u_lower = cand.url.to_ascii_lowercase();
    if u_lower.starts_with("https://") {
        score += 0.10;
    }
    if cand.page.metadata.canonical_url.is_some() {
        score += 0.08;
    }
    if u_lower.contains("/docs/")
        || u_lower.contains("/rfc/")
        || u_lower.contains("/spec")
        || u_lower.contains("/reference/")
        || u_lower.contains("/releases/")
    {
        score += 0.10;
    }
    let consensus_boost = ((cand.providers.len().saturating_sub(1)) as f64 * 0.06).min(0.12);
    score += consensus_boost;
    score.clamp(0.0, 1.0)
}

/// Deterministic freshness score from schema.org `datePublished` / `dateModified` (0.0..=1.0).
fn deterministic_freshness_score(page: &ExtractedPage) -> f64 {
    let raw_date = page
        .metadata
        .modified_at
        .as_deref()
        .or(page.metadata.published_at.as_deref());
    let Some(date_str) = raw_date else {
        return 0.45;
    };
    let year = date_str
        .split(|c: char| !c.is_ascii_digit())
        .find_map(|tok| {
            if tok.len() == 4 {
                tok.parse::<i32>().ok().filter(|&y| (1995..=2035).contains(&y))
            } else {
                None
            }
        });
    let Some(y) = year else {
        return 0.45;
    };
    let current_year = chrono::Utc::now()
        .format("%Y")
        .to_string()
        .parse::<i32>()
        .unwrap_or(2026);
    let age_years = (current_year - y).max(0) as f64;
    (1.0 / (1.0 + 0.25 * age_years)).clamp(0.20, 1.0)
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
