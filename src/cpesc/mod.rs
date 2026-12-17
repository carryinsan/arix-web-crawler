use std::collections::{HashMap, HashSet};
use std::time::Instant;

use once_cell::sync::Lazy;
use regex::Regex;
use url::Url;

use crate::net::ssrf::normalize_host;
use crate::rank::{hamming_distance, tokenize_normalized};
use crate::search::ast::{normalize_unicode_lower, QueryAst};
use crate::search::gatekeeper::{
    contains_term_or_phrase, extract_iso_date, matches_site_constraints,
};
use crate::types::{
    CpescAuditEntry, CpescStageTimings, CpescSummary, ExactnessCertificate, RankedSource,
};

static RE_RFC: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)\brfc[\s\-_#]*(\d{3,5})\b").unwrap());
static RE_DOI: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"(?i)\b(10\.\d{4,9}/[^\s"'<>\]\)]+)"#).unwrap());
static RE_ARXIV: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)(?:arxiv[:/]|/abs/|/pdf/)(\d{4}\.\d{4,5})(?:v\d+)?").unwrap());
static RE_GH_REPO: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)github\.com/([a-z0-9_.-]+/[a-z0-9_.-]+)").unwrap()
});
static RE_TECH_ID: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)^(?:rfc\d+|cve-\d{4}-\d+|v?\d+\.\d+(?:\.\d+)?|[a-z0-9]+[-_][a-z0-9]+)$")
        .unwrap()
});

const RM3_MU: f64 = 1000.0;
const RM3_LAMBDA: f64 = 0.65;
const RM3_DRIFT_TAU: f64 = 0.45;
const PPR_DAMPING: f64 = 0.85;
const PPR_MAX_ITERS: usize = 30;
const MC_ALPHA: f64 = 0.15;
const MC_MAX_ITERS: usize = 40;

const STOPWORDS: &[&str] = &[
    "the", "and", "for", "that", "with", "this", "from", "are", "was", "were", "have", "has",
    "had", "not", "but", "you", "your", "all", "can", "will", "about", "into", "more", "other",
    "than", "then", "them", "these", "they", "their", "there", "what", "when", "where", "which",
    "while", "who", "how", "also", "been", "being", "between", "both", "each", "many", "most",
    "much", "must", "only", "over", "same", "should", "some", "such", "through", "under", "very",
    "would", "could", "using", "used", "use", "page", "site", "web", "http", "https", "www",
    "com", "org", "html", "click", "here", "read", "see", "new", "one", "two", "may", "our",
];

#[derive(Debug, Clone)]
pub struct Rm3Plan {
    pub triggered: bool,
    pub drift_ok: bool,
    pub drift_js: Option<f64>,
    pub expansion_terms: Vec<String>,
    pub pass2_query: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CpescOutput {
    pub results: Vec<RankedSource>,
    pub summary: CpescSummary,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum DfaState {
    Pass,
    Reject(&'static str),
    Unknown(&'static str),
    Unverified(&'static str),
}

impl DfaState {
    fn label(&self) -> String {
        match self {
            DfaState::Pass => "Pass".to_string(),
            DfaState::Reject(r) => format!("Reject:{r}"),
            DfaState::Unknown(r) => format!("Unknown:{r}"),
            DfaState::Unverified(r) => format!("Unverified:{r}"),
        }
    }
}

/// Maps correlated search surfaces to independent provider families so correlated feeds
/// (e.g., `bing` + `bing-rss`) cannot double-vote in Stage 4 KF-Consensus.
pub fn provider_family(provider: &str) -> String {
    match provider.to_ascii_lowercase().as_str() {
        "bing" | "bing-rss" | "bing_html" | "bing_rss" => "bing_family".to_string(),
        "brave" | "brave-html" => "brave_family".to_string(),
        "ddg" | "duckduckgo" => "ddg_family".to_string(),
        "google-news" | "google" => "google_family".to_string(),
        "github" | "github-repos" => "github_family".to_string(),
        "arxiv" | "crossref" | "openalex" | "semanticscholar" | "pubmed" => {
            "academic_family".to_string()
        }
        "wikipedia" | "wiki" => "wiki_family".to_string(),
        "hn-algolia" | "hackernews" | "stackexchange" => "community_family".to_string(),
        "mdn" | "pypi" | "crates" | "crates-io" | "npm" | "rfc-editor" | "w3c" | "ietf" => {
            "registry_docs_family".to_string()
        }
        "local-fts5" => "local_family".to_string(),
        "common-crawl" | "commoncrawl" => "archive_family".to_string(),
        "searxng" => "searxng_family".to_string(),
        other => other.to_string(),
    }
}

/// Addition A: Canonical Identity Resolver.
/// Extracts a normalized canonical identifier (RFC, DOI, arXiv, GitHub owner/repo, or canonical URL)
/// from a source's URL, title, and body lead.
pub fn resolve_canonical_id(src: &RankedSource) -> Option<String> {
    let url_l = src.final_url.to_ascii_lowercase();
    let title_l = src.title.to_ascii_lowercase();
    let lead: String = src
        .text
        .as_deref()
        .unwrap_or("")
        .chars()
        .take(1200)
        .collect::<String>()
        .to_ascii_lowercase();

    // 1. RFC identifier (check URL and title first)
    if let Some(cap) = RE_RFC.captures(&url_l).or_else(|| RE_RFC.captures(&title_l)) {
        if let Some(num) = cap.get(1) {
            return Some(format!("rfc:{}", num.as_str()));
        }
    }

    // 2. arXiv identifier
    if let Some(cap) = RE_ARXIV
        .captures(&url_l)
        .or_else(|| RE_ARXIV.captures(&title_l))
        .or_else(|| RE_ARXIV.captures(&lead))
    {
        if let Some(id) = cap.get(1) {
            return Some(format!("arxiv:{}", id.as_str()));
        }
    }

    // 3. DOI identifier
    if let Some(cap) = RE_DOI
        .captures(&url_l)
        .or_else(|| RE_DOI.captures(&lead))
    {
        if let Some(doi) = cap.get(1) {
            let clean = doi.as_str().trim_end_matches(['.', ',', ';', ')']);
            return Some(format!("doi:{clean}"));
        }
    }

    // 4. GitHub repository canonical identity (owner/repo)
    if let Some(cap) = RE_GH_REPO.captures(&url_l) {
        if let Some(repo) = cap.get(1) {
            let clean = repo.as_str().trim_end_matches(".git");
            if !clean.starts_with("search/") && !clean.starts_with("topics/") {
                return Some(format!("github:{clean}"));
            }
        }
    }

    None
}

fn parse_iso_days(iso: &str) -> Option<i64> {
    let clean = extract_iso_date(iso)?;
    let parts: Vec<&str> = clean.split('-').collect();
    if parts.len() != 3 {
        return None;
    }
    let y: i64 = parts[0].parse().ok()?;
    let m: i64 = parts[1].parse().ok()?;
    let d: i64 = parts[2].parse().ok()?;
    Some(y * 365 + m * 30 + d)
}

fn verify_source_dfa(ast: &QueryAst, src: &RankedSource) -> (DfaState, f64, bool, String) {
    let method = src.method.to_ascii_lowercase();
    let extraction_verified =
        src.word_count > 0 && method != "failed" && method != "discovery_metadata_only";

    let date_confidence = match src.published_at.as_deref().and_then(extract_iso_date) {
        Some(_) if extraction_verified => "Verified".to_string(),
        Some(_) => "Metadata".to_string(),
        None => "Missing".to_string(),
    };

    let title_lower = normalize_unicode_lower(&src.title);
    let body_text = src.text.as_deref().unwrap_or(&src.snippet);
    let full_lower = format!("{} {}", title_lower, normalize_unicode_lower(body_text));
    let title_toks = tokenize_normalized(&src.title);
    let body_toks = tokenize_normalized(body_text);
    let mut all_toks = Vec::with_capacity(title_toks.len() + body_toks.len());
    all_toks.extend_from_slice(&title_toks);
    all_toks.extend_from_slice(&body_toks);

    // Anchor coverage over quoted phrases + mandatory anchors + core terms
    let mut anchors: Vec<String> = Vec::new();
    anchors.extend(ast.quoted_phrases.iter().cloned());
    anchors.extend(ast.mandatory_anchors.iter().cloned());
    if anchors.is_empty() {
        anchors.extend(ast.core_terms.iter().cloned());
    }
    let anchor_coverage = if anchors.is_empty() {
        1.0
    } else {
        let matched = anchors
            .iter()
            .filter(|a| contains_term_or_phrase(&full_lower, &all_toks, a))
            .count();
        ((matched as f64 / anchors.len() as f64) * 1000.0).round() / 1000.0
    };

    // 1. Site constraint (checked BEFORE Unverified/Unknown so definite violators are always Reject)
    let final_host = Url::parse(&src.final_url)
        .ok()
        .map(|u| normalize_host(&u))
        .unwrap_or_else(|| src.domain.clone());
    if !matches_site_constraints(&final_host, &ast.site_constraints) {
        return (
            DfaState::Reject("SITE_MISMATCH"),
            anchor_coverage,
            true,
            date_confidence,
        );
    }

    // 2. intitle:
    if !ast.intitle_constraints.is_empty()
        && ast
            .intitle_constraints
            .iter()
            .any(|it| !contains_term_or_phrase(&title_lower, &title_toks, it))
    {
        return (
            DfaState::Reject("INTITLE_MISMATCH"),
            anchor_coverage,
            true,
            date_confidence,
        );
    }

    // 3. Quoted phrases & mandatory anchors
    if ast
        .quoted_phrases
        .iter()
        .any(|p| !full_lower.contains(&normalize_unicode_lower(p)))
    {
        return (
            DfaState::Reject("QUOTED_PHRASE_MISSING"),
            anchor_coverage,
            true,
            date_confidence,
        );
    }
    if ast
        .mandatory_anchors
        .iter()
        .any(|a| !full_lower.contains(&normalize_unicode_lower(a)))
    {
        return (
            DfaState::Reject("MANDATORY_ANCHOR_MISSING"),
            anchor_coverage,
            true,
            date_confidence,
        );
    }

    // 4. Exclusions
    if ast
        .exclusions
        .iter()
        .any(|ex| contains_term_or_phrase(&full_lower, &all_toks, ex))
    {
        return (
            DfaState::Reject("EXCLUSION_VIOLATION"),
            anchor_coverage,
            true,
            date_confidence,
        );
    }

    // 5. Recursive-descent Boolean AST
    if let Some(ref expr) = ast.boolean_expr {
        if !expr.evaluate(&full_lower, &all_toks) {
            return (
                DfaState::Reject("BOOLEAN_MISMATCH"),
                anchor_coverage,
                true,
                date_confidence,
            );
        }
    }

    // 6. Date bounds (missing date when date filter requested -> Unknown, never silently Pass)
    if ast.before_date.is_some() || ast.after_date.is_some() {
        let Some(iso) = src.published_at.as_deref().and_then(extract_iso_date) else {
            return (
                DfaState::Unknown("DATE_MISSING"),
                anchor_coverage,
                true,
                date_confidence,
            );
        };
        if let Some(ref before) = ast.before_date {
            if iso.as_str() >= before.as_str() {
                return (
                    DfaState::Reject("BEFORE_DATE_VIOLATION"),
                    anchor_coverage,
                    true,
                    date_confidence,
                );
            }
        }
        if let Some(ref after) = ast.after_date {
            if iso.as_str() <= after.as_str() {
                return (
                    DfaState::Reject("AFTER_DATE_VIOLATION"),
                    anchor_coverage,
                    true,
                    date_confidence,
                );
            }
        }
    }

    // 7. Explicit language enforcement (Unknown if missing, Reject if mismatch)
    if let Some(ref req_lang) = ast.explicit_language {
        let page_lang = src
            .language
            .as_deref()
            .and_then(|l| l.trim().split(['-', '_']).next())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        if page_lang.is_empty() {
            return (
                DfaState::Unknown("LANGUAGE_UNKNOWN"),
                anchor_coverage,
                extraction_verified,
                date_confidence,
            );
        }
        if page_lang != *req_lang {
            return (
                DfaState::Reject("LANGUAGE_MISMATCH"),
                anchor_coverage,
                extraction_verified,
                date_confidence,
            );
        }
    }

    if !extraction_verified {
        return (
            DfaState::Unverified("EXTRACTION_UNVERIFIED"),
            anchor_coverage,
            false,
            date_confidence,
        );
    }

    (DfaState::Pass, anchor_coverage, true, date_confidence)
}

/// Stage 2: RM3-Anchored Pseudo-Relevance Feedback with Dirichlet smoothing (lambda = 0.65)
/// and Jensen-Shannon divergence drift failsafe (|D_k*| < 3 or D_JS > 0.45 aborts Pass-2).
pub fn compute_rm3_expansion(ast: &QueryAst, sources: &[RankedSource]) -> Rm3Plan {
    // Never expand exact quoted phrases or when fewer than 3 DFA-Strict verified docs exist
    let verified: Vec<&RankedSource> = sources
        .iter()
        .filter(|s| verify_source_dfa(ast, s).0 == DfaState::Pass)
        .take(5)
        .collect();

    if verified.len() < 3 || ast.core_terms.is_empty() {
        return Rm3Plan {
            triggered: false,
            drift_ok: true,
            drift_js: None,
            expansion_terms: Vec::new(),
            pass2_query: None,
        };
    }

    let stopset: HashSet<&str> = STOPWORDS.iter().copied().collect();
    let orig_set: HashSet<String> = ast.core_terms.iter().cloned().collect();
    let quoted_tokens: HashSet<String> = ast
        .quoted_phrases
        .iter()
        .flat_map(|p| tokenize_normalized(p))
        .collect();

    // Tokenize top-k verified docs and compute collection term frequencies
    let mut doc_toks: Vec<Vec<String>> = Vec::with_capacity(verified.len());
    let mut coll_tf: HashMap<String, usize> = HashMap::new();
    let mut total_coll_len = 0usize;

    for doc in &verified {
        let text = doc.text.as_deref().unwrap_or(&doc.snippet);
        let toks = tokenize_normalized(&format!("{} {}", doc.title, text));
        total_coll_len += toks.len();
        for t in &toks {
            *coll_tf.entry(t.clone()).or_insert(0) += 1;
        }
        doc_toks.push(toks);
    }

    if total_coll_len == 0 {
        return Rm3Plan {
            triggered: false,
            drift_ok: true,
            drift_js: None,
            expansion_terms: Vec::new(),
            pass2_query: None,
        };
    }

    // Compute normalized query likelihood P~(q | d) using Dirichlet smoothing
    let mut log_liks: Vec<f64> = Vec::with_capacity(doc_toks.len());
    for toks in &doc_toks {
        let d_len = toks.len() as f64;
        let mut tf_map: HashMap<&str, usize> = HashMap::new();
        for t in toks {
            *tf_map.entry(t.as_str()).or_insert(0) += 1;
        }
        let mut ll = 0.0f64;
        for qt in &ast.core_terms {
            let tf = *tf_map.get(qt.as_str()).unwrap_or(&0) as f64;
            let p_c = (*coll_tf.get(qt).unwrap_or(&0) as f64 + 0.5)
                / (total_coll_len as f64 + 1.0);
            let p_d = (tf + RM3_MU * p_c) / (d_len + RM3_MU);
            ll += p_d.max(1e-12).ln();
        }
        log_liks.push(ll);
    }

    let max_ll = log_liks
        .iter()
        .copied()
        .fold(f64::NEG_INFINITY, f64::max);
    let exp_weights: Vec<f64> = log_liks.iter().map(|ll| (ll - max_ll).exp()).collect();
    let sum_w: f64 = exp_weights.iter().sum::<f64>().max(1e-12);
    let doc_weights: Vec<f64> = exp_weights.iter().map(|w| w / sum_w).collect();

    // RM1 feedback model over candidate terms (stopwords removed, technical IDs preserved)
    let mut rm1: HashMap<String, f64> = HashMap::new();
    for (idx, toks) in doc_toks.iter().enumerate() {
        let d_len = toks.len().max(1) as f64;
        let mut tf_map: HashMap<&str, usize> = HashMap::new();
        for t in toks {
            if t.len() < 3 || stopset.contains(t.as_str()) {
                continue;
            }
            if t.chars().all(|c| c.is_ascii_digit()) && t.len() != 4 {
                continue;
            }
            *tf_map.entry(t.as_str()).or_insert(0) += 1;
        }
        for (term, tf) in tf_map {
            let boost = if RE_TECH_ID.is_match(term) { 1.35 } else { 1.0 };
            let p_w_d = (tf as f64 / d_len) * boost;
            *rm1.entry(term.to_string()).or_insert(0.0) += doc_weights[idx] * p_w_d;
        }
    }

    let rm1_sum: f64 = rm1.values().sum::<f64>().max(1e-12);
    for v in rm1.values_mut() {
        *v /= rm1_sum;
    }

    // Original uniform query model P_orig
    let mut p_orig: HashMap<String, f64> = HashMap::new();
    let orig_w = 1.0 / ast.core_terms.len() as f64;
    for qt in &ast.core_terms {
        *p_orig.entry(qt.clone()).or_insert(0.0) += orig_w;
    }

    // Interpolated RM3 model: P_RM3(w) = lambda * P_orig(w) + (1 - lambda) * P_RM1(w)
    let mut vocab: HashSet<String> = p_orig.keys().cloned().collect();
    let mut rm1_sorted: Vec<(String, f64)> = rm1.into_iter().collect();
    rm1_sorted.sort_by(|a, b| {
        b.1.partial_cmp(&a.1)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.0.cmp(&b.0))
    });
    let top_rm1: HashMap<String, f64> = rm1_sorted.iter().take(12).cloned().collect();
    let top_rm1_sum: f64 = top_rm1.values().sum::<f64>().max(1e-12);
    for k in top_rm1.keys() {
        vocab.insert(k.clone());
    }

    let mut p_rm3: HashMap<String, f64> = HashMap::new();
    for w in &vocab {
        let po = *p_orig.get(w).unwrap_or(&0.0);
        let pr = *top_rm1.get(w).unwrap_or(&0.0) / top_rm1_sum;
        p_rm3.insert(w.clone(), RM3_LAMBDA * po + (1.0 - RM3_LAMBDA) * pr);
    }

    // Normalized Jensen-Shannon divergence D_JS(P_RM1 || P_orig) / ln(2) in [0, 1]
    let _ = &p_rm3;
    let mut js = 0.0f64;
    for w in &vocab {
        let p = *top_rm1.get(w).unwrap_or(&0.0) / top_rm1_sum;
        let q = *p_orig.get(w).unwrap_or(&0.0);
        let m = 0.5 * (p + q);
        if p > 1e-12 && m > 1e-12 {
            js += 0.5 * p * (p / m).ln();
        }
        if q > 1e-12 && m > 1e-12 {
            js += 0.5 * q * (q / m).ln();
        }
    }
    let js_norm = ((js / std::f64::consts::LN_2).clamp(0.0, 1.0) * 10000.0).round() / 10000.0;

    if js_norm > RM3_DRIFT_TAU {
        return Rm3Plan {
            triggered: false,
            drift_ok: false,
            drift_js: Some(js_norm),
            expansion_terms: Vec::new(),
            pass2_query: None,
        };
    }

    // Pick top 3 non-original, non-quoted expansion terms
    let expansion_terms: Vec<String> = rm1_sorted
        .into_iter()
        .filter(|(t, _)| !orig_set.contains(t) && !quoted_tokens.contains(t))
        .take(3)
        .map(|(t, _)| t)
        .collect();

    if expansion_terms.is_empty() {
        return Rm3Plan {
            triggered: false,
            drift_ok: true,
            drift_js: Some(js_norm),
            expansion_terms: Vec::new(),
            pass2_query: None,
        };
    }

    let pass2_query = format!("{} {}", ast.cleaned_query, expansion_terms.join(" "));
    Rm3Plan {
        triggered: true,
        drift_ok: true,
        drift_js: Some(js_norm),
        expansion_terms,
        pass2_query: Some(pass2_query),
    }
}

fn is_known_aggregator(domain: &str) -> bool {
    const AGGS: &[&str] = &[
        "news.ycombinator.com",
        "reddit.com",
        "medium.com",
        "dev.to",
        "stackoverflow.com",
        "stackexchange.com",
        "quora.com",
        "towardsdatascience.com",
        "geeksforgeeks.org",
        "wikipedia.org",
    ];
    AGGS.iter()
        .any(|a| domain == *a || domain.ends_with(&format!(".{a}")))
}

fn is_known_official_mirror(domain: &str, canonical_id: Option<&str>) -> bool {
    if domain == "datatracker.ietf.org"
        || domain == "doi.org"
        || domain == "dx.doi.org"
        || domain.starts_with("mirror.")
    {
        return true;
    }
    if let Some(cid) = canonical_id {
        if cid.starts_with("rfc:") && domain.contains("ietf.org") && domain != "rfc-editor.org" {
            return true;
        }
    }
    false
}

fn is_canonical_authority(domain: &str, canonical_id: Option<&str>) -> bool {
    if let Some(cid) = canonical_id {
        if cid.starts_with("rfc:") && (domain == "rfc-editor.org" || domain.ends_with(".rfc-editor.org")) {
            return true;
        }
        if cid.starts_with("arxiv:") && (domain == "arxiv.org" || domain.ends_with(".arxiv.org")) {
            return true;
        }
        if cid.starts_with("github:") && domain == "github.com" {
            return true;
        }
    }
    domain.starts_with("docs.")
        || domain.ends_with(".gov")
        || domain.ends_with(".edu")
        || domain == "developer.mozilla.org"
        || domain == "doc.rust-lang.org"
        || domain == "w3.org"
}

/// Runs Algorithm 6: Canonical Provenance & Exact-Source Consensus Engine (CP-ESC)
/// as a strictly additive post-retrieval layer over ZFP-RNE ranked sources.
pub fn run_cpesc(
    ast: &QueryAst,
    zfp_ranked: Vec<RankedSource>,
    rm3_plan: Option<&Rm3Plan>,
    pass2_used: bool,
    debug: bool,
) -> CpescOutput {
    let t_total = Instant::now();
    let mut timings = CpescStageTimings::default();

    if zfp_ranked.is_empty() {
        let replay_hash = compute_replay_hash(&ast.raw_query, 3, &[]);
        return CpescOutput {
            results: Vec::new(),
            summary: CpescSummary {
                enabled: true,
                fallback_tier: 3,
                verification_status: "verification_unavailable".to_string(),
                pass2_triggered: pass2_used,
                pass2_drift_js: rm3_plan.and_then(|r| r.drift_js),
                pass2_expansion_terms: rm3_plan
                    .map(|r| r.expansion_terms.clone())
                    .unwrap_or_default(),
                canonical_clusters: 0,
                provider_families_count: 0,
                stage_timings_ms: timings,
                replay_hash,
                audit_trace: Vec::new(),
            },
        };
    }

    // =========================================================================
    // STAGE 1: DFA-Strict Verification
    // =========================================================================
    let t1 = Instant::now();
    struct Stage1Item {
        src: RankedSource,
        state: DfaState,
        anchor_coverage: f64,
        extraction_verified: bool,
        date_confidence: String,
    }

    let mut stage1_items: Vec<Stage1Item> = Vec::with_capacity(zfp_ranked.len());
    let mut any_unknown_or_unverified = false;

    for src in zfp_ranked {
        let (state, anchor_coverage, extraction_verified, date_confidence) =
            verify_source_dfa(ast, &src);
        // Structural rule: failing predicates are NEVER promoted
        if matches!(state, DfaState::Reject(_)) {
            continue;
        }
        if !matches!(state, DfaState::Pass) {
            any_unknown_or_unverified = true;
        }
        stage1_items.push(Stage1Item {
            src,
            state,
            anchor_coverage,
            extraction_verified,
            date_confidence,
        });
    }
    timings.stage1_dfa_ms = t1.elapsed().as_millis();

    if stage1_items.is_empty() {
        timings.total_cpesc_ms = t_total.elapsed().as_millis();
        let replay_hash = compute_replay_hash(&ast.raw_query, 3, &[]);
        return CpescOutput {
            results: Vec::new(),
            summary: CpescSummary {
                enabled: true,
                fallback_tier: 3,
                verification_status: "verification_unavailable".to_string(),
                pass2_triggered: pass2_used,
                pass2_drift_js: rm3_plan.and_then(|r| r.drift_js),
                pass2_expansion_terms: rm3_plan
                    .map(|r| r.expansion_terms.clone())
                    .unwrap_or_default(),
                canonical_clusters: 0,
                provider_families_count: 0,
                stage_timings_ms: timings,
                replay_hash,
                audit_trace: Vec::new(),
            },
        };
    }

    // Stage 2 timing (computed externally when Pass-2 ran, or evaluated locally if rm3_plan is None)
    let t2 = Instant::now();
    let local_rm3 = if rm3_plan.is_none() {
        let srcs: Vec<RankedSource> = stage1_items.iter().map(|i| i.src.clone()).collect();
        Some(compute_rm3_expansion(ast, &srcs))
    } else {
        None
    };
    let effective_rm3 = rm3_plan.or(local_rm3.as_ref());
    timings.stage2_rm3_ms = t2.elapsed().as_millis();

    let n = stage1_items.len();

    // =========================================================================
    // STAGE 3: OrigSource-Flow + Canonical Identity Resolver + Evidence-Based Classification
    // =========================================================================
    let t3 = Instant::now();
    let canonical_ids: Vec<Option<String>> = stage1_items
        .iter()
        .map(|it| resolve_canonical_id(&it.src))
        .collect();
    let parsed_dates: Vec<Option<i64>> = stage1_items
        .iter()
        .map(|it| it.src.published_at.as_deref().and_then(parse_iso_days))
        .collect();
    let simhashes: Vec<u64> = stage1_items
        .iter()
        .map(|it| u64::from_str_radix(&it.src.simhash, 16).unwrap_or(0))
        .collect();

    // Group into canonical clusters
    let mut cluster_id: Vec<usize> = (0..n).collect();
    for i in 0..n {
        for j in (i + 1)..n {
            let same_cid = canonical_ids[i].is_some() && canonical_ids[i] == canonical_ids[j];
            let near_sim = simhashes[i] != 0
                && simhashes[j] != 0
                && hamming_distance(simhashes[i], simhashes[j]) <= 6;
            if same_cid || near_sim {
                let target = cluster_id[i];
                let old = cluster_id[j];
                for c in &mut cluster_id {
                    if *c == old {
                        *c = target;
                    }
                }
            }
        }
    }
    let unique_clusters: HashSet<usize> = cluster_id.iter().copied().collect();
    let canonical_clusters = unique_clusters.len();

    // Cluster sizes + earliest date per cluster: t_min,cluster
    let mut cluster_sizes: HashMap<usize, usize> = HashMap::new();
    for &c in &cluster_id {
        *cluster_sizes.entry(c).or_insert(0) += 1;
    }
    let mut cluster_min_date: HashMap<usize, i64> = HashMap::new();
    for i in 0..n {
        if let Some(d) = parsed_dates[i] {
            cluster_min_date
                .entry(cluster_id[i])
                .and_modify(|cur| {
                    if d < *cur {
                        *cur = d;
                    }
                })
                .or_insert(d);
        }
    }

    // Build directed provenance edges u -> v (u cites/derives from v)
    let mut edges: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut in_degree = vec![0usize; n];
    let mut total_edges = 0usize;

    for u in 0..n {
        let u_body = stage1_items[u]
            .src
            .text
            .as_deref()
            .unwrap_or(&stage1_items[u].src.snippet)
            .to_ascii_lowercase();
        for v in 0..n {
            if u == v {
                continue;
            }
            let v_url_l = stage1_items[v].src.final_url.to_ascii_lowercase();
            let v_domain_l = stage1_items[v].src.domain.to_ascii_lowercase();
            let mut cites = false;

            // Direct URL citation in body
            if v_url_l.len() > 12 && u_body.contains(&v_url_l) {
                cites = true;
            }
            // Same canonical cluster where v is canonical authority or strictly earlier
            if !cites && cluster_id[u] == cluster_id[v] {
                let v_is_auth =
                    is_canonical_authority(&v_domain_l, canonical_ids[v].as_deref());
                let u_is_auth = is_canonical_authority(
                    &stage1_items[u].src.domain,
                    canonical_ids[u].as_deref(),
                );
                if v_is_auth && !u_is_auth {
                    cites = true;
                } else if let (Some(tu), Some(tv)) = (parsed_dates[u], parsed_dates[v]) {
                    if tv < tu {
                        cites = true;
                    }
                }
            }
            // Aggregator referencing non-aggregator domain in body
            if !cites
                && is_known_aggregator(&stage1_items[u].src.domain)
                && !is_known_aggregator(&v_domain_l)
                && v_domain_l.len() > 4
                && u_body.contains(&v_domain_l)
            {
                cites = true;
            }

            if cites {
                edges[u].push(v);
                in_degree[v] += 1;
                total_edges += 1;
            }
        }
    }

    // Bounded Personalized PageRank (d = 0.85, max 30 iterations)
    let mut ppr = vec![1.0 / n as f64; n];
    if n > 1 && total_edges > 0 {
        // Teleport prior favors canonical authorities & earliest dated docs
        let mut prior = vec![1.0; n];
        for i in 0..n {
            if is_canonical_authority(&stage1_items[i].src.domain, canonical_ids[i].as_deref()) {
                prior[i] += 1.5;
            }
            if let (Some(t), Some(&t_min)) = (parsed_dates[i], cluster_min_date.get(&cluster_id[i])) {
                let delta_days = (t - t_min).max(0) as f64;
                prior[i] += (-delta_days / 365.0).exp();
            }
        }
        let prior_sum: f64 = prior.iter().sum::<f64>().max(1e-12);
        for p in &mut prior {
            *p /= prior_sum;
        }

        for _ in 0..PPR_MAX_ITERS {
            let mut next = vec![0.0; n];
            let mut dangling = 0.0;
            for u in 0..n {
                if edges[u].is_empty() {
                    dangling += ppr[u];
                } else {
                    let share = PPR_DAMPING * ppr[u] / edges[u].len() as f64;
                    for &v in &edges[u] {
                        next[v] += share;
                    }
                }
            }
            let mut diff = 0.0;
            for i in 0..n {
                next[i] += (1.0 - PPR_DAMPING) * prior[i] + PPR_DAMPING * dangling * prior[i];
                diff += (next[i] - ppr[i]).abs();
            }
            ppr = next;
            if diff < 1e-5 {
                break;
            }
        }
    }

    let max_ppr = ppr.iter().copied().fold(0.0f64, f64::max).max(1e-9);
    let mut roles: Vec<String> = Vec::with_capacity(n);
    let mut origin_confidences: Vec<f64> = Vec::with_capacity(n);

    for i in 0..n {
        let dom = stage1_items[i].src.domain.as_str();
        let cid = canonical_ids[i].as_deref();
        let norm_ppr = (ppr[i] / max_ppr).clamp(0.0, 1.0);

        // Corrected temporal originality: delta_t_earliest = max(0, t(v) - t_min,cluster)
        let temporal_orig = match (parsed_dates[i], cluster_min_date.get(&cluster_id[i])) {
            (Some(t), Some(&t_min)) => {
                let delta_days = (t - t_min).max(0) as f64;
                (-delta_days / 180.0).exp()
            }
            _ => 0.5,
        };

        let role = if is_known_official_mirror(dom, cid) {
            "OfficialMirror"
        } else if is_known_aggregator(dom) {
            "Aggregator"
        } else if is_canonical_authority(dom, cid)
            || (in_degree[i] > 0 && edges[i].is_empty())
        {
            "Primary"
        } else if !edges[i].is_empty() {
            "Secondary"
        } else if cid.is_some() || (*cluster_sizes.get(&cluster_id[i]).unwrap_or(&1) >= 2 && parsed_dates[i].is_some()) {
            if temporal_orig >= 0.95 && edges[i].is_empty() {
                "Primary"
            } else {
                "Secondary"
            }
        } else {
            "Unknown"
        };

        let role_base = match role {
            "Primary" => 0.85,
            "OfficialMirror" => 0.78,
            "Secondary" => 0.52,
            "Aggregator" => 0.35,
            _ => 0.40,
        };
        let conf = ((0.50 * role_base + 0.30 * norm_ppr + 0.20 * temporal_orig).clamp(0.0, 1.0)
            * 1000.0)
            .round()
            / 1000.0;
        roles.push(role.to_string());
        origin_confidences.push(conf);
    }
    timings.stage3_provenance_ms = t3.elapsed().as_millis();

    // =========================================================================
    // STAGE 4: Correlated-Family Markov Chain Consensus (KF-Consensus)
    // =========================================================================
    let t4 = Instant::now();
    let item_families: Vec<Vec<String>> = stage1_items
        .iter()
        .map(|it| {
            let mut fams: Vec<String> = it
                .src
                .providers
                .iter()
                .map(|p| provider_family(p))
                .collect::<HashSet<_>>()
                .into_iter()
                .collect();
            fams.sort();
            fams
        })
        .collect();

    let all_families: HashSet<String> = item_families
        .iter()
        .flat_map(|fs| fs.iter().cloned())
        .collect();
    let provider_families_count = all_families.len();

    // Composite signal per item per family (ZFP-RNE base + independent family support + origin boost)
    let max_zfp = stage1_items
        .iter()
        .map(|it| it.src.final_score)
        .fold(0.0f64, f64::max)
        .max(1e-6);

    let item_strength: Vec<f64> = (0..n)
        .map(|i| {
            let zfp_norm = stage1_items[i].src.final_score / max_zfp;
            let fam_bonus = (item_families[i].len() as f64).ln_1p() * 0.12;
            let orig_bonus = match roles[i].as_str() {
                "Primary" => 0.08 * origin_confidences[i],
                "OfficialMirror" => 0.05 * origin_confidences[i],
                "Aggregator" => -0.04,
                _ => 0.0,
            };
            let pass_bonus = if stage1_items[i].state == DfaState::Pass {
                0.05
            } else {
                0.0
            };
            (zfp_norm + fam_bonus + orig_bonus + pass_bonus).max(0.001)
        })
        .collect();

    // Build ergodic pairwise win transition matrix M[i][j] (probability of moving from i to better j)
    let mut pi = vec![1.0 / n as f64; n];
    if n > 1 {
        // Dwork MC4-style pairwise transition matrix with self-retention diagonal
        let mut trans = vec![vec![0.0f64; n]; n];
        for i in 0..n {
            let mut row_sum = 0.0;
            let mut self_wins = 0.0;
            for j in 0..n {
                if i == j {
                    continue;
                }
                let mut wins_j = 0.0f64;
                let mut wins_i = 0.0f64;
                for fam in &all_families {
                    let i_in = item_families[i].contains(fam);
                    let j_in = item_families[j].contains(fam);
                    if j_in && !i_in {
                        wins_j += 0.5;
                    } else if i_in && !j_in {
                        wins_i += 0.5;
                    } else if i_in && j_in {
                        if item_strength[j] > item_strength[i] {
                            wins_j += 0.75;
                        } else if item_strength[i] > item_strength[j] {
                            wins_i += 0.75;
                        }
                    }
                }
                if item_strength[j] > item_strength[i] {
                    wins_j += 1.5 + 2.0 * (item_strength[j] - item_strength[i]);
                } else if item_strength[i] > item_strength[j] {
                    wins_i += 1.5 + 2.0 * (item_strength[i] - item_strength[j]);
                }
                if wins_j > wins_i {
                    let net = wins_j - wins_i;
                    trans[i][j] = net;
                    row_sum += net;
                } else {
                    self_wins += (wins_i - wins_j).max(0.5);
                }
            }
            trans[i][i] = self_wins.max(0.5);
            row_sum += trans[i][i];
            for j in 0..n {
                trans[i][j] = (1.0 - MC_ALPHA) * (trans[i][j] / row_sum)
                    + MC_ALPHA * (1.0 / n as f64);
            }
        }

        // Bounded power iteration: pi_{t+1} = pi_t * M
        for _ in 0..MC_MAX_ITERS {
            let mut next = vec![0.0f64; n];
            for i in 0..n {
                let p_i = pi[i];
                for j in 0..n {
                    next[j] += p_i * trans[i][j];
                }
            }
            let sum_n: f64 = next.iter().sum::<f64>().max(1e-12);
            let mut diff = 0.0;
            for j in 0..n {
                next[j] /= sum_n;
                diff += (next[j] - pi[j]).abs();
            }
            pi = next;
            if diff < 1e-6 {
                break;
            }
        }
    }

    // Deterministic tie-breaking: (stationary_prob DESC, zfp_rne_final_score DESC, url ASC)
    let mut order: Vec<usize> = (0..n).collect();
    order.sort_by(|&a, &b| {
        pi[b]
            .partial_cmp(&pi[a])
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| {
                stage1_items[b]
                    .src
                    .final_score
                    .partial_cmp(&stage1_items[a].src.final_score)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| stage1_items[a].src.url.cmp(&stage1_items[b].src.url))
    });
    timings.stage4_consensus_ms = t4.elapsed().as_millis();

    // =========================================================================
    // STAGE 5: Exactness Certificate (10 fields) + 4-Tier Fallback + Audit/Replay
    // =========================================================================
    let t5 = Instant::now();
    let drift_ok = effective_rm3.map(|r| r.drift_ok).unwrap_or(true);
    let fallback_tier: u8 = if !drift_ok {
        2
    } else if total_edges == 0 && canonical_ids.iter().all(|c| c.is_none()) {
        1
    } else {
        0
    };

    let verification_status = if any_unknown_or_unverified {
        "partial_unknown".to_string()
    } else {
        "verified".to_string()
    };

    let mut final_results: Vec<RankedSource> = Vec::with_capacity(n);
    let mut audit_trace: Vec<CpescAuditEntry> = Vec::new();
    let mut replay_items: Vec<(String, String, usize)> = Vec::with_capacity(n);

    for (pos, &idx) in order.iter().enumerate() {
        let consensus_rank = pos + 1;
        let next_pi = order.get(pos + 1).map(|&ni| pi[ni]).unwrap_or(0.0);
        let consensus_margin = (((pi[idx] - next_pi).max(0.0)) * 10000.0).round() / 10000.0;

        let cert = ExactnessCertificate {
            predicate_pass: stage1_items[idx].state == DfaState::Pass,
            anchor_coverage: stage1_items[idx].anchor_coverage,
            provenance_role: roles[idx].clone(),
            origin_confidence: origin_confidences[idx],
            consensus_rank,
            consensus_margin,
            pass2_used,
            pass2_drift_ok: drift_ok,
            extraction_verified: stage1_items[idx].extraction_verified,
            date_confidence: stage1_items[idx].date_confidence.clone(),
        };

        let mut src = stage1_items[idx].src.clone();
        src.rank = consensus_rank;
        src.exactness_certificate = Some(cert);

        replay_items.push((src.url.clone(), roles[idx].clone(), consensus_rank));
        if debug {
            audit_trace.push(CpescAuditEntry {
                url: src.url.clone(),
                predicate_status: stage1_items[idx].state.label(),
                canonical_id: canonical_ids[idx].clone(),
                provenance_role: roles[idx].clone(),
                origin_ppr: (ppr[idx] * 10000.0).round() / 10000.0,
                consensus_prob: (pi[idx] * 10000.0).round() / 10000.0,
                provider_families: item_families[idx].clone(),
            });
        }
        final_results.push(src);
    }

    timings.stage5_certificate_ms = t5.elapsed().as_millis();
    timings.total_cpesc_ms = t_total.elapsed().as_millis();

    let replay_hash = compute_replay_hash(&ast.raw_query, fallback_tier, &replay_items);

    CpescOutput {
        results: final_results,
        summary: CpescSummary {
            enabled: true,
            fallback_tier,
            verification_status,
            pass2_triggered: pass2_used,
            pass2_drift_js: effective_rm3.and_then(|r| r.drift_js),
            pass2_expansion_terms: effective_rm3
                .map(|r| r.expansion_terms.clone())
                .unwrap_or_default(),
            canonical_clusters,
            provider_families_count,
            stage_timings_ms: timings,
            replay_hash,
            audit_trace,
        },
    }
}

fn compute_replay_hash(
    query: &str,
    fallback_tier: u8,
    items: &[(String, String, usize)],
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(query.as_bytes());
    hasher.update(b"|tier:");
    hasher.update(fallback_tier.to_string().as_bytes());
    for (url, role, rank) in items {
        hasher.update(b"|");
        hasher.update(rank.to_string().as_bytes());
        hasher.update(b":");
        hasher.update(role.as_bytes());
        hasher.update(b":");
        hasher.update(url.as_bytes());
    }
    let digest = hasher.finalize().to_hex();
    digest[..16].to_string()
}
