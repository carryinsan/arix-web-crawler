use std::collections::HashSet;

use once_cell::sync::Lazy;
use regex::Regex;

use crate::types::IntentVector;

static QUOTED_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r#""([^"]{2,120})""#).unwrap());
static SITE_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)\bsite:([a-z0-9.\-]+)").unwrap());
static FILETYPE_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)\b(?:filetype|ext):([a-z0-9]{2,8})").unwrap());
static EXCLUDE_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?:^|\s)-([a-zA-Z0-9_\-]{2,40})").unwrap());
static TECH_ANCHOR_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\b(?:CVE-\d{4}-\d{4,7}|RFC\s?\d{3,5}|v?\d+\.\d+(?:\.\d+)?)\b").unwrap()
});
static YEAR_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"\b(202[0-9]|2030)\b").unwrap());
static PROPER_NOUN_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"\b[A-Z][a-z]{2,}\b").unwrap());

static STOPWORDS: Lazy<HashSet<&'static str>> = Lazy::new(|| {
    [
        "a", "an", "the", "and", "or", "of", "to", "in", "on", "for", "with", "from", "by", "as",
        "at", "is", "are", "was", "were", "be", "been", "being", "this", "that", "these", "those",
        "what", "when", "where", "how", "why", "who", "which", "about", "into", "near", "over",
        "under", "than", "then", "during", "through", "please", "show", "find", "give", "tell",
        "me", "can", "you", "i", "we", "it", "its", "their", "our", "your", "my", "more",
        "information", "info", "details", "best", "all", "some", "does", "do", "did", "explain",
        "explained", "need", "want", "using", "use", "vs", "versus", "compare", "comparison",
    ]
    .into_iter()
    .collect()
});

#[derive(Debug, Clone)]
pub struct QueryAst {
    pub raw_query: String,
    pub cleaned_query: String,
    pub quoted_phrases: Vec<String>,
    pub exclusions: Vec<String>,
    pub site_constraints: Vec<String>,
    pub filetype_constraint: Option<String>,
    pub mandatory_anchors: Vec<String>,
    pub proper_nouns: Vec<String>,
    pub temporal_tokens: Vec<String>,
    pub core_terms: Vec<String>,
    pub intent: IntentVector,
    pub region_code: Option<String>, // ONLY populated if explicitly requested or named in query
    pub gov_tld: Option<String>,     // Query-driven (e.g. gov.uk, gov.in, gov)
}

impl QueryAst {
    pub fn parse(raw: &str, mode: &str, content_type: &str, explicit_region: Option<&str>) -> Self {
        let trimmed = raw.trim().to_string();
        let lower = trimmed.to_ascii_lowercase();

        let quoted_phrases: Vec<String> = QUOTED_RE
            .captures_iter(&trimmed)
            .map(|c| c[1].trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        let site_constraints: Vec<String> = SITE_RE
            .captures_iter(&trimmed)
            .map(|c| c[1].to_ascii_lowercase())
            .collect();

        let mut filetype_constraint: Option<String> = FILETYPE_RE
            .captures(&trimmed)
            .map(|c| c[1].to_ascii_lowercase());
        if filetype_constraint.is_none() && content_type.eq_ignore_ascii_case("doc") {
            filetype_constraint = Some("pdf".to_string());
        }

        let unquoted_for_excl = QUOTED_RE.replace_all(&trimmed, " ");
        let exclusions: Vec<String> = EXCLUDE_RE
            .captures_iter(&unquoted_for_excl)
            .map(|c| c[1].to_ascii_lowercase())
            .collect();

        let mut mandatory_anchors: Vec<String> = TECH_ANCHOR_RE
            .find_iter(&trimmed)
            .map(|m| m.as_str().to_string())
            .collect();

        let mut temporal_tokens: Vec<String> = YEAR_RE
            .find_iter(&trimmed)
            .map(|m| m.as_str().to_string())
            .collect();
        for kw in ["latest", "today", "recent", "breaking", "current", "live", "news"] {
            if lower.split_whitespace().any(|w| w.trim_matches(|c: char| !c.is_alphanumeric()) == kw) {
                temporal_tokens.push(kw.to_string());
            }
        }
        // Years explicitly written in the query are also temporal anchors
        for y in YEAR_RE.find_iter(&trimmed) {
            let ys = y.as_str().to_string();
            if !mandatory_anchors.contains(&ys) {
                mandatory_anchors.push(ys);
            }
        }

        let proper_nouns: Vec<String> = PROPER_NOUN_RE
            .find_iter(&trimmed)
            .skip(0)
            .map(|m| m.as_str().to_string())
            .filter(|w| !STOPWORDS.contains(w.to_ascii_lowercase().as_str()))
            .collect();

        // Strip operators to build clean core terms
        let mut stripped = SITE_RE.replace_all(&trimmed, " ").into_owned();
        stripped = FILETYPE_RE.replace_all(&stripped, " ").into_owned();
        stripped = EXCLUDE_RE.replace_all(&stripped, " ").into_owned();
        let cleaned_query = stripped.split_whitespace().collect::<Vec<_>>().join(" ");

        let mut seen = HashSet::new();
        let core_terms: Vec<String> = cleaned_query
            .split(|c: char| !c.is_alphanumeric())
            .map(|s| s.to_lowercase())
            .filter(|s| s.len() > 1 && !STOPWORDS.contains(s.as_str()))
            .filter(|s| seen.insert(s.clone()))
            .collect();

        // Classify intent vector across {general, news, docs_code, academic, gov, pdf}
        let mut intent = IntentVector {
            general: 0.35,
            news: 0.0,
            docs_code: 0.0,
            academic: 0.0,
            gov: 0.0,
            pdf: 0.0,
        };

        let mode_l = mode.to_ascii_lowercase();
        let ct_l = content_type.to_ascii_lowercase();

        if !temporal_tokens.is_empty() || ct_l == "news" {
            intent.news += 0.65;
        }
        if ct_l == "doc"
            || mode_l == "doc"
            || filetype_constraint.as_deref() == Some("pdf")
            || lower.contains("pdf")
            || lower.contains("whitepaper")
            || lower.contains("manual")
        {
            intent.pdf += 0.75;
        }
        if mode_l == "gov"
            || ct_l == "gov"
            || lower.contains("government")
            || lower.contains("regulation")
            || lower.contains("statute")
            || lower.contains("ministry")
            || lower.contains("gazette")
            || lower.contains("policy")
        {
            intent.gov += 0.70;
        }
        if lower.contains("paper")
            || lower.contains("arxiv")
            || lower.contains("theorem")
            || lower.contains("algorithm")
            || lower.contains("benchmark")
            || lower.contains("citation")
            || lower.contains("study")
            || lower.contains("journal")
            || lower.contains("doi")
        {
            intent.academic += 0.70;
        }
        if lower.contains("rust")
            || lower.contains("python")
            || lower.contains("javascript")
            || lower.contains("api")
            || lower.contains("sdk")
            || lower.contains("docs")
            || lower.contains("documentation")
            || lower.contains("github")
            || lower.contains("rfc")
            || lower.contains("cve-")
            || lower.contains("syntax")
            || lower.contains("crate")
            || lower.contains("error")
        {
            intent.docs_code += 0.75;
        }

        // Normalize intent vector to sum to 1.0
        let sum = intent.general
            + intent.news
            + intent.docs_code
            + intent.academic
            + intent.gov
            + intent.pdf;
        if sum > 0.0 {
            intent.general = round3(intent.general / sum);
            intent.news = round3(intent.news / sum);
            intent.docs_code = round3(intent.docs_code / sum);
            intent.academic = round3(intent.academic / sum);
            intent.gov = round3(intent.gov / sum);
            intent.pdf = round3(intent.pdf / sum);
        }

        // Query-driven region & gov TLD (NO hardcoded cc=in / gl=in / site:gov.in!)
        let region_code = explicit_region
            .map(|r| r.trim().to_ascii_lowercase())
            .filter(|r| r.len() == 2 && r.chars().all(|c| c.is_ascii_alphabetic()))
            .or_else(|| detect_explicit_region_in_query(&lower));

        let gov_tld = match region_code.as_deref() {
            Some("in") => Some("gov.in".to_string()),
            Some("uk") | Some("gb") => Some("gov.uk".to_string()),
            Some("au") => Some("gov.au".to_string()),
            Some("ca") => Some("gc.ca".to_string()),
            Some("eu") => Some("europa.eu".to_string()),
            Some("us") => Some("gov".to_string()),
            _ if intent.gov >= 0.25 => Some("gov".to_string()),
            _ => None,
        };

        Self {
            raw_query: trimmed,
            cleaned_query,
            quoted_phrases,
            exclusions,
            site_constraints,
            filetype_constraint,
            mandatory_anchors,
            proper_nouns,
            temporal_tokens,
            core_terms,
            intent,
            region_code,
            gov_tld,
        }
    }
}

fn detect_explicit_region_in_query(lower: &str) -> Option<String> {
    let has_tok = |tok: &str| lower.split(|c: char| !c.is_alphanumeric()).any(|w| w == tok);
    if has_tok("india") || has_tok("indian") || lower.contains("gov.in") {
        Some("in".to_string())
    } else if lower.contains("united kingdom") || has_tok("uk") || lower.contains("gov.uk") {
        Some("uk".to_string())
    } else if has_tok("australia") || has_tok("australian") || lower.contains("gov.au") {
        Some("au".to_string())
    } else if has_tok("canada") || has_tok("canadian") || lower.contains("gc.ca") {
        Some("ca".to_string())
    } else if lower.contains("european union") || lower.contains("europa.eu") {
        Some("eu".to_string())
    } else if lower.contains("united states") || has_tok("usa") {
        Some("us".to_string())
    } else {
        None
    }
}

fn round3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}
