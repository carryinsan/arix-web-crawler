use std::collections::HashSet;

use once_cell::sync::Lazy;
use regex::Regex;

use crate::types::IntentVector;

static INTITLE_QUOTED_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"(?i)(?:^|\s)intitle:"([^"]{1,120})""#).unwrap());
static INTITLE_TERM_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)(?:^|\s)intitle:([^\s\x22()]{1,60})").unwrap());
static EXCLUDE_QUOTED_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"(?:^|\s)-"([^"]{2,120})""#).unwrap());
static QUOTED_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r#""([^"]{2,120})""#).unwrap());
static SITE_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)(?:^|\s)site:([a-z0-9.\-]+)").unwrap());
static FILETYPE_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)(?:^|\s)(?:filetype|ext):([a-z0-9]{2,8})").unwrap());
static BEFORE_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)(?:^|\s)before:(\d{4}(?:-\d{2}(?:-\d{2})?)?)").unwrap());
static AFTER_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)(?:^|\s)after:(\d{4}(?:-\d{2}(?:-\d{2})?)?)").unwrap());
static LANG_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)(?:^|\s)(?:lang|language):([a-z]{2,3})\b").unwrap());
static EXCLUDE_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?:^|\s)-([^\s\x22()]{2,40})").unwrap());

/// Shared Unicode-safe lowercase normalizer that handles Turkish İ (U+0130 -> 'i' without combining dot).
pub fn normalize_unicode_lower(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if ch == 'İ' {
            out.push('i');
        } else if ch == '\u{0307}' {
            // Strip combining dot above produced by NFD/Turkish İ lowercasing
            continue;
        } else {
            for lc in ch.to_lowercase() {
                if lc != '\u{0307}' {
                    out.push(lc);
                }
            }
        }
    }
    out
}
static TECH_ANCHOR_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\b(?:CVE-\d{4}-\d{4,7}|RFC\s?\d{3,5}|v?\d+\.\d+(?:\.\d+)?)\b").unwrap()
});
static YEAR_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"\b(202[0-9]|2030)\b").unwrap());
static PROPER_NOUN_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"\b[A-Z][a-z]{2,}\b").unwrap());

static STOPWORDS: Lazy<HashSet<&'static str>> = Lazy::new(|| {
    [
        "a", "an", "the", "and", "or", "not", "of", "to", "in", "on", "for", "with", "from", "by",
        "as", "at", "is", "are", "was", "were", "be", "been", "being", "this", "that", "these",
        "those", "what", "when", "where", "how", "why", "who", "which", "about", "into", "near",
        "over", "under", "than", "then", "during", "through", "please", "show", "find", "give",
        "tell", "me", "can", "you", "i", "we", "it", "its", "their", "our", "your", "my", "more",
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
    pub intitle_constraints: Vec<String>,
    pub before_date: Option<String>,
    pub after_date: Option<String>,
    /// CNF Boolean groups: every outer group is AND-required; within a group, at least one OR branch must match.
    pub boolean_or_groups: Vec<Vec<String>>,
    /// Explicit (`lang:tr`) or auto-detected ISO 639-1 language code (e.g. `"tr"`, `"de"`, `"fr"`).
    pub language: Option<String>,
    /// Only populated when the user explicitly wrote `lang:xx` or `language:xx`.
    pub explicit_language: Option<String>,
    pub mandatory_anchors: Vec<String>,
    pub proper_nouns: Vec<String>,
    pub temporal_tokens: Vec<String>,
    pub core_terms: Vec<String>,
    pub intent: IntentVector,
    pub region_code: Option<String>, // ONLY populated if explicitly requested or named in query
    pub gov_tld: Option<String>,     // Query-driven (e.g. gov.uk, gov.in, gov)
}

fn normalize_iso_date(raw: &str, is_before: bool) -> String {
    let parts: Vec<&str> = raw.split('-').collect();
    match parts.len() {
        1 => {
            if is_before {
                format!("{}-01-01", parts[0])
            } else {
                format!("{}-12-31", parts[0])
            }
        }
        2 => {
            if is_before {
                format!("{}-{}-01", parts[0], parts[1])
            } else {
                format!("{}-{}-31", parts[0], parts[1])
            }
        }
        _ => raw.to_string(),
    }
}

/// Parses Boolean `OR` / `AND` expressions (including parenthesized groups like `(crawler OR scraper) AND rust`)
/// into CNF clause groups. Returns empty vec when no explicit `OR` operator is present.
fn parse_boolean_or_groups(expr: &str) -> Vec<Vec<String>> {
    // Only engage Boolean CNF groups when explicit uppercase `OR` or `AND` operators appear
    let has_bool_op = expr
        .split(|c: char| c.is_whitespace() || c == '(' || c == ')')
        .any(|tok| tok == "OR" || tok == "AND");
    if !has_bool_op {
        return Vec::new();
    }

    // Tokenize preserving quoted phrases, parentheses, AND, OR
    let mut tokens: Vec<String> = Vec::new();
    let chars: Vec<char> = expr.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if ch.is_whitespace() {
            i += 1;
            continue;
        }
        if ch == '(' || ch == ')' {
            tokens.push(ch.to_string());
            i += 1;
            continue;
        }
        if ch == '"' {
            i += 1;
            let start = i;
            while i < chars.len() && chars[i] != '"' {
                i += 1;
            }
            let phrase: String = chars[start..i].iter().collect();
            if !phrase.trim().is_empty() {
                tokens.push(phrase.trim().to_lowercase());
            }
            if i < chars.len() && chars[i] == '"' {
                i += 1;
            }
            continue;
        }
        let start = i;
        while i < chars.len() && !chars[i].is_whitespace() && chars[i] != '(' && chars[i] != ')' {
            i += 1;
        }
        let word: String = chars[start..i].iter().collect();
        if !word.is_empty() {
            tokens.push(word);
        }
    }

    // Group into AND-separated clauses where each clause is a Vec of OR-alternatives
    let mut groups: Vec<Vec<String>> = Vec::new();
    let mut current_or: Vec<String> = Vec::new();
    let mut expect_or = false;

    for idx in 0..tokens.len() {
        let tok = tokens[idx].as_str();
        let next_is_or = tokens.get(idx + 1).map(|t| t.as_str()) == Some("OR");
        match tok {
            "(" => {
                if !current_or.is_empty() && !expect_or {
                    groups.push(std::mem::take(&mut current_or));
                }
            }
            ")" => {
                if !next_is_or && !current_or.is_empty() {
                    groups.push(std::mem::take(&mut current_or));
                }
                expect_or = false;
            }
            "OR" => {
                expect_or = true;
            }
            "AND" => {
                if !current_or.is_empty() {
                    groups.push(std::mem::take(&mut current_or));
                }
                expect_or = false;
            }
            other => {
                let norm = normalize_unicode_lower(other);
                if norm.len() < 2 || STOPWORDS.contains(norm.as_str()) {
                    expect_or = false;
                    continue;
                }
                if expect_or {
                    if !current_or.contains(&norm) {
                        current_or.push(norm);
                    }
                    expect_or = false;
                } else {
                    if !current_or.is_empty() {
                        groups.push(std::mem::take(&mut current_or));
                    }
                    current_or.push(norm);
                }
            }
        }
    }
    if !current_or.is_empty() {
        groups.push(current_or);
    }

    groups
}

/// Deterministic zero-AI language detection from Unicode scripts, diacritics, and language-specific words.
pub fn detect_query_language(text: &str) -> Option<String> {
    // 1. Non-Latin script detection
    for ch in text.chars() {
        match ch {
            '\u{0400}'..='\u{04FF}' => return Some("ru".to_string()),
            '\u{0600}'..='\u{06FF}' => return Some("ar".to_string()),
            '\u{0900}'..='\u{097F}' => return Some("hi".to_string()),
            '\u{3040}'..='\u{30FF}' => return Some("ja".to_string()),
            '\u{AC00}'..='\u{D7AF}' => return Some("ko".to_string()),
            '\u{4E00}'..='\u{9FFF}' => return Some("zh".to_string()),
            _ => {}
        }
    }

    // 2. Turkish-specific characters (ğ, Ğ, ş, Ş, ı, İ) or Turkish keywords
    let has_tr_char = text
        .chars()
        .any(|c| matches!(c, 'ğ' | 'Ğ' | 'ş' | 'Ş' | 'ı' | 'İ'));
    let lower = text.to_lowercase();
    let tr_words = [
        "arama", "motoru", "nedir", "nasıl", "için", "açık", "kaynak", "veya", "türkçe",
        "örnek", "hakkında", "veri", "tarayıcı", "web",
    ];
    let tr_hits = tr_words
        .iter()
        .filter(|w| lower.split(|c: char| !c.is_alphanumeric()).any(|t| t == **w))
        .count();
    if has_tr_char || tr_hits >= 2 {
        return Some("tr".to_string());
    }

    // 3. German / French / Spanish / Portuguese markers
    if text.chars().any(|c| c == 'ß')
        || ["über", "für", "und", "wie", "nicht", "oder"]
            .iter()
            .filter(|w| lower.split(|c: char| !c.is_alphanumeric()).any(|t| t == **w))
            .count()
            >= 2
    {
        return Some("de".to_string());
    }
    if ["pour", "avec", "dans", "comment", "moteur", "recherche", "français"]
        .iter()
        .filter(|w| lower.split(|c: char| !c.is_alphanumeric()).any(|t| t == **w))
        .count()
        >= 2
    {
        return Some("fr".to_string());
    }
    if text.chars().any(|c| matches!(c, 'ñ' | 'Ñ' | '¿' | '¡'))
        || ["para", "como", "cómo", "sobre", "buscador", "español"]
            .iter()
            .filter(|w| lower.split(|c: char| !c.is_alphanumeric()).any(|t| t == **w))
            .count()
            >= 2
    {
        return Some("es".to_string());
    }

    None
}

impl QueryAst {
    pub fn parse(raw: &str, mode: &str, content_type: &str, explicit_region: Option<&str>) -> Self {
        let trimmed = raw.trim().to_string();
        let lower = trimmed.to_ascii_lowercase();

        // 1. Parse intitle:"..." and intitle:word BEFORE general quoted phrases
        let mut intitle_constraints: Vec<String> = Vec::new();
        for cap in INTITLE_QUOTED_RE.captures_iter(&trimmed) {
            let v = normalize_unicode_lower(cap[1].trim());
            if !v.is_empty() && !intitle_constraints.contains(&v) {
                intitle_constraints.push(v);
            }
        }
        let without_intitle_q = INTITLE_QUOTED_RE.replace_all(&trimmed, " ").into_owned();
        for cap in INTITLE_TERM_RE.captures_iter(&without_intitle_q) {
            let v = normalize_unicode_lower(cap[1].trim());
            if !v.is_empty() && !intitle_constraints.contains(&v) {
                intitle_constraints.push(v);
            }
        }
        let without_intitle = INTITLE_TERM_RE
            .replace_all(&without_intitle_q, " ")
            .into_owned();

        // 2. Parse -"excluded phrase" BEFORE general quoted phrases
        let mut exclusions: Vec<String> = Vec::new();
        for cap in EXCLUDE_QUOTED_RE.captures_iter(&without_intitle) {
            let v = normalize_unicode_lower(cap[1].trim());
            if !v.is_empty() && !exclusions.contains(&v) {
                exclusions.push(v);
            }
        }
        let without_excl_q = EXCLUDE_QUOTED_RE
            .replace_all(&without_intitle, " ")
            .into_owned();

        // 3. Quoted phrases
        let quoted_phrases: Vec<String> = QUOTED_RE
            .captures_iter(&without_excl_q)
            .map(|c| c[1].trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        // 4. site:, filetype:, before:, after:, lang:
        let site_constraints: Vec<String> = SITE_RE
            .captures_iter(&trimmed)
            .map(|c| {
                c[1].to_ascii_lowercase()
                    .trim_end_matches('.')
                    .trim_start_matches("www.")
                    .to_string()
            })
            .filter(|s| !s.is_empty())
            .collect();

        let mut filetype_constraint: Option<String> = FILETYPE_RE
            .captures(&trimmed)
            .map(|c| c[1].to_ascii_lowercase());
        if filetype_constraint.is_none() && content_type.eq_ignore_ascii_case("doc") {
            filetype_constraint = Some("pdf".to_string());
        }

        let before_date = BEFORE_RE
            .captures(&trimmed)
            .map(|c| normalize_iso_date(&c[1], true));
        let after_date = AFTER_RE
            .captures(&trimmed)
            .map(|c| normalize_iso_date(&c[1], false));

        let explicit_lang = LANG_RE
            .captures(&trimmed)
            .map(|c| c[1].to_ascii_lowercase());

        // 5. Unquoted -term exclusions (skip negated operators like -site:foo cleanly)
        let unquoted_for_excl = QUOTED_RE.replace_all(&without_excl_q, " ");
        for cap in EXCLUDE_RE.captures_iter(&unquoted_for_excl) {
            let v = normalize_unicode_lower(&cap[1]);
            if v.contains(':') {
                continue;
            }
            if !v.is_empty() && !exclusions.contains(&v) {
                exclusions.push(v);
            }
        }

        // 6. Strip all operators to produce clean query & Boolean expression (preserving quoted phrases verbatim)
        let mut stripped = SITE_RE.replace_all(&without_excl_q, " ").into_owned();
        stripped = FILETYPE_RE.replace_all(&stripped, " ").into_owned();
        stripped = BEFORE_RE.replace_all(&stripped, " ").into_owned();
        stripped = AFTER_RE.replace_all(&stripped, " ").into_owned();
        stripped = LANG_RE.replace_all(&stripped, " ").into_owned();
        // Only remove unquoted -term tokens (keep any "-100" inside quoted phrases intact)
        let mut stripped_no_excl = String::with_capacity(stripped.len());
        let mut in_q = false;
        let mut cur_seg = String::new();
        for ch in stripped.chars() {
            if ch == '"' {
                if !in_q {
                    stripped_no_excl.push_str(&EXCLUDE_RE.replace_all(&cur_seg, " "));
                    cur_seg.clear();
                    in_q = true;
                    stripped_no_excl.push('"');
                } else {
                    stripped_no_excl.push_str(&cur_seg);
                    cur_seg.clear();
                    in_q = false;
                    stripped_no_excl.push('"');
                }
            } else {
                cur_seg.push(ch);
            }
        }
        if in_q {
            stripped_no_excl.push_str(&cur_seg);
        } else {
            stripped_no_excl.push_str(&EXCLUDE_RE.replace_all(&cur_seg, " "));
        }
        stripped = stripped_no_excl;

        // Parse Boolean AND/OR clause groups from operator-stripped query
        let boolean_or_groups = parse_boolean_or_groups(&stripped);

        // Exclude quoted phrases that belong to a multi-branch OR group from unconditional AND enforcement
        let or_branches: HashSet<String> = boolean_or_groups
            .iter()
            .filter(|g| g.len() > 1)
            .flat_map(|g| g.iter().cloned())
            .collect();
        let quoted_phrases: Vec<String> = quoted_phrases
            .into_iter()
            .filter(|p| !or_branches.contains(&normalize_unicode_lower(p)))
            .collect();

        // Strip standalone Boolean keywords AND/OR/parentheses from cleaned_query
        let cleaned_query = stripped
            .replace(['(', ')'], " ")
            .split_whitespace()
            .filter(|w| *w != "AND" && *w != "OR")
            .collect::<Vec<_>>()
            .join(" ");

        // Language: explicit lang: takes precedence, otherwise deterministic script/diacritic detection
        let explicit_language = explicit_lang.clone();
        let language = explicit_lang.or_else(|| detect_query_language(&cleaned_query));

        let mut mandatory_anchors: Vec<String> = TECH_ANCHOR_RE
            .find_iter(&cleaned_query)
            .map(|m| m.as_str().to_string())
            .collect();

        let mut temporal_tokens: Vec<String> = YEAR_RE
            .find_iter(&cleaned_query)
            .map(|m| m.as_str().to_string())
            .collect();
        for kw in ["latest", "today", "recent", "breaking", "current", "live", "news"] {
            if lower
                .split_whitespace()
                .any(|w| w.trim_matches(|c: char| !c.is_alphanumeric()) == kw)
            {
                temporal_tokens.push(kw.to_string());
            }
        }
        // Years explicitly written in the query (NOT inside before:/after:) are temporal anchors
        for y in YEAR_RE.find_iter(&cleaned_query) {
            let ys = y.as_str().to_string();
            if !mandatory_anchors.contains(&ys) {
                mandatory_anchors.push(ys);
            }
        }
        mandatory_anchors.retain(|a| !or_branches.contains(&normalize_unicode_lower(a)));

        let proper_nouns: Vec<String> = PROPER_NOUN_RE
            .find_iter(&cleaned_query)
            .map(|m| m.as_str().to_string())
            .filter(|w| !STOPWORDS.contains(w.to_ascii_lowercase().as_str()))
            .collect();

        // Include intitle terms in core_terms so BM25F scores them too
        let mut seen = HashSet::new();
        let mut core_terms: Vec<String> = cleaned_query
            .split(|c: char| !c.is_alphanumeric())
            .map(normalize_unicode_lower)
            .filter(|s| s.len() > 1 && !STOPWORDS.contains(s.as_str()))
            .filter(|s| seen.insert(s.clone()))
            .collect();
        for it in &intitle_constraints {
            for tok in it.split(|c: char| !c.is_alphanumeric()) {
                let t = normalize_unicode_lower(tok);
                if t.len() > 1 && !STOPWORDS.contains(t.as_str()) && seen.insert(t.clone()) {
                    core_terms.push(t);
                }
            }
        }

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

        if !temporal_tokens.is_empty()
            || ct_l == "news"
            || before_date.is_some()
            || after_date.is_some()
        {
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
            intitle_constraints,
            before_date,
            after_date,
            boolean_or_groups,
            language,
            explicit_language,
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
