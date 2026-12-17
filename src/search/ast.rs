use std::collections::HashSet;

use once_cell::sync::Lazy;
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::types::IntentVector;

static INTITLE_QUOTED_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"(?i)(?:^|\s)intitle:"([^"]{1,120})""#).unwrap());
static INTITLE_TERM_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)(?:^|\s)intitle:([^\s\x22()]{1,60})").unwrap());
static EXCLUDE_QUOTED_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"(?:^|\s)-"([^"]{2,120})""#).unwrap());
static QUOTED_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r#""([^"]{2,120})""#).unwrap());
static SITE_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)(?:^|\s)site:([a-z0-9.\-]+)").unwrap());
static FILETYPE_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)(?:^|\s)(?:filetype|ext):([a-z0-9]{2,8})").unwrap());
static BEFORE_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)(?:^|\s)before:(\d{4}(?:-\d{2}(?:-\d{2})?)?)").unwrap());
static AFTER_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)(?:^|\s)after:(\d{4}(?:-\d{2}(?:-\d{2})?)?)").unwrap());
static LANG_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)(?:^|\s)(?:lang|language):([a-z0-9+#.\-]{1,20})(?:\s|$)").unwrap());
static EXCLUDE_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?:^|\s)-([^\s\x22()]{2,40})").unwrap());
static TECH_ANCHOR_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\b(?:CVE-\d{4}-\d{4,7}|RFC\s?\d{3,5}|v?\d+\.\d+(?:\.\d+)?)\b").unwrap()
});
static YEAR_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"\b(202[0-9]|2030)\b").unwrap());
static PROPER_NOUN_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"\b[A-Z][a-z]{2,}\b").unwrap());

/// Known ISO 639-1 human language codes accepted by `lang:` / `language:`.
/// Non-ISO values like `language:Rust` or `language:Python` are treated as programming-language filters!
static ISO_HUMAN_LANGS: Lazy<HashSet<&'static str>> = Lazy::new(|| {
    [
        "en", "tr", "de", "fr", "es", "pt", "it", "nl", "ru", "ar", "hi", "ja", "ko", "zh",
        "pl", "sv", "no", "da", "fi", "cs", "uk", "vi", "id", "th", "he", "el", "ro", "hu",
        "bg", "fa", "ur", "bn", "ta", "te", "mr", "gu",
    ]
    .into_iter()
    .collect()
});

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

/// Proper recursive-descent Boolean expression tree with parentheses & precedence (`NOT` > `AND` > `OR`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", content = "val", rename_all = "snake_case")]
pub enum BoolExpr {
    Term(String),
    Not(Box<BoolExpr>),
    And(Vec<BoolExpr>),
    Or(Vec<BoolExpr>),
}

impl BoolExpr {
    /// Evaluates the Boolean AST against a normalized lowercase text + token list.
    pub fn evaluate(&self, text_lower: &str, tokens: &[String]) -> bool {
        match self {
            BoolExpr::Term(t) => term_matches(text_lower, tokens, t),
            BoolExpr::Not(inner) => !inner.evaluate(text_lower, tokens),
            BoolExpr::And(children) => children.iter().all(|c| c.evaluate(text_lower, tokens)),
            BoolExpr::Or(children) => children.iter().any(|c| c.evaluate(text_lower, tokens)),
        }
    }

    /// Collects every term that appears inside an `Or` branch (so it is NOT unconditionally AND-ed).
    pub fn collect_or_branch_terms(&self, in_or: bool, out: &mut HashSet<String>) {
        match self {
            BoolExpr::Term(t) => {
                if in_or {
                    out.insert(t.clone());
                }
            }
            BoolExpr::Not(inner) => inner.collect_or_branch_terms(true, out),
            BoolExpr::And(children) => {
                for c in children {
                    c.collect_or_branch_terms(in_or, out);
                }
            }
            BoolExpr::Or(children) => {
                for c in children {
                    c.collect_or_branch_terms(true, out);
                }
            }
        }
    }
}

fn term_matches(text_lower: &str, tokens: &[String], needle: &str) -> bool {
    let n = normalize_unicode_lower(needle.trim());
    if n.is_empty() {
        return true;
    }
    if n.chars().any(|c| !c.is_alphanumeric()) {
        text_lower.contains(&n)
    } else {
        tokens.iter().any(|t| t == &n)
    }
}

/// Shared Unicode-safe lowercase normalizer that handles Turkish İ (U+0130 -> 'i' without combining dot).
pub fn normalize_unicode_lower(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if ch == 'İ' {
            out.push('i');
        } else if ch == '\u{0307}' {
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
    /// Proper recursive-descent Boolean AST (populated when explicit `AND`/`OR`/`NOT` operators appear).
    pub boolean_expr: Option<BoolExpr>,
    /// Explicit (`lang:tr`) or auto-detected ISO 639-1 human language code (e.g. `"tr"`, `"de"`, `"fr"`).
    pub language: Option<String>,
    /// Only populated when the user explicitly wrote a human ISO `lang:xx` or `language:xx`.
    pub explicit_language: Option<String>,
    /// Populated when the user wrote a programming language filter like `language:Rust` (e.g. T14).
    pub code_language: Option<String>,
    pub mandatory_anchors: Vec<String>,
    pub proper_nouns: Vec<String>,
    pub temporal_tokens: Vec<String>,
    pub core_terms: Vec<String>,
    pub intent: IntentVector,
    pub region_code: Option<String>,
    pub gov_tld: Option<String>,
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

#[derive(Debug, Clone, PartialEq, Eq)]
enum BoolTok {
    LParen,
    RParen,
    And,
    Or,
    Not,
    Term(String),
}

fn tokenize_bool_expr(expr: &str) -> Vec<BoolTok> {
    let mut tokens = Vec::new();
    let chars: Vec<char> = expr.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if ch.is_whitespace() {
            i += 1;
            continue;
        }
        if ch == '(' {
            tokens.push(BoolTok::LParen);
            i += 1;
            continue;
        }
        if ch == ')' {
            tokens.push(BoolTok::RParen);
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
            let norm = normalize_unicode_lower(phrase.trim());
            if !norm.is_empty() {
                tokens.push(BoolTok::Term(norm));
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
        match word.as_str() {
            "AND" => tokens.push(BoolTok::And),
            "OR" => tokens.push(BoolTok::Or),
            "NOT" => tokens.push(BoolTok::Not),
            _ => {
                let norm = normalize_unicode_lower(&word);
                if norm.len() >= 2 && !STOPWORDS.contains(norm.as_str()) {
                    tokens.push(BoolTok::Term(norm));
                }
            }
        }
    }
    tokens
}

struct BoolParser {
    tokens: Vec<BoolTok>,
    pos: usize,
    depth: usize,
}

impl BoolParser {
    fn peek(&self) -> Option<&BoolTok> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<BoolTok> {
        if self.pos < self.tokens.len() {
            let t = self.tokens[self.pos].clone();
            self.pos += 1;
            Some(t)
        } else {
            None
        }
    }

    /// Grammar:
    ///   or_expr  := and_expr ( "OR" and_expr )*
    ///   and_expr := not_expr ( "AND"? not_expr )*
    ///   not_expr := "NOT" not_expr | primary
    ///   primary  := "(" or_expr ")" | TERM
    fn parse_or(&mut self) -> Option<BoolExpr> {
        let first = self.parse_and()?;
        let mut items = vec![first];
        while matches!(self.peek(), Some(BoolTok::Or)) {
            self.next();
            if let Some(rhs) = self.parse_and() {
                items.push(rhs);
            }
        }
        if items.len() == 1 {
            Some(items.remove(0))
        } else {
            Some(BoolExpr::Or(items))
        }
    }

    fn parse_and(&mut self) -> Option<BoolExpr> {
        let first = self.parse_not()?;
        let mut items = vec![first];
        loop {
            match self.peek() {
                Some(BoolTok::And) => {
                    self.next();
                    if let Some(rhs) = self.parse_not() {
                        items.push(rhs);
                    }
                }
                Some(BoolTok::Term(_)) | Some(BoolTok::LParen) | Some(BoolTok::Not) => {
                    // Implicit juxtaposition = AND
                    if let Some(rhs) = self.parse_not() {
                        items.push(rhs);
                    } else {
                        break;
                    }
                }
                _ => break,
            }
        }
        if items.len() == 1 {
            Some(items.remove(0))
        } else {
            Some(BoolExpr::And(items))
        }
    }

    fn parse_not(&mut self) -> Option<BoolExpr> {
        // Iterative loop prevents stack-overflow DoS on deeply chained `NOT NOT NOT ...`
        let mut not_count = 0usize;
        while matches!(self.peek(), Some(BoolTok::Not)) {
            self.next();
            not_count = not_count.saturating_add(1);
            if not_count > 32 {
                return None;
            }
        }
        let mut expr = self.parse_primary()?;
        if not_count % 2 == 1 {
            expr = BoolExpr::Not(Box::new(expr));
        }
        Some(expr)
    }

    fn parse_primary(&mut self) -> Option<BoolExpr> {
        if self.depth > 32 {
            return None;
        }
        match self.peek()?.clone() {
            BoolTok::LParen => {
                self.next();
                self.depth += 1;
                let expr = self.parse_or();
                self.depth -= 1;
                if matches!(self.peek(), Some(BoolTok::RParen)) {
                    self.next();
                }
                expr
            }
            BoolTok::Term(t) => {
                self.next();
                Some(BoolExpr::Term(t))
            }
            _ => None,
        }
    }
}

/// Parses a Boolean expression with proper parentheses & operator precedence (`NOT` > `AND` > `OR`).
/// Returns `None` when no explicit `AND` / `OR` / `NOT` operator appears in the query.
pub fn parse_boolean_expr(expr: &str) -> Option<BoolExpr> {
    let tokens = tokenize_bool_expr(expr);
    let has_bool_op = tokens
        .iter()
        .any(|t| matches!(t, BoolTok::And | BoolTok::Or | BoolTok::Not));
    if !has_bool_op {
        return None;
    }
    let mut parser = BoolParser {
        tokens,
        pos: 0,
        depth: 0,
    };
    parser.parse_or()
}

/// Deterministic zero-AI language detection from Unicode scripts, diacritics, and language-specific words.
pub fn detect_query_language(text: &str) -> Option<String> {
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

    let has_tr_char = text
        .chars()
        .any(|c| matches!(c, 'ğ' | 'Ğ' | 'ş' | 'Ş' | 'ı' | 'İ'));
    let lower = normalize_unicode_lower(text);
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
        let raw_quoted_phrases: Vec<String> = QUOTED_RE
            .captures_iter(&without_excl_q)
            .map(|c| c[1].trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        // 4. site:, filetype:, before:, after:, lang:/language:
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

        // Distinguish human ISO language (`lang:tr`) from programming language (`language:Rust`, e.g. T14)
        let mut explicit_language: Option<String> = None;
        let mut code_language: Option<String> = None;
        for cap in LANG_RE.captures_iter(&trimmed) {
            let val = cap[1].to_ascii_lowercase();
            if ISO_HUMAN_LANGS.contains(val.as_str()) {
                explicit_language = Some(val);
            } else {
                code_language = Some(val);
            }
        }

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

        // 6. Strip all operators to produce clean query & Boolean expression (preserving quoted phrases)
        let mut stripped = SITE_RE.replace_all(&without_excl_q, " ").into_owned();
        stripped = FILETYPE_RE.replace_all(&stripped, " ").into_owned();
        stripped = BEFORE_RE.replace_all(&stripped, " ").into_owned();
        stripped = AFTER_RE.replace_all(&stripped, " ").into_owned();
        stripped = LANG_RE
            .replace_all(&stripped, |caps: &regex::Captures| {
                let v = caps[1].to_ascii_lowercase();
                if ISO_HUMAN_LANGS.contains(v.as_str()) {
                    " ".to_string()
                } else {
                    format!(" {v} ")
                }
            })
            .into_owned();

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

        // Parse proper recursive-descent Boolean AST
        let boolean_expr = parse_boolean_expr(&stripped);
        let mut or_branches: HashSet<String> = HashSet::new();
        if let Some(ref be) = boolean_expr {
            be.collect_or_branch_terms(false, &mut or_branches);
        }

        let quoted_phrases: Vec<String> = raw_quoted_phrases
            .into_iter()
            .filter(|p| !or_branches.contains(&normalize_unicode_lower(p)))
            .collect();

        // Strip standalone Boolean keywords AND/OR/NOT/parentheses from cleaned_query
        let cleaned_query = stripped
            .replace(['(', ')'], " ")
            .split_whitespace()
            .filter(|w| *w != "AND" && *w != "OR" && *w != "NOT")
            .collect::<Vec<_>>()
            .join(" ");

        let language = explicit_language
            .clone()
            .or_else(|| detect_query_language(&cleaned_query));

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

        let mut negated_terms: HashSet<String> = HashSet::new();
        if let Some(ref be) = boolean_expr {
            fn collect_neg(e: &BoolExpr, under_not: bool, out: &mut HashSet<String>) {
                match e {
                    BoolExpr::Term(t) if under_not => {
                        out.insert(normalize_unicode_lower(t));
                        for tok in t.split(|c: char| !c.is_alphanumeric()) {
                            let n = normalize_unicode_lower(tok);
                            if n.len() > 1 { out.insert(n); }
                        }
                    }
                    BoolExpr::Term(_) => {}
                    BoolExpr::Not(inner) => collect_neg(inner, true, out),
                    BoolExpr::And(items) | BoolExpr::Or(items) => {
                        for it in items { collect_neg(it, under_not, out); }
                    }
                }
            }
            collect_neg(be, false, &mut negated_terms);
        }
        let mut seen = HashSet::new();
        let mut core_terms: Vec<String> = cleaned_query
            .split(|c: char| !c.is_alphanumeric())
            .map(normalize_unicode_lower)
            .filter(|s| s.len() > 1 && !STOPWORDS.contains(s.as_str()) && !negated_terms.contains(s))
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
        if let Some(ref cl) = code_language {
            if seen.insert(cl.clone()) {
                core_terms.push(cl.clone());
            }
        }

        // Intent classification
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
        if code_language.is_some()
            || lower.contains("rust")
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
            boolean_expr,
            language,
            explicit_language,
            code_language,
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
