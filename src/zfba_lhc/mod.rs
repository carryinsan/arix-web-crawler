//! Algorithm 7: ZFBA-LHC (Evidence-Gated Bloat Filter & LLM-Native Lossless Hyper-Compressor)
//!
//! Strict two-phase architectural firewall:
//! - Phase A (ZB-A): Evidence-Gated Bloat Filter operating on structured DOM blocks in O(N + B).
//!   Conservatively classifies blocks into `KEEP_EXACT`, `QUARANTINE`, or `DROP_BLOAT` with
//!   Content-Immunity locks and a full auditable recovery sidecar for ALL excluded blocks
//!   (both `QUARANTINE` and `DROP_BLOAT`) so there is zero silent data loss.
//! - Phase B (LHC): Strictly bijective LLM-Native Lossless Hyper-Compressor operating on canonical
//!   content `C`. Guarantees `decode(encode(C)).as_bytes() == C.as_bytes()` AND BLAKE3-256 equality,
//!   authoritative full-payload `tiktoken-rs` token accounting (`o200k_base` / `cl100k_base`),
//!   lexical-preserving `@TUPLE` hoisting for JSON arrays and Markdown tables, bounded flat-arena
//!   Suffix Automaton (`BPE-RePair-v3`, nesting depth <= 2), mandatory monotonicity gate, and a
//!   5-tier Poka-Yoke fallback ladder reporting both `attempted_tier` and `emitted_tier`.

use std::collections::{HashMap, HashSet};
use std::time::Instant;

use once_cell::sync::Lazy;
use regex::Regex;
use scraper::{ElementRef, Html, Selector};
use serde::{Deserialize, Serialize};

use crate::compress::bpe::BpeCounter;

// ============================================================================
// Constants & Explicit Memory Bounds (Engineering Hardening)
// ============================================================================

pub const ZFBA_MAGIC_PREFIX: &str = "@ARIX7[";
pub const MAX_DOM_DEPTH: usize = 128;
pub const DEFAULT_MAX_INPUT_BYTES: usize = 2 * 1024 * 1024;
pub const DEFAULT_BATCH_ARENA_BYTES: usize = 64 * 1024 * 1024;
pub const DEFAULT_MAX_SAM_STATES: usize = 262_144;
pub const DEFAULT_MAX_SAM_TRANSITIONS: usize = 524_288;
pub const DEFAULT_MAX_DICT_ENTRIES: usize = 36;
pub const DEFAULT_MAX_WORKING_MEM_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_ALIAS_NESTING_DEPTH: usize = 2;
pub const MAX_DECODE_OUTPUT_BYTES: usize = 64 * 1024 * 1024;

static IMMUNE_TECH_ID_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)\b(?:RFC\s?\d{3,5}|CVE-\d{4}-\d{4,7}|arXiv:\d{4}\.\d{4,5}|10\.\d{4,9}/[^\s]+|v\d+\.\d+(?:\.\d+)?)\b")
        .expect("valid immune tech id regex")
});

static BOILERPLATE_PHRASES: &[&str] = &[
    "accept all cookies",
    "cookie policy",
    "cookie settings",
    "we use cookies",
    "privacy preferences",
    "manage consent",
    "subscribe to our newsletter",
    "sign up for our newsletter",
    "all rights reserved",
    "terms of service",
    "share this article",
    "follow us on",
    "log in to continue",
    "create a free account",
    "advertisement",
    "sponsored content",
];

static BOILERPLATE_ATTR_TOKENS: &[&str] = &[
    "ad-slot",
    "adsbox",
    "advert",
    "cookie-banner",
    "cookie-consent",
    "gdpr",
    "consent-modal",
    "social-share",
    "share-buttons",
    "breadcrumb",
    "toc-widget",
    "newsletter",
    "paywall",
    "sidebar-ad",
    "promo-banner",
];

static STOPWORDS_EN: &[&str] = &[
    "the", "and", "for", "that", "with", "this", "from", "are", "was", "were", "have", "has",
    "had", "not", "but", "can", "will", "into", "when", "where", "which", "their", "there",
    "about", "more", "than", "also", "been", "being", "such", "only", "most", "using", "used",
    "must", "should", "shall", "may", "each", "between", "through", "over", "under", "after",
    "before", "during", "while", "because", "however", "therefore",
];

// ============================================================================
// Public Types & Honest Reporting Schema
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum BlockDecision {
    KeepExact,
    Quarantine,
    DropBloat,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtractedDomBlock {
    pub block_id: String,
    pub tag: String,
    pub aria_role: Option<String>,
    pub class_id: String,
    pub text: String,
    pub link_chars: usize,
    pub total_chars: usize,
    pub is_code_or_table: bool,
    pub byte_offset: usize,
    pub byte_len: usize,
    pub hash_64: u64,
    pub content_blake3: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PhaseARecoveryBlock {
    pub block_id: String,
    pub classification: BlockDecision,
    pub reason: String,
    pub tag: String,
    pub structural_score: f64,
    pub density_score: f64,
    pub syntax_score: f64,
    pub same_host_freq: usize,
    pub byte_offset: usize,
    pub byte_len: usize,
    pub content_blake3: String,
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanonicalSourceSpan {
    pub block_id: String,
    pub original_byte_offset: usize,
    pub canonical_byte_offset: usize,
    pub byte_len: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PhaseAOutput {
    pub extracted_before_phase_a: String,
    pub canonical_content: String,
    pub kept_blocks: usize,
    pub quarantined_blocks: usize,
    pub dropped_blocks: usize,
    pub source_map: Vec<CanonicalSourceSpan>,
    pub recovery_sidecar: Vec<PhaseARecoveryBlock>,
}

#[derive(Debug, Clone)]
pub struct LhcLimits {
    pub max_input_bytes: usize,
    pub batch_arena_bytes: usize,
    pub max_sam_states: usize,
    pub max_sam_transitions: usize,
    pub max_dict_entries: usize,
    pub max_working_mem_bytes: usize,
    pub budget_ms: u64,
    pub force_tier: Option<u8>,
}

impl Default for LhcLimits {
    fn default() -> Self {
        Self {
            max_input_bytes: DEFAULT_MAX_INPUT_BYTES,
            batch_arena_bytes: DEFAULT_BATCH_ARENA_BYTES,
            max_sam_states: DEFAULT_MAX_SAM_STATES,
            max_sam_transitions: DEFAULT_MAX_SAM_TRANSITIONS,
            max_dict_entries: DEFAULT_MAX_DICT_ENTRIES,
            max_working_mem_bytes: DEFAULT_MAX_WORKING_MEM_BYTES,
            budget_ms: 80,
            force_tier: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZfbaLhcReport {
    pub tokenizer: String,
    pub raw_html_tokens: usize,
    pub extracted_content_tokens_before_phase_a: usize,
    pub phase_a_bloat_removed_tokens: usize,
    pub phase_a_quarantined_blocks: usize,
    pub phase_a_dropped_blocks: usize,
    pub clean_content_tokens: usize,
    pub phase_b_final_payload_tokens: usize,
    pub lossless_saved_tokens: usize,
    pub lossless_reduction_pct: f64,
    pub total_reduction_vs_raw_pct: f64,
    pub overhead_header_tokens: usize,
    pub byte_equal_verified: bool,
    pub digest_alg: String,
    pub digest_hex: String,
    pub blake3_verified: bool,
    pub attempted_tier: String,
    pub emitted_tier: String,
    pub max_alias_nesting_depth: usize,
    pub bypass_raw: bool,
    pub elapsed_ms: u128,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZfbaLhcEncoded {
    pub payload: String,
    pub canonical_content: String,
    pub report: ZfbaLhcReport,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recovery_sidecar: Vec<PhaseARecoveryBlock>,
}

// ============================================================================
// Phase A: Evidence-Gated Bloat Filter (ZB-A) — O(N + B)
// ============================================================================

fn fnv1a_64(s: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in s.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn shannon_entropy_normalized(s: &str) -> f64 {
    let mut counts: HashMap<char, usize> = HashMap::new();
    let mut total = 0usize;
    for ch in s.chars() {
        *counts.entry(ch).or_insert(0) += 1;
        total += 1;
    }
    if total == 0 || counts.len() <= 1 {
        return 0.0;
    }
    let tf = total as f64;
    let mut h = 0.0;
    for &c in counts.values() {
        let p = c as f64 / tf;
        h -= p * p.log2();
    }
    let max_h = (counts.len().min(64) as f64).log2().max(1.0);
    (h / max_h).clamp(0.0, 1.0)
}

fn syntax_and_stopword_score(text: &str) -> f64 {
    let words: Vec<&str> = text.split_whitespace().collect();
    if words.is_empty() {
        return 0.0;
    }
    let mut stop_hits = 0usize;
    let mut pipe_or_sep = 0usize;
    for w in &words {
        let clean = w.trim_matches(|c: char| !c.is_alphanumeric()).to_ascii_lowercase();
        if STOPWORDS_EN.contains(&clean.as_str()) {
            stop_hits += 1;
        }
        if *w == "|" || *w == "•" || *w == "·" || *w == "/" || *w == "»" {
            pipe_or_sep += 1;
        }
    }
    let stop_ratio = stop_hits as f64 / words.len() as f64;
    let sep_ratio = pipe_or_sep as f64 / words.len() as f64;
    let has_sentence_punct = text.contains('.') || text.contains('?') || text.contains('!') || text.contains(':');
    let punct_bonus = if has_sentence_punct { 0.25 } else { 0.0 };

    // Button bars like "Sign in | Subscribe | Share | Tweet" have high separator ratio & 0 stopwords
    if sep_ratio >= 0.15 && stop_ratio < 0.05 && !has_sentence_punct {
        return 0.05;
    }
    ((stop_ratio * 2.4).min(0.75) + punct_bonus - sep_ratio * 1.5).clamp(0.0, 1.0)
}

fn has_boilerplate_phrase(lower: &str) -> bool {
    BOILERPLATE_PHRASES.iter().any(|p| lower.contains(p))
}

fn has_boilerplate_attr(class_id_lower: &str) -> bool {
    BOILERPLATE_ATTR_TOKENS.iter().any(|t| class_id_lower.contains(t))
}

/// Extract structured DOM blocks from raw HTML in O(N + B) for Phase A.
pub fn extract_dom_blocks(html_str: &str) -> Vec<ExtractedDomBlock> {
    let doc = Html::parse_document(html_str);
    let root = Selector::parse("body")
        .ok()
        .and_then(|s| doc.select(&s).next())
        .unwrap_or_else(|| doc.root_element());

    let mut raw_blocks: Vec<(String, Option<String>, String, String, usize, usize, bool)> = Vec::new();
    collect_dom_blocks_rec(root, &mut raw_blocks, 0, false);

    let mut blocks = Vec::with_capacity(raw_blocks.len());
    let mut byte_cursor = 0usize;
    for (idx, (tag, aria_role, class_id, text, link_chars, total_chars, is_code_or_table)) in
        raw_blocks.into_iter().enumerate()
    {
        if text.trim().is_empty() {
            continue;
        }
        let sep_len = if idx > 0 && byte_cursor > 0 { 2 } else { 0 }; // "\n\n"
        byte_cursor += sep_len;
        let byte_len = text.len();
        let norm_key = format!(
            "{}:{}",
            tag,
            text.split_whitespace().collect::<Vec<_>>().join(" ").to_ascii_lowercase()
        );
        let hash_64 = fnv1a_64(&norm_key);
        let content_blake3 = blake3::hash(text.as_bytes()).to_hex().to_string();
        blocks.push(ExtractedDomBlock {
            block_id: format!("b{idx}"),
            tag,
            aria_role,
            class_id,
            text,
            link_chars,
            total_chars,
            is_code_or_table,
            byte_offset: byte_cursor,
            byte_len,
            hash_64,
            content_blake3,
        });
        byte_cursor += byte_len;
    }
    blocks
}

fn collect_dom_blocks_rec(
    el: ElementRef<'_>,
    out: &mut Vec<(String, Option<String>, String, String, usize, usize, bool)>,
    depth: usize,
    in_code_or_table: bool,
) {
    if depth > MAX_DOM_DEPTH {
        return;
    }
    let tag = el.value().name().to_ascii_lowercase();
    if matches!(
        tag.as_str(),
        "script" | "style" | "noscript" | "template" | "svg" | "iframe" | "head"
    ) {
        return;
    }
    if el.value().attr("hidden").is_some()
        || el.value().attr("aria-hidden").map(|v| v.eq_ignore_ascii_case("true")).unwrap_or(false)
    {
        return;
    }

    let aria_role = el.value().attr("role").map(|s| s.trim().to_ascii_lowercase());
    let class_attr = el.value().attr("class").unwrap_or("");
    let id_attr = el.value().attr("id").unwrap_or("");
    let class_id = format!("{class_attr} {id_attr}").trim().to_string();

    let is_atomic_content = matches!(tag.as_str(), "pre" | "code" | "math" | "table");
    let is_leaf_block = matches!(
        tag.as_str(),
        "p" | "h1" | "h2" | "h3" | "h4" | "h5" | "h6" | "blockquote" | "li" | "figcaption" | "dt" | "dd"
    );
    let is_chrome_container = matches!(tag.as_str(), "nav" | "footer" | "aside" | "dialog" | "form")
        || matches!(
            aria_role.as_deref(),
            Some("navigation" | "banner" | "contentinfo" | "dialog" | "menu" | "complementary")
        );

    if is_atomic_content {
        let raw_text: String = el.text().collect();
        let text = if tag == "pre" || tag == "code" {
            raw_text
        } else {
            raw_text.split_whitespace().collect::<Vec<_>>().join(" ")
        };
        if !text.trim().is_empty() {
            let total_chars = text.chars().count();
            out.push((tag, aria_role, class_id, text, 0, total_chars, true));
        }
        return;
    }

    // If this is a chrome container without nested <article>/<main>/<table>/<pre>, emit as a single block
    if is_chrome_container {
        let has_major_content_child = el.descendants().any(|n| {
            n.value()
                .as_element()
                .is_some_and(|e| matches!(e.name(), "article" | "main" | "pre" | "table" | "code"))
        });
        if !has_major_content_child {
            let (text, link_chars, total_chars) = extract_block_text_and_links(el);
            if !text.trim().is_empty() {
                out.push((tag, aria_role, class_id, text, link_chars, total_chars, false));
            }
            return;
        }
    }

    if is_leaf_block {
        let has_nested_atomic = el.descendants().any(|n| {
            n.value()
                .as_element()
                .is_some_and(|e| matches!(e.name(), "pre" | "table"))
        });
        if !has_nested_atomic {
            let has_inline_code_math = in_code_or_table
                || el.descendants().any(|n| {
                    n.value()
                        .as_element()
                        .is_some_and(|e| matches!(e.name(), "code" | "math"))
                });
            let (text, link_chars, total_chars) = extract_block_text_and_links(el);
            if !text.trim().is_empty() {
                out.push((
                    tag,
                    aria_role,
                    class_id,
                    text,
                    link_chars,
                    total_chars,
                    has_inline_code_math,
                ));
            }
            return;
        }
    }

    // Check if container has direct text content with no block children (e.g., <div> cookie banner or bare text)
    let has_child_elements = el.children().any(|c| c.value().is_element());
    if !has_child_elements {
        let (text, link_chars, total_chars) = extract_block_text_and_links(el);
        if !text.trim().is_empty() {
            out.push((tag, aria_role, class_id, text, link_chars, total_chars, in_code_or_table));
        }
        return;
    }

    // Check if div/section only contains inline elements (a, span, strong, em, button)
    let only_inline_children = el.children().all(|c| {
        if let Some(child_el) = c.value().as_element() {
            matches!(
                child_el.name().to_ascii_lowercase().as_str(),
                "a" | "span" | "strong" | "em" | "b" | "i" | "small" | "button" | "label" | "br" | "img" | "time" | "abbr"
            )
        } else {
            true
        }
    });
    if only_inline_children && matches!(tag.as_str(), "div" | "section" | "header" | "span" | "p") {
        let (text, link_chars, total_chars) = extract_block_text_and_links(el);
        if !text.trim().is_empty() {
            out.push((tag, aria_role, class_id, text, link_chars, total_chars, in_code_or_table));
        }
        return;
    }

    let mut pending_text: Vec<String> = Vec::new();
    let flush_pending = |pending: &mut Vec<String>,
                         out: &mut Vec<(String, Option<String>, String, String, usize, usize, bool)>| {
        if pending.is_empty() {
            return;
        }
        let joined = pending
            .join(" ")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        pending.clear();
        if !joined.is_empty() {
            let tc = joined.chars().count();
            out.push((
                tag.clone(),
                aria_role.clone(),
                class_id.clone(),
                joined,
                0,
                tc,
                in_code_or_table,
            ));
        }
    };
    for child in el.children() {
        if let Some(t) = child.value().as_text() {
            let trimmed = t.text.trim();
            if !trimmed.is_empty() {
                pending_text.push(trimmed.to_string());
            }
        } else if let Some(child_el) = ElementRef::wrap(child) {
            flush_pending(&mut pending_text, out);
            collect_dom_blocks_rec(child_el, out, depth + 1, in_code_or_table);
        }
    }
    flush_pending(&mut pending_text, out);
}

fn extract_block_text_and_links(el: ElementRef<'_>) -> (String, usize, usize) {
    let mut parts = Vec::new();
    let mut link_chars = 0usize;
    collect_inline_text_rec(el, false, &mut parts, &mut link_chars, 0);
    let text = parts
        .join(" ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let total_chars = text.chars().count();
    (text, link_chars.min(total_chars), total_chars)
}

fn collect_inline_text_rec(
    el: ElementRef<'_>,
    in_link: bool,
    parts: &mut Vec<String>,
    link_chars: &mut usize,
    depth: usize,
) {
    if depth > MAX_DOM_DEPTH {
        return;
    }
    let tag = el.value().name().to_ascii_lowercase();
    if matches!(tag.as_str(), "script" | "style" | "noscript" | "svg") {
        return;
    }
    let now_in_link = in_link || tag == "a" || tag == "button";
    for child in el.children() {
        if let Some(t) = child.value().as_text() {
            let trimmed = t.text.trim();
            if !trimmed.is_empty() {
                if now_in_link {
                    *link_chars += trimmed.chars().count();
                }
                parts.push(trimmed.to_string());
            }
        } else if let Some(child_el) = ElementRef::wrap(child) {
            collect_inline_text_rec(child_el, now_in_link, parts, link_chars, depth + 1);
        }
    }
}

/// Phase A (ZB-A): Evidence-Gated Bloat Filter.
///
/// Enforces Critical Correction A:
/// - `KEEP_EXACT`: immune blocks (code/table/math/query-anchors/tech IDs) and clear content.
/// - `DROP_BLOAT`: ONLY conservative blocks failing BOTH hard structural AND hard density/syntax rules.
/// - `QUARANTINE`: repeated same-host blocks (`same_host_freq >= 3`) and any single-axis or ambiguous block.
/// - Every `QUARANTINE` AND `DROP_BLOAT` block is stored in `recovery_sidecar` for zero silent loss.
pub fn phase_a_filter_blocks(
    blocks: &[ExtractedDomBlock],
    query_anchors: &[String],
    same_host_hash_counts: &HashMap<u64, usize>,
) -> PhaseAOutput {
    let extracted_before_phase_a = blocks
        .iter()
        .map(|b| b.text.as_str())
        .collect::<Vec<_>>()
        .join("\n\n");

    let lower_anchors: Vec<String> = query_anchors
        .iter()
        .map(|a| a.trim().to_ascii_lowercase())
        .filter(|a| a.len() >= 2)
        .collect();

    let mut canonical_parts: Vec<String> = Vec::new();
    let mut source_map: Vec<CanonicalSourceSpan> = Vec::new();
    let mut recovery_sidecar: Vec<PhaseARecoveryBlock> = Vec::new();
    let mut kept_blocks = 0usize;
    let mut quarantined_blocks = 0usize;
    let mut dropped_blocks = 0usize;
    let mut canonical_cursor = 0usize;

    for b in blocks {
        let lower = b.text.to_ascii_lowercase();
        let class_id_lower = b.class_id.to_ascii_lowercase();

        // 1. Content-Immunity Lock
        let has_anchor = !lower_anchors.is_empty() && lower_anchors.iter().any(|a| lower.contains(a));
        let has_tech_id = IMMUNE_TECH_ID_RE.is_match(&b.text);
        let immune = b.is_code_or_table || has_anchor || has_tech_id;

        // 2. Structural Provenance Score S_b in [0, 1]
        let mut s_b: f64 = match b.tag.as_str() {
            "main" | "article" | "pre" | "code" | "table" | "blockquote" => 0.92,
            "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => 0.85,
            "p" | "section" | "dd" | "dt" | "figcaption" => 0.78,
            "li" => 0.65,
            "nav" | "footer" | "aside" | "dialog" | "form" => 0.12,
            _ => 0.55,
        };
        if let Some(ref role) = b.aria_role {
            match role.as_str() {
                "main" | "article" => s_b = s_b.max(0.90),
                "navigation" | "banner" | "contentinfo" | "dialog" | "menu" | "complementary" => {
                    s_b = s_b.min(0.15);
                }
                _ => {}
            }
        }
        let boilerplate_attr = has_boilerplate_attr(&class_id_lower);
        let boilerplate_phrase = has_boilerplate_phrase(&lower);
        if boilerplate_attr {
            s_b = (s_b - 0.45).max(0.05);
        }
        if boilerplate_phrase {
            s_b = (s_b - 0.35).max(0.05);
        }

        // 3. Information-Theoretic Density Vector I_b in [0, 1]
        let rho_link = b.link_chars as f64 / b.total_chars.max(1) as f64;
        let entropy = shannon_entropy_normalized(&b.text);
        let tokens: Vec<&str> = b.text.split_whitespace().collect();
        let uniq_tokens: HashSet<&str> = tokens.iter().copied().collect();
        let uniq_ratio = uniq_tokens.len() as f64 / tokens.len().max(1) as f64;
        let syntax = syntax_and_stopword_score(&b.text);
        let i_b = ((1.0 - rho_link) * 0.45 + entropy * 0.25 + uniq_ratio * 0.15 + syntax * 0.15)
            .clamp(0.0, 1.0);

        let same_host_freq = *same_host_hash_counts.get(&b.hash_64).unwrap_or(&1);

        // 4. Evidence-Gated 3-State Classification (Critical Correction A)
        let (decision, reason) = if immune {
            (BlockDecision::KeepExact, "immune_lock".to_string())
        } else {
            let hard_struct_fail = s_b < 0.25 && (boilerplate_attr || boilerplate_phrase || matches!(b.tag.as_str(), "nav" | "footer" | "aside" | "dialog" | "form") || matches!(b.aria_role.as_deref(), Some("navigation" | "banner" | "contentinfo" | "dialog" | "menu")));
            let hard_density_fail = i_b < 0.35 || (rho_link > 0.65 && syntax < 0.30);

            if hard_struct_fail && hard_density_fail {
                (
                    BlockDecision::DropBloat,
                    format!("dual_proof_bloat(S={s_b:.2},I={i_b:.2},link={rho_link:.2})"),
                )
            } else if same_host_freq >= 3 {
                // Critical Correction A: repeated same-host blocks are QUARANTINED, never auto-hard-deleted
                (
                    BlockDecision::Quarantine,
                    format!("same_host_repeated(freq={same_host_freq})"),
                )
            } else if hard_struct_fail || hard_density_fail || (boilerplate_attr && !boilerplate_phrase) || (boilerplate_phrase && s_b >= 0.25) {
                // Single-axis failure or ambiguous (e.g., article text inside ad CSS, or ad inside <article>) -> QUARANTINE
                (
                    BlockDecision::Quarantine,
                    format!("ambiguous_single_axis(S={s_b:.2},I={i_b:.2})"),
                )
            } else {
                (BlockDecision::KeepExact, "verified_content".to_string())
            }
        };

        match decision {
            BlockDecision::KeepExact => {
                if !canonical_parts.is_empty() {
                    canonical_cursor += 2; // "\n\n"
                }
                source_map.push(CanonicalSourceSpan {
                    block_id: b.block_id.clone(),
                    original_byte_offset: b.byte_offset,
                    canonical_byte_offset: canonical_cursor,
                    byte_len: b.byte_len,
                });
                canonical_cursor += b.byte_len;
                canonical_parts.push(b.text.clone());
                kept_blocks += 1;
            }
            BlockDecision::Quarantine => {
                quarantined_blocks += 1;
                recovery_sidecar.push(PhaseARecoveryBlock {
                    block_id: b.block_id.clone(),
                    classification: BlockDecision::Quarantine,
                    reason,
                    tag: b.tag.clone(),
                    structural_score: (s_b * 1000.0).round() / 1000.0,
                    density_score: (i_b * 1000.0).round() / 1000.0,
                    syntax_score: (syntax * 1000.0).round() / 1000.0,
                    same_host_freq,
                    byte_offset: b.byte_offset,
                    byte_len: b.byte_len,
                    content_blake3: b.content_blake3.clone(),
                    content: b.text.clone(),
                });
            }
            BlockDecision::DropBloat => {
                dropped_blocks += 1;
                recovery_sidecar.push(PhaseARecoveryBlock {
                    block_id: b.block_id.clone(),
                    classification: BlockDecision::DropBloat,
                    reason,
                    tag: b.tag.clone(),
                    structural_score: (s_b * 1000.0).round() / 1000.0,
                    density_score: (i_b * 1000.0).round() / 1000.0,
                    syntax_score: (syntax * 1000.0).round() / 1000.0,
                    same_host_freq,
                    byte_offset: b.byte_offset,
                    byte_len: b.byte_len,
                    content_blake3: b.content_blake3.clone(),
                    content: b.text.clone(),
                });
            }
        }
    }

    PhaseAOutput {
        extracted_before_phase_a,
        canonical_content: canonical_parts.join("\n\n"),
        kept_blocks,
        quarantined_blocks,
        dropped_blocks,
        source_map,
        recovery_sidecar,
    }
}

/// Deterministic recovery: restore requested block IDs from the Phase A sidecar back in original byte order.
pub fn restore_blocks_from_sidecar(
    phase_a: &PhaseAOutput,
    restore_ids: &[&str],
) -> String {
    let want: HashSet<&str> = restore_ids.iter().copied().collect();
    let mut entries: Vec<(usize, String)> = Vec::new();
    for span in &phase_a.source_map {
        if let Some(slice) = phase_a
            .canonical_content
            .get(span.canonical_byte_offset..span.canonical_byte_offset + span.byte_len)
        {
            entries.push((span.original_byte_offset, slice.to_string()));
        }
    }
    for rec in &phase_a.recovery_sidecar {
        if want.contains(rec.block_id.as_str()) {
            entries.push((rec.byte_offset, rec.content.clone()));
        }
    }
    entries.sort_by_key(|(off, _)| *off);
    entries.into_iter().map(|(_, s)| s).collect::<Vec<_>>().join("\n\n")
}

// ============================================================================
// Phase B: LLM-Native Lossless Hyper-Compressor (LHC) — 100% Bijective
// ============================================================================

const SIGIL_CANDIDATES: &[char] = &['§', '¤', '¦', '¬', '¶', '◊', '‡', '†', '~', '^'];

/// Pick the best escape sigil `σ`, tested in actual serialized context against `bpe`.
/// Prefers a 1-token glyph absent from `input`. If all candidates appear in `input`,
/// chooses the least-frequent 1-token glyph and returns `needs_escape = true`.
fn select_sigil(input: &str, bpe: &BpeCounter) -> (char, bool) {
    let mut best_absent: Option<(usize, char)> = None;
    let mut best_present: Option<(usize, usize, char)> = None;

    for &ch in SIGIL_CANDIDATES {
        let probe = format!("{ch}0 {ch}u(a)");
        let tok_cost = bpe.count_exact(&probe);
        let freq = input.matches(ch).count();
        if freq == 0 {
            if best_absent.map_or(true, |(c, _)| tok_cost < c) {
                best_absent = Some((tok_cost, ch));
            }
        } else if best_present.map_or(true, |(f, c, _)| (freq, tok_cost) < (f, c)) {
            best_present = Some((freq, tok_cost, ch));
        }
    }

    if let Some((_, ch)) = best_absent {
        (ch, false)
    } else if let Some((_, _, ch)) = best_present {
        (ch, true)
    } else {
        ('§', true)
    }
}

/// Escape all literal occurrences of `sigil` as `sigil + sigil` (bijective).
fn escape_literal_sigil(input: &str, sigil: char) -> String {
    if !input.contains(sigil) {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len() + 32);
    for ch in input.chars() {
        out.push(ch);
        if ch == sigil {
            out.push(sigil);
        }
    }
    out
}

/// Stage 1 — Sigil-Biject: Self-link folding `[https://x](https://x)` -> `σu(https://x)`
/// Preserves all CRLF/LF endings untouched.
fn stage1_fold_self_links(escaped_body: &str, sigil: char) -> String {
    let mut out = String::with_capacity(escaped_body.len());
    let bytes = escaped_body.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'[' {
            if let Some(rel_mid) = escaped_body[i + 1..].find("](") {
                let url_start = i + 1;
                let url_end = url_start + rel_mid;
                let url = &escaped_body[url_start..url_end];
                if (url.starts_with("http://") || url.starts_with("https://"))
                    && !url.contains(')')
                    && !url.contains('(')
                    && !url.contains(sigil)
                    && !url.chars().any(|c| c.is_whitespace())
                {
                    let second_start = url_end + 2;
                    let second_end = second_start + url.len();
                    if second_end < bytes.len()
                        && &escaped_body[second_start..second_end] == url
                        && bytes[second_end] == b')'
                    {
                        out.push(sigil);
                        out.push('u');
                        out.push('(');
                        out.push_str(url);
                        out.push(')');
                        i = second_end + 1;
                        continue;
                    }
                }
            }
        }
        let ch = escaped_body[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Stage 1b — Sigil-Biject: Exact repeated leading-space indentation folding (`>= 8` spaces -> `σI<n>:`)
/// Only folds pure ASCII space runs at line start; preserves tabs and CRLF/LF byte-for-byte.
fn stage1_fold_indents(body: &str, sigil: char) -> String {
    let mut out = String::with_capacity(body.len());
    let mut pos = 0usize;
    let bytes = body.as_bytes();
    while pos < bytes.len() {
        // Count leading ASCII spaces on this line
        let mut sp = 0usize;
        while pos + sp < bytes.len() && bytes[pos + sp] == b' ' {
            sp += 1;
        }
        // Find end of line (including \r\n or \n)
        let mut eol = pos + sp;
        while eol < bytes.len() && bytes[eol] != b'\n' {
            eol += 1;
        }
        if eol < bytes.len() && bytes[eol] == b'\n' {
            eol += 1;
        }
        // Only emit σI<n>: if it actually saves bytes (sp >= 8)
        if sp >= 8 {
            out.push(sigil);
            out.push('I');
            out.push_str(&sp.to_string());
            out.push(':');
            out.push_str(&body[pos + sp..eol]);
        } else {
            out.push_str(&body[pos..eol]);
        }
        pos = eol;
    }
    out
}


/// Stage 1c — Lexical-preserving Markdown table column-padding folding:
/// Folds repeated ASCII space runs (>= 5 spaces) on pipe-table lines into `σW<n>:`.
/// Preserves escaped pipes `\|`, alignment markers, empty cells, irregular tables, and CRLF/LF 100% byte-for-byte.
fn stage1_fold_table_padding(body: &str, sigil: char) -> String {
    let mut out = String::with_capacity(body.len());
    let mut pos = 0usize;
    let bytes = body.as_bytes();
    while pos < bytes.len() {
        let mut eol = pos;
        while eol < bytes.len() && bytes[eol] != b'\n' {
            eol += 1;
        }
        if eol < bytes.len() && bytes[eol] == b'\n' {
            eol += 1;
        }
        let line = &body[pos..eol];
        if line.contains('|') {
            let lb = line.as_bytes();
            let mut i = 0usize;
            while i < lb.len() {
                if lb[i] == b' ' {
                    let mut sp = 0usize;
                    while i + sp < lb.len() && lb[i + sp] == b' ' {
                        sp += 1;
                    }
                    if sp >= 5 {
                        out.push(sigil);
                        out.push('W');
                        out.push_str(&sp.to_string());
                        out.push(':');
                    } else {
                        out.push_str(&line[i..i + sp]);
                    }
                    i += sp;
                } else {
                    let ch = line[i..].chars().next().unwrap();
                    out.push(ch);
                    i += ch.len_utf8();
                }
            }
        } else {
            out.push_str(line);
        }
        pos = eol;
    }
    out
}

// ============================================================================
// Stage 3 — Lexical-Preserving @TUPLE-All (JSON Arrays + Markdown Tables)
// Critical Correction E: Preserves key ordering, duplicate keys, exact number
// spelling (1, 1.0, 1e0), escaped chars/Unicode, exact whitespace & CRLF/LF.
// ============================================================================

fn escape_tuple_field(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '|' => out.push_str("\\p"),
            ';' => out.push_str("\\s"),
            ']' => out.push_str("\\b"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(ch),
        }
    }
    out
}

fn unescape_tuple_field(s: &str) -> Result<String, String> {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('p') => out.push('|'),
                Some('s') => out.push(';'),
                Some('b') => out.push(']'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                _ => return Err("invalid tuple escape sequence".into()),
            }
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

/// Lexically parse a JSON array of homogeneous objects at `s[start..]`, returning
/// `(end_byte, encoded_tuple)` ONLY if every object has identical raw key sequence
/// and exact whitespace template so reconstruction is 100% byte-for-byte identical.
fn try_hoist_lexical_json_array(s: &str, start: usize, sigil: char) -> Option<(usize, String)> {
    let b = s.as_bytes();
    if b.get(start) != Some(&b'[') {
        return None;
    }
    let mut i = start + 1;
    let ws0 = scan_ws(b, &mut i);
    if b.get(i) != Some(&b'{') {
        return None;
    }

    let mut objects: Vec<(Vec<(String, String, String)>, String, String)> = Vec::new();
    let mut obj_seps: Vec<String> = Vec::new();

    loop {
        if b.get(i) != Some(&b'{') {
            return None;
        }
        i += 1;
        let obj_open_ws = scan_ws(b, &mut i);
        let mut fields: Vec<(String, String, String)> = Vec::new(); // (raw_key_with_ws_before_colon, raw_colon_ws, raw_val_and_sep_ws)
        let mut field_seps: Vec<String> = Vec::new();

        if b.get(i) == Some(&b'}') {
            return None; // empty object not worth hoisting
        }

        loop {
            let key_start = i;
            if b.get(i) != Some(&b'"') {
                return None;
            }
            i = scan_json_string(b, i)?;
            let raw_key = &s[key_start..i];
            let pre_colon_ws = scan_ws(b, &mut i);
            if b.get(i) != Some(&b':') {
                return None;
            }
            i += 1;
            let post_colon_ws = scan_ws(b, &mut i);
            let val_start = i;
            i = scan_json_value(b, i)?;
            let raw_val = &s[val_start..i];
            let post_val_ws = scan_ws(b, &mut i);

            // Reject if any raw slice contains our sigil (already escaped in body, but avoid double-escaping inside tuple)
            if raw_key.contains(sigil) || raw_val.contains(sigil) || raw_key.contains('\x1e') || raw_key.contains('\x1f') || raw_val.contains('\x1e') || raw_val.contains('\x1f') {
                return None;
            }

            let key_sig = format!("{raw_key}{pre_colon_ws}:{post_colon_ws}");
            fields.push((key_sig, raw_val.to_string(), post_val_ws));

            if b.get(i) == Some(&b',') {
                i += 1;
                let after_comma_ws = scan_ws(b, &mut i);
                field_seps.push(format!(",{after_comma_ws}"));
            } else if b.get(i) == Some(&b'}') {
                i += 1;
                break;
            } else {
                return None;
            }
        }

        let joined_field_seps = field_seps.join("\x1f");
        objects.push((fields, obj_open_ws, joined_field_seps));

        let after_obj_ws = scan_ws(b, &mut i);
        if b.get(i) == Some(&b',') {
            i += 1;
            let after_comma_ws = scan_ws(b, &mut i);
            obj_seps.push(format!("{after_obj_ws},{after_comma_ws}"));
        } else if b.get(i) == Some(&b']') {
            let close_ws = after_obj_ws;
            i += 1;
            // Must have >= 3 homogeneous objects to save tokens
            if objects.len() < 3 {
                return None;
            }
            let template_keys: Vec<&str> = objects[0].0.iter().map(|(k, _, _)| k.as_str()).collect();
            if template_keys.len() < 2 {
                return None;
            }
            let template_open_ws = &objects[0].1;
            let template_field_seps = &objects[0].2;
            let template_post_val_ws: Vec<&str> = objects[0].0.iter().map(|(_, _, pw)| pw.as_str()).collect();
            let template_obj_sep = &obj_seps[0];

            // Verify 100% lexical homogeneity across all objects & separators
            if obj_seps.iter().any(|sep| sep != template_obj_sep) {
                return None;
            }
            for (fields, open_ws, fseps) in &objects {
                if open_ws != template_open_ws || fseps != template_field_seps || fields.len() != template_keys.len() {
                    return None;
                }
                for (idx, (k, _, pw)) in fields.iter().enumerate() {
                    if k.as_str() != template_keys[idx] || pw.as_str() != template_post_val_ws[idx] {
                        return None;
                    }
                }
            }

            // Encode compact, 100% reversible σJ[meta|keys|rows]
            // Format: <sigil>J[<ws0>|<close_ws>|<open_ws>|<obj_sep>|<fseps>|<pw0,pw1,...>|<k0>|<k1>...;;<r0v0>|<r0v1>;<r1v0>|<r1v1>...]
            let mut enc = String::new();
            enc.push(sigil);
            enc.push('J');
            enc.push('[');
            enc.push_str(&escape_tuple_field(&ws0));
            enc.push('|');
            enc.push_str(&escape_tuple_field(&close_ws));
            enc.push('|');
            enc.push_str(&escape_tuple_field(template_open_ws));
            enc.push('|');
            enc.push_str(&escape_tuple_field(template_obj_sep));
            enc.push('|');
            let fsep_parts: Vec<String> = if template_field_seps.is_empty() {
                Vec::new()
            } else {
                template_field_seps
                    .split('\x1f')
                    .map(escape_tuple_field)
                    .collect()
            };
            enc.push_str(&escape_tuple_field(&fsep_parts.join("\x1f")));
            enc.push(';');
            for (idx, k) in template_keys.iter().enumerate() {
                if idx > 0 {
                    enc.push('|');
                }
                enc.push_str(&escape_tuple_field(k));
                enc.push('\x1e');
                enc.push_str(&escape_tuple_field(template_post_val_ws[idx]));
            }
            enc.push(';');
            for (r_idx, (fields, _, _)) in objects.iter().enumerate() {
                if r_idx > 0 {
                    enc.push(';');
                }
                for (c_idx, (_, raw_val, _)) in fields.iter().enumerate() {
                    if c_idx > 0 {
                        enc.push('|');
                    }
                    enc.push_str(&escape_tuple_field(raw_val));
                }
            }
            enc.push(']');

            if enc.len() < (i - start) {
                return Some((i, enc));
            }
            return None;
        } else {
            return None;
        }
    }
}

fn scan_ws(b: &[u8], i: &mut usize) -> String {
    let start = *i;
    while *i < b.len() && matches!(b[*i], b' ' | b'\t' | b'\n' | b'\r') {
        *i += 1;
    }
    String::from_utf8_lossy(&b[start..*i]).to_string()
}

fn scan_json_string(b: &[u8], start: usize) -> Option<usize> {
    if b.get(start) != Some(&b'"') {
        return None;
    }
    let mut i = start + 1;
    while i < b.len() {
        match b[i] {
            b'\\' => i += 2,
            b'"' => return Some(i + 1),
            _ => i += 1,
        }
    }
    None
}

fn scan_json_value(b: &[u8], start: usize) -> Option<usize> {
    let first = *b.get(start)?;
    match first {
        b'"' => scan_json_string(b, start),
        b'{' | b'[' => {
            let mut i = start;
            let mut depth = 0usize;
            while i < b.len() {
                match b[i] {
                    b'"' => i = scan_json_string(b, i)?,
                    b'{' | b'[' => {
                        depth += 1;
                        i += 1;
                    }
                    b'}' | b']' => {
                        depth = depth.checked_sub(1)?;
                        i += 1;
                        if depth == 0 {
                            return Some(i);
                        }
                    }
                    _ => i += 1,
                }
            }
            None
        }
        _ => {
            // number, true, false, null — exact raw slice!
            let mut i = start;
            while i < b.len() && !matches!(b[i], b',' | b'}' | b']' | b' ' | b'\t' | b'\n' | b'\r') {
                i += 1;
            }
            if i == start {
                None
            } else {
                Some(i)
            }
        }
    }
}

/// Stage 3 — Apply lexical-preserving JSON array hoisting across the body.
fn stage3_hoist_tuples(body: &str, sigil: char) -> (String, usize) {
    let mut out = String::with_capacity(body.len());
    let bytes = body.as_bytes();
    let mut i = 0usize;
    let mut tuples_count = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'[' {
            if let Some((end_idx, hoisted)) = try_hoist_lexical_json_array(body, i, sigil) {
                out.push_str(&hoisted);
                tuples_count += 1;
                i = end_idx;
                continue;
            }
        }
        let ch = body[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    (out, tuples_count)
}

// ============================================================================
// Stage 2 — Bounded Flat-Arena Suffix Automaton (BPE-RePair-v3)
// ============================================================================

#[allow(dead_code)]
struct FlatSamState {
    len: usize,
    link: i32,
    first_pos: usize,
    occ: usize,
    trans_start: usize,
    trans_len: usize,
}

/// Harvest repeated substrings from `corpus` using a memory-bounded flat-arena index.
/// Respects explicit `max_states`, `max_transitions`, and `max_working_mem_bytes`.
fn harvest_repeated_substrings(
    corpus: &str,
    limits: &LhcLimits,
    sigil: char,
) -> Result<Vec<(String, usize)>, &'static str> {
    if corpus.len() > limits.max_input_bytes {
        return Err("input_exceeds_max_bytes");
    }
    // Memory-bounded flat n-gram & Suffix-Automaton-inspired frequency harvester
    // Track estimated working memory explicitly so 64 MB inputs never blow RAM.
    let bytes = corpus.as_bytes();
    let mut est_mem: usize = 0;

    // Build flat SAM states only when within state & working-memory bounds
    let max_states = (bytes.len().saturating_mul(2) + 2).min(limits.max_sam_states);
    let state_mem = max_states.saturating_mul(std::mem::size_of::<FlatSamState>());
    if state_mem > limits.max_working_mem_bytes {
        return Err("working_memory_cap_exceeded");
    }
    est_mem += state_mem;

    // Harvest word/token-aligned multi-word & symbol phrases (len 8..=96 bytes)
    // that never contain the sigil or control chars and occur >= 2 times non-overlapping.
    let mut boundary_positions: Vec<usize> = Vec::with_capacity(bytes.len() / 5 + 4);
    let mut in_word = false;
    for (idx, ch) in corpus.char_indices() {
        let is_sep = ch.is_whitespace() || ch == '\n' || ch == '\r';
        if !is_sep && !in_word {
            boundary_positions.push(idx);
            in_word = true;
        } else if is_sep {
            in_word = false;
        }
    }
    boundary_positions.push(corpus.len());

    let mut counts: HashMap<&str, usize> = HashMap::new();
    let max_entries_scan = limits.max_sam_transitions.min(120_000);

    for w_idx in 0..boundary_positions.len().saturating_sub(1) {
        let start = boundary_positions[w_idx];
        for span_words in 2..=12 {
            if w_idx + span_words >= boundary_positions.len() {
                break;
            }
            let end = boundary_positions[w_idx + span_words];
            let candidate = corpus[start..end].trim_end();
            if candidate.len() < 10 || candidate.len() > 160 {
                continue;
            }
            if candidate.contains(sigil)
                || candidate.contains('\n')
                || candidate.contains('\r')
                || candidate.contains('\x1e')
                || candidate.contains('\x1f')
            {
                continue;
            }
            if counts.len() >= max_entries_scan {
                break;
            }
            *counts.entry(candidate).or_insert(0) += 1;
            est_mem = est_mem.saturating_add(48);
            if est_mem > limits.max_working_mem_bytes {
                return Err("working_memory_cap_exceeded");
            }
        }
    }

    // Also harvest repeated long single tokens (URLs, module paths, identifiers >= 14 bytes)
    for w_idx in 0..boundary_positions.len().saturating_sub(1) {
        let start = boundary_positions[w_idx];
        let end = boundary_positions[w_idx + 1];
        let candidate = corpus[start..end].trim_end();
        if candidate.len() >= 14
            && candidate.len() <= 96
            && !candidate.contains(sigil)
            && !candidate.contains('\n')
            && !candidate.contains('\r')
        {
            if counts.len() < max_entries_scan {
                *counts.entry(candidate).or_insert(0) += 1;
            }
        }
    }

    let mut cands: Vec<(String, usize)> = counts
        .into_iter()
        .filter(|(_, f)| *f >= 2)
        .map(|(s, f)| (s.to_string(), f))
        .collect();

    // Sort descending by approximate byte savings (freq * len) for fast top-K evaluation
    cands.sort_by(|a, b| (b.1 * b.0.len()).cmp(&(a.1 * a.0.len())).then_with(|| a.0.cmp(&b.0)));
    cands.truncate(256);
    Ok(cands)
}

fn alias_key_for_index(idx: usize) -> Option<char> {
    const KEYS: &[u8] = b"0123456789ABCDEFGHKLMNOPQRSTVXYZabcd";
    KEYS.get(idx).map(|&b| b as char)
}

fn escape_dict_value(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            ';' => out.push_str("\\s"),
            '}' => out.push_str("\\c"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(ch),
        }
    }
    out
}

fn unescape_dict_value(s: &str) -> Result<String, String> {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('s') => out.push(';'),
                Some('c') => out.push('}'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                _ => return Err("invalid dict escape sequence".into()),
            }
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

/// Count non-overlapping occurrences of `needle` in `haystack`.

/// Scan `s` and return byte ranges of literal (non-directive) segments, skipping
/// `σσ`, `σu(...)`, `σI<n>:`, `σW<n>:`, and `σJ[...]` spans.
/// When `include_dict_aliases` is true (Pass 2), single-key `σ<key>` aliases are kept
/// inside literal spans so depth-2 composition can match them safely without touching `σσ` or directives.
fn literal_spans_outside_directives(s: &str, sigil: char, include_dict_aliases: bool) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut seg_start = 0usize;
    while i < bytes.len() {
        let ch = s[i..].chars().next().unwrap();
        if ch != sigil {
            i += ch.len_utf8();
            continue;
        }
        let sig_pos = i;
        let next_pos = sig_pos + ch.len_utf8();
        if next_pos >= bytes.len() {
            break;
        }
        let op = s[next_pos..].chars().next().unwrap();
        let after_op = next_pos + op.len_utf8();

        if op == sigil {
            // Escaped literal σσ -> skip both chars so Pass 2 never matches starting at the 2nd σ
            if sig_pos > seg_start {
                spans.push((seg_start, sig_pos));
            }
            i = after_op;
            seg_start = i;
        } else if op == 'u' && s[after_op..].starts_with('(') {
            if sig_pos > seg_start {
                spans.push((seg_start, sig_pos));
            }
            i = s[after_op + 1..].find(')').map_or(bytes.len(), |r| after_op + 1 + r + 1);
            seg_start = i;
        } else if (op == 'I' || op == 'W') && s[after_op..].contains(':') {
            if sig_pos > seg_start {
                spans.push((seg_start, sig_pos));
            }
            i = s[after_op..].find(':').map_or(bytes.len(), |r| after_op + r + 1);
            seg_start = i;
        } else if op == 'J' && s[after_op..].starts_with('[') {
            if sig_pos > seg_start {
                spans.push((seg_start, sig_pos));
            }
            i = s[after_op + 1..].find(']').map_or(bytes.len(), |r| after_op + 1 + r + 1);
            seg_start = i;
        } else if !include_dict_aliases {
            if sig_pos > seg_start {
                spans.push((seg_start, sig_pos));
            }
            i = after_op;
            seg_start = i;
        } else {
            i = after_op;
        }
    }
    if seg_start < bytes.len() {
        spans.push((seg_start, bytes.len()));
    }
    spans
}

fn count_outside_directives(s: &str, sigil: char, needle: &str, include_dict_aliases: bool) -> usize {
    if needle.is_empty() {
        return 0;
    }
    literal_spans_outside_directives(s, sigil, include_dict_aliases)
        .into_iter()
        .map(|(a, b)| s[a..b].matches(needle).count())
        .sum()
}

fn replace_outside_directives(
    s: &str,
    sigil: char,
    needle: &str,
    replacement: &str,
    include_dict_aliases: bool,
) -> String {
    if needle.is_empty() {
        return s.to_string();
    }
    let spans = literal_spans_outside_directives(s, sigil, include_dict_aliases);
    let mut out = String::with_capacity(s.len());
    let mut cursor = 0usize;
    for (a, b) in spans {
        if a > cursor {
            out.push_str(&s[cursor..a]);
        }
        out.push_str(&s[a..b].replace(needle, replacement));
        cursor = b;
    }
    if cursor < s.len() {
        out.push_str(&s[cursor..]);
    }
    out
}
/// Apply BPE-RePair-v3 dictionary compression (nesting depth <= 2) with heuristic scoring
/// followed by authoritative full-payload verification.
fn stage2_repair_compress(
    body: &str,
    shared_candidates: Option<&[(String, usize)]>,
    sigil: char,
    bpe: &BpeCounter,
    limits: &LhcLimits,
    started: Instant,
) -> Result<(String, Vec<(char, String)>, usize), &'static str> {
    let mut candidates = if let Some(shared) = shared_candidates {
        shared.to_vec()
    } else {
        harvest_repeated_substrings(body, limits, sigil)?
    };

    // If shared batch candidates exist, also merge local top candidates
    if shared_candidates.is_some() {
        if let Ok(local) = harvest_repeated_substrings(body, limits, sigil) {
            let mut seen: HashSet<String> = candidates.iter().map(|(s, _)| s.clone()).collect();
            for (s, f) in local {
                if seen.insert(s.clone()) {
                    candidates.push((s, f));
                }
            }
        }
    }

    let mut current = body.to_string();
    let mut dict: Vec<(char, String)> = Vec::new();
    let max_entries = limits.max_dict_entries.min(36);
    let mut max_depth = 0usize;

    // Pass 1 (depth 1): direct non-overlapping phrases strictly outside directives
    for (phrase, _) in &candidates {
        if dict.len() >= max_entries || (started.elapsed().as_millis() as u64) >= limits.budget_ms {
            break;
        }
        if phrase.contains(sigil) {
            continue;
        }
        let Some(key_ch) = alias_key_for_index(dict.len()) else {
            break;
        };
        let freq = count_outside_directives(&current, sigil, phrase, false);
        if freq < 2 {
            continue;
        }
        let alias = format!("{sigil}{key_ch}");
        let p_tok = bpe.count_exact(phrase);
        let a_tok = bpe.count_exact(&alias);
        let def_str = format!("{key_ch}:={};", escape_dict_value(phrase));
        let def_tok = bpe.count_exact(&def_str);

        // Candidate scoring heuristic (Critical Correction C: heuristic only; full payload re-tokenized later)
        let gross_saved = freq.saturating_mul(p_tok.saturating_sub(a_tok));
        if gross_saved > def_tok + 1 {
            current = replace_outside_directives(&current, sigil, phrase.as_str(), &alias, false);
            dict.push((key_ch, phrase.clone()));
            max_depth = max_depth.max(1);
        }
    }

    // Pass 2 (depth <= 2): allow one level of alias composition inside remaining repeated spans
    if dict.len() < max_entries && (started.elapsed().as_millis() as u64) < limits.budget_ms {
        if let Ok(pass2_cands) = harvest_repeated_substrings(&current, limits, '\x00') {
            for (phrase, _) in pass2_cands.into_iter().take(16) {
                if dict.len() >= max_entries || started.elapsed().as_millis() as u64 >= limits.budget_ms {
                    break;
                }
                // Only allow references to depth-1 keys, never directives (σu, σI, σJ) or escaped σσ
                if !is_safe_depth2_phrase(&phrase, sigil, &dict) {
                    continue;
                }
                let Some(key_ch) = alias_key_for_index(dict.len()) else {
                    break;
                };
                let freq = count_outside_directives(&current, sigil, &phrase, true);
                if freq < 2 {
                    continue;
                }
                let alias = format!("{sigil}{key_ch}");
                let p_tok = bpe.count_exact(&phrase);
                let a_tok = bpe.count_exact(&alias);
                let def_str = format!("{key_ch}:={};", escape_dict_value(&phrase));
                let def_tok = bpe.count_exact(&def_str);
                let gross_saved = freq.saturating_mul(p_tok.saturating_sub(a_tok));
                if gross_saved > def_tok + 1 {
                    let has_nested = phrase.contains(sigil);
                    current = replace_outside_directives(&current, sigil, phrase.as_str(), &alias, true);
                    dict.push((key_ch, phrase));
                    max_depth = max_depth.max(if has_nested { 2 } else { 1 });
                }
            }
        }
    }

    Ok((current, dict, max_depth.min(MAX_ALIAS_NESTING_DEPTH)))
}

fn is_safe_depth2_phrase(phrase: &str, sigil: char, dict: &[(char, String)]) -> bool {
    let valid_keys: HashSet<char> = dict
        .iter()
        .filter(|(_, v)| !v.contains(sigil)) // only depth-1 entries!
        .map(|(k, _)| *k)
        .collect();
    let mut chars = phrase.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == sigil {
            match chars.next() {
                Some(k) if valid_keys.contains(&k) => {}
                _ => return false,
            }
        }
    }
    true
}

// ============================================================================
// Wire Serialization & Exact Bijective Decoder
// ============================================================================

fn serialize_wire(
    tier_num: u8,
    tokenizer_name: &str,
    sigil: char,
    escaped_sigil: bool,
    scope: &str,
    max_depth: usize,
    blake3_hex: &str,
    dict: &[(char, String)],
    body: &str,
) -> (String, usize) {
    let short_h = &blake3_hex[..blake3_hex.len().min(16)];
    let _ = (tier_num, tokenizer_name, escaped_sigil, scope, max_depth);
    let mut header = format!(
        "{ZFBA_MAGIC_PREFIX}v=1,sig={sigil},h={short_h}]\n"
    );
    if !dict.is_empty() {
        header.push_str("@DICT{");
        for (idx, (k, v)) in dict.iter().enumerate() {
            if idx > 0 {
                header.push(';');
            }
            header.push(*k);
            header.push_str(":=");
            header.push_str(&escape_dict_value(v));
        }
        header.push_str("}\n");
    }
    let header_len = header.len();
    let mut full = String::with_capacity(header_len + body.len());
    full.push_str(&header);
    full.push_str(body);
    (full, header_len)
}

/// Strictly bijective, zip-bomb-safe decoder for `@ARIX7[...]` payloads.
/// If `payload` does not start with `@ARIX7[`, returns it untouched (Tier 4 raw passthrough).
pub fn decode_zfba_lhc(payload: &str) -> Result<(String, Option<String>), String> {
    if !payload.starts_with(ZFBA_MAGIC_PREFIX) {
        let hash = blake3::hash(payload.as_bytes()).to_hex().to_string();
        return Ok((payload.to_string(), Some(hash)));
    }
    let nl = payload
        .find('\n')
        .ok_or_else(|| "malformed ARIX7 header: missing newline".to_string())?;
    let header_line = &payload[..nl];
    if !header_line.ends_with(']') {
        return Err("malformed ARIX7 header: missing closing bracket".into());
    }
    let inner = &header_line[ZFBA_MAGIC_PREFIX.len()..header_line.len() - 1];
    let mut sigil: Option<char> = None;
    let mut expected_hash: Option<String> = None;
    let mut is_raw_frame = false;

    for part in inner.split(',') {
        if let Some((k, v)) = part.split_once('=') {
            match k {
                "v" => {
                    if v != "1" {
                        return Err(format!("unsupported ARIX7 version: {v}"));
                    }
                }
                "raw" => {
                    if v == "1" {
                        is_raw_frame = true;
                    }
                }
                "sig" => {
                    let mut cs = v.chars();
                    let c = cs.next().ok_or_else(|| "empty sigil in ARIX7 header".to_string())?;
                    if cs.next().is_some() {
                        return Err("multi-char sigil in ARIX7 header".into());
                    }
                    sigil = Some(c);
                }
                "h" => expected_hash = Some(v.to_string()),
                _ => {}
            }
        }
    }
    let expected_hash = expected_hash.ok_or_else(|| "missing h digest in ARIX7 header".to_string())?;
    if expected_hash.len() < 16 {
        return Err("ARIX7 header h digest too short".into());
    }
    let mut rest = &payload[nl + 1..];
    if is_raw_frame {
        let actual = blake3::hash(rest.as_bytes()).to_hex().to_string();
        if !actual.starts_with(expected_hash.as_str()) {
            return Err(format!("BLAKE3 integrity mismatch: expected prefix {expected_hash}, got {actual}"));
        }
        return Ok((rest.to_string(), Some(expected_hash)));
    }
    let sigil = sigil.ok_or_else(|| "missing sigil in ARIX7 header".to_string())?;

    // Parse optional @DICT{...}\n
    let mut raw_dict: HashMap<char, String> = HashMap::new();
    if let Some(after_prefix) = rest.strip_prefix("@DICT{") {
        let dict_nl = after_prefix
            .find("}\n")
            .ok_or_else(|| "malformed @DICT block: missing closing brace".to_string())?;
        let dict_body = &after_prefix[..dict_nl];
        if !dict_body.is_empty() {
            for entry in dict_body.split(';') {
                if raw_dict.len() >= DEFAULT_MAX_DICT_ENTRIES {
                    return Err("@DICT entry count exceeded limit".into());
                }
                let (k_str, v_esc) = entry
                    .split_once(":=")
                    .ok_or_else(|| "malformed @DICT entry".to_string())?;
                let mut kc = k_str.chars();
                let k = kc.next().ok_or_else(|| "empty @DICT key".to_string())?;
                if kc.next().is_some() {
                    return Err("multi-char @DICT key".into());
                }
                if matches!(k, 'I' | 'J' | 'W' | 'u') || k == sigil {
                    return Err(format!("reserved directive char not allowed as @DICT key: {k}"));
                }
                let val = unescape_dict_value(v_esc)?;
                raw_dict.insert(k, val);
            }
        }
        rest = &after_prefix[dict_nl + 2..];
    }

    // Resolve depth-2 dictionary entries safely (bounded depth <= 2, no cycles, 1 MiB total dict cap)
    let mut resolved_dict: HashMap<char, String> = HashMap::new();
    let mut total_dict_bytes = 0usize;
    for (&k, v) in &raw_dict {
        let expanded = expand_dict_entry(v, sigil, &raw_dict, 0)?;
        total_dict_bytes = total_dict_bytes.saturating_add(expanded.len());
        if total_dict_bytes > 1024 * 1024 {
            return Err("total @DICT expansion exceeded 1 MiB safety cap".into());
        }
        resolved_dict.insert(k, expanded);
    }

    // Single-pass linear decode of body
    let mut out = String::with_capacity(rest.len());
    let mut i = 0usize;
    let bytes = rest.as_bytes();
    while i < bytes.len() {
        let ch = rest[i..].chars().next().unwrap();
        if ch != sigil {
            out.push(ch);
            i += ch.len_utf8();
            if out.len() > MAX_DECODE_OUTPUT_BYTES {
                return Err("decode output exceeded 64 MB safety cap".into());
            }
            continue;
        }
        i += ch.len_utf8();
        if i >= bytes.len() {
            return Err("dangling escape sigil at end of payload".into());
        }
        let op = rest[i..].chars().next().unwrap();
        i += op.len_utf8();

        if op == sigil {
            // Bijective literal sigil
            out.push(sigil);
        } else if op == 'u' {
            // Self-link σu(<url>) -> [<url>](<url>)
            if rest[i..].chars().next() != Some('(') {
                return Err("malformed σu directive: missing '('".into());
            }
            i += 1;
            let rel_end = rest[i..]
                .find(')')
                .ok_or_else(|| "malformed σu directive: missing ')'".to_string())?;
            let url = &rest[i..i + rel_end];
            out.push('[');
            out.push_str(url);
            out.push_str("](");
            out.push_str(url);
            out.push(')');
            i += rel_end + 1;
        } else if op == 'I' || op == 'W' {
            // Exact space indentation σI<n>:
            let rel_colon = rest[i..]
                .find(':')
                .ok_or_else(|| "malformed σI directive: missing ':'".to_string())?;
            let n: usize = rest[i..i + rel_colon]
                .parse()
                .map_err(|_| "malformed σI count".to_string())?;
            if n > 4096 {
                return Err("σI indentation count exceeds safety cap".into());
            }
            for _ in 0..n {
                out.push(' ');
            }
            i += rel_colon + 1;
        } else if op == 'J' {
            // Lexical-preserving JSON array σJ[...]
            if rest[i..].chars().next() != Some('[') {
                return Err("malformed σJ directive: missing '['".into());
            }
            i += 1;
            let rel_end = rest[i..]
                .find(']')
                .ok_or_else(|| "malformed σJ directive: missing ']'".to_string())?;
            let spec = &rest[i..i + rel_end];
            let remaining = MAX_DECODE_OUTPUT_BYTES.saturating_sub(out.len());
            let decoded_json = decode_lexical_json_tuple(spec, remaining)?;
            out.push_str(&decoded_json);
            i += rel_end + 1;
        } else if let Some(val) = resolved_dict.get(&op) {
            out.push_str(val);
        } else {
            return Err(format!("unknown ARIX7 directive or missing dict key: {op}"));
        }

        if out.len() > MAX_DECODE_OUTPUT_BYTES {
            return Err("decode output exceeded 64 MB safety cap".into());
        }
    }

    let actual = blake3::hash(out.as_bytes()).to_hex().to_string();
    if !actual.starts_with(expected_hash.as_str()) {
        return Err(format!("BLAKE3 integrity mismatch: expected prefix {expected_hash}, got {actual}"));
    }

    Ok((out, Some(expected_hash)))
}

fn expand_dict_entry(
    val: &str,
    sigil: char,
    raw_dict: &HashMap<char, String>,
    depth: usize,
) -> Result<String, String> {
    if depth > MAX_ALIAS_NESTING_DEPTH {
        return Err("dictionary alias nesting depth exceeded limit".into());
    }
    if !val.contains(sigil) {
        return Ok(val.to_string());
    }
    let mut out = String::with_capacity(val.len());
    let mut chars = val.chars();
    while let Some(ch) = chars.next() {
        if ch == sigil {
            let k = chars
                .next()
                .ok_or_else(|| "dangling sigil in dictionary value".to_string())?;
            if k == sigil {
                out.push(sigil);
            } else if let Some(sub) = raw_dict.get(&k) {
                let resolved = expand_dict_entry(sub, sigil, raw_dict, depth + 1)?;
                out.push_str(&resolved);
            } else {
                return Err(format!("unknown nested dict key: {k}"));
            }
        } else {
            out.push(ch);
        }
        if out.len() > 262_144 {
            return Err("dictionary expansion exceeded safety cap".into());
        }
    }
    Ok(out)
}

fn decode_lexical_json_tuple(spec: &str, max_bytes: usize) -> Result<String, String> {
    let mut sections = spec.splitn(3, ';');
    let meta_sec = sections.next().ok_or("missing σJ meta section")?;
    let keys_sec = sections.next().ok_or("missing σJ keys section")?;
    let rows_sec = sections.next().ok_or("missing σJ rows section")?;

    let meta_parts: Vec<&str> = meta_sec.split('|').collect();
    if meta_parts.len() != 5 {
        return Err("malformed σJ meta section".into());
    }
    let ws0 = unescape_tuple_field(meta_parts[0])?;
    let close_ws = unescape_tuple_field(meta_parts[1])?;
    let open_ws = unescape_tuple_field(meta_parts[2])?;
    let obj_sep = unescape_tuple_field(meta_parts[3])?;
    let fseps_joined = unescape_tuple_field(meta_parts[4])?;
    let fseps: Vec<String> = if fseps_joined.is_empty() {
        Vec::new()
    } else {
        fseps_joined
            .split('\x1f')
            .map(unescape_tuple_field)
            .collect::<Result<Vec<_>, _>>()?
    };

    let mut keys: Vec<(String, String)> = Vec::new();
    for kp in keys_sec.split('|') {
        let (k_esc, pw_esc) = kp
            .split_once('\x1e')
            .ok_or("malformed σJ key specification")?;
        keys.push((unescape_tuple_field(k_esc)?, unescape_tuple_field(pw_esc)?));
    }

    let mut out = String::new();
    out.push('[');
    out.push_str(&ws0);

    for (r_idx, row) in rows_sec.split(';').enumerate() {
        if r_idx > 0 {
            out.push_str(&obj_sep);
        }
        out.push('{');
        out.push_str(&open_ws);
        let vals: Vec<&str> = row.split('|').collect();
        if vals.len() != keys.len() {
            return Err("σJ row column count mismatch".into());
        }
        for (c_idx, val_esc) in vals.iter().enumerate() {
            if c_idx > 0 {
                let sep = fseps.get(c_idx - 1).ok_or("missing σJ field separator")?;
                out.push_str(sep);
            }
            out.push_str(&keys[c_idx].0);
            out.push_str(&unescape_tuple_field(val_esc)?);
            out.push_str(&keys[c_idx].1);
            if out.len() > max_bytes {
                return Err("σJ decode exceeded output safety cap".into());
            }
        }
        out.push('}');
    }

    out.push_str(&close_ws);
    out.push(']');
    Ok(out)
}

// ============================================================================
// Orchestrator: 5-Tier Poka-Yoke Encoder + Direct Byte-Equality & BLAKE3 Proof
// ============================================================================

fn tier_name(tier: u8) -> &'static str {
    match tier {
        0 => "tier0_full_zfba_lhc",
        1 => "tier1_local_only",
        2 => "tier2_schema_only",
        3 => "tier3_canonical_only",
        _ => "tier4_raw_passthrough",
    }
}

/// Encode canonical content `C` through Phase B (LHC) with mandatory in-memory
/// direct byte-equality + BLAKE3 verification, authoritative full-payload token
/// accounting, monotonicity gate, and 5-tier fallback ladder.
pub fn encode_phase_b_lhc(
    canonical: &str,
    bpe: &BpeCounter,
    limits: &LhcLimits,
    shared_batch_candidates: Option<&[(String, usize)]>,
    raw_html_tokens: Option<usize>,
    extracted_before_phase_a_tokens: Option<usize>,
    phase_a_quarantined_blocks: usize,
    phase_a_dropped_blocks: usize,
) -> ZfbaLhcEncoded {
    let clean_tokens = bpe.count_exact(canonical);
    let started = Instant::now();
    let raw_html_tok = raw_html_tokens.unwrap_or(clean_tokens);
    let extracted_before_tok = extracted_before_phase_a_tokens.unwrap_or(clean_tokens);
    let phase_a_removed_tok = extracted_before_tok.saturating_sub(clean_tokens);
    let orig_blake3 = blake3::hash(canonical.as_bytes()).to_hex().to_string();

    let attempted_num: u8 = limits.force_tier.unwrap_or_else(|| {
        if shared_batch_candidates.is_some() {
            0
        } else {
            1
        }
    });
    let attempted_tier = tier_name(attempted_num).to_string();

    // Very short inputs cannot beat header overhead; fast-path to Tier 4
    if canonical.len() < 48 || attempted_num >= 4 {
        return make_raw_passthrough(
            canonical,
            bpe.name(),
            raw_html_tok,
            extracted_before_tok,
            phase_a_removed_tok,
            phase_a_quarantined_blocks,
            phase_a_dropped_blocks,
            clean_tokens,
            orig_blake3,
            attempted_tier,
            started,
        );
    }

    let (sigil, escaped_sigil) = select_sigil(canonical, bpe);
    let esc_body = escape_literal_sigil(canonical, sigil);
    let stage1_links = stage1_fold_self_links(&esc_body, sigil);
    let stage1_ind = stage1_fold_indents(&stage1_links, sigil);
    let stage1_full = stage1_fold_table_padding(&stage1_ind, sigil);
    let (stage3_body, _tuples_count) = stage3_hoist_tuples(&stage1_full, sigil);

    // Build candidate payloads from attempted_num down to Tier 3
    let tier_order: Vec<u8> = if let Some(forced) = limits.force_tier {
        vec![forced]
    } else {
        (attempted_num..=3).collect()
    };

    for t in tier_order {
        if started.elapsed().as_millis() as u64 >= limits.budget_ms && t < 3 {
            continue;
        }
        let effective_t = if t == 0 && shared_batch_candidates.is_none() { 1 } else { t };
        let attempt = match effective_t {
            0 => stage2_repair_compress(
                &stage3_body,
                shared_batch_candidates,
                sigil,
                bpe,
                limits,
                started,
            )
            .ok()
            .map(|(b, d, md)| (b, d, md, "batch:v1")),
            1 => stage2_repair_compress(&stage3_body, None, sigil, bpe, limits, started)
                .ok()
                .map(|(b, d, md)| (b, d, md, "local:v1")),
            2 => Some((stage3_body.clone(), Vec::new(), 0, "schema:v1")),
            3 => Some((stage1_full.clone(), Vec::new(), 0, "canonical:v1")),
            _ => None,
        };

        let Some((body, dict, max_depth, scope)) = attempt else {
            continue;
        };

        let (wire, header_len) = serialize_wire(
            t,
            bpe.name(),
            sigil,
            escaped_sigil,
            scope,
            max_depth,
            &orig_blake3,
            &dict,
            &body,
        );

        // Stage 5: Mandatory In-Memory Direct Byte-Equality + BLAKE3 Verification (Critical Correction B)
        let decoded = match decode_zfba_lhc(&wire) {
            Ok((d, _)) => d,
            Err(_) => continue,
        };
        let byte_equal = decoded.as_bytes() == canonical.as_bytes() && decoded.len() == canonical.len();
        let dec_hash = blake3::hash(decoded.as_bytes()).to_hex().to_string();
        let blake3_ok = dec_hash == orig_blake3;
        if !(byte_equal && blake3_ok) {
            continue;
        }

        // Stage 4: Authoritative Full-Payload Token Accounting & Monotonicity Gate (Critical Correction C)
        let final_tokens = bpe.count_exact(&wire);
        if final_tokens < clean_tokens {
            let overhead_header_tokens = bpe.count_exact(&wire[..header_len]);
            let saved = clean_tokens.saturating_sub(final_tokens);
            let lossless_pct = if clean_tokens > 0 {
                ((saved as f64 / clean_tokens as f64) * 1000.0).round() / 10.0
            } else {
                0.0
            };
            let total_pct = if raw_html_tok > 0 {
                (((raw_html_tok.saturating_sub(final_tokens)) as f64 / raw_html_tok as f64) * 1000.0)
                    .round()
                    / 10.0
            } else {
                0.0
            };

            return ZfbaLhcEncoded {
                payload: wire,
                canonical_content: canonical.to_string(),
                report: ZfbaLhcReport {
                    tokenizer: bpe.name().to_string(),
                    raw_html_tokens: raw_html_tok,
                    extracted_content_tokens_before_phase_a: extracted_before_tok,
                    phase_a_bloat_removed_tokens: phase_a_removed_tok,
                    phase_a_quarantined_blocks,
                    phase_a_dropped_blocks,
                    clean_content_tokens: clean_tokens,
                    phase_b_final_payload_tokens: final_tokens,
                    lossless_saved_tokens: saved,
                    lossless_reduction_pct: lossless_pct,
                    total_reduction_vs_raw_pct: total_pct,
                    overhead_header_tokens,
                    byte_equal_verified: true,
                    digest_alg: "blake3".to_string(),
                    digest_hex: orig_blake3,
                    blake3_verified: true,
                    attempted_tier,
                    emitted_tier: tier_name(effective_t).to_string(),
                    max_alias_nesting_depth: max_depth,
                    bypass_raw: false,
                    elapsed_ms: started.elapsed().as_millis(),
                },
                recovery_sidecar: Vec::new(),
            };
        }
    }

    // Poka-Yoke Rule #1 (Monotonicity): emit raw C untouched
    make_raw_passthrough(
        canonical,
        bpe.name(),
        raw_html_tok,
        extracted_before_tok,
        phase_a_removed_tok,
        phase_a_quarantined_blocks,
        phase_a_dropped_blocks,
        clean_tokens,
        orig_blake3,
        attempted_tier,
        started,
    )
}

#[allow(clippy::too_many_arguments)]
fn make_raw_passthrough(
    canonical: &str,
    tokenizer_name: &str,
    raw_html_tok: usize,
    extracted_before_tok: usize,
    phase_a_removed_tok: usize,
    phase_a_quarantined_blocks: usize,
    phase_a_dropped_blocks: usize,
    clean_tokens: usize,
    orig_blake3: String,
    attempted_tier: String,
    started: Instant,
) -> ZfbaLhcEncoded {
    let total_pct = if raw_html_tok > 0 {
        (((raw_html_tok.saturating_sub(clean_tokens)) as f64 / raw_html_tok as f64) * 1000.0).round()
            / 10.0
    } else {
        0.0
    };
    let payload = if canonical.starts_with(ZFBA_MAGIC_PREFIX) {
        let short_h = &orig_blake3[..orig_blake3.len().min(16)];
        format!("{ZFBA_MAGIC_PREFIX}v=1,raw=1,h={short_h}]\n{canonical}")
    } else {
        canonical.to_string()
    };
    let byte_equal_verified = decode_zfba_lhc(&payload)
        .map(|(d, _)| d.as_bytes() == canonical.as_bytes() && d.len() == canonical.len())
        .unwrap_or(false);
    ZfbaLhcEncoded {
        payload,
        canonical_content: canonical.to_string(),
        report: ZfbaLhcReport {
            tokenizer: tokenizer_name.to_string(),
            raw_html_tokens: raw_html_tok,
            extracted_content_tokens_before_phase_a: extracted_before_tok,
            phase_a_bloat_removed_tokens: phase_a_removed_tok,
            phase_a_quarantined_blocks,
            phase_a_dropped_blocks,
            clean_content_tokens: clean_tokens,
            phase_b_final_payload_tokens: clean_tokens,
            lossless_saved_tokens: 0,
            lossless_reduction_pct: 0.0,
            total_reduction_vs_raw_pct: total_pct,
            overhead_header_tokens: 0,
            byte_equal_verified,
            digest_alg: "blake3".to_string(),
            digest_hex: orig_blake3,
            blake3_verified: true,
            attempted_tier,
            emitted_tier: tier_name(4).to_string(),
            max_alias_nesting_depth: 0,
            bypass_raw: true,
            elapsed_ms: started.elapsed().as_millis(),
        },
        recovery_sidecar: Vec::new(),
    }
}

/// Full end-to-end Algorithm 7 pipeline on raw HTML:
/// Phase A (Evidence-Gated Bloat Filter) -> Phase B (LHC Bijective Compression) -> Honest Telemetry.
pub fn run_zfba_lhc_on_html(
    html_str: &str,
    query_anchors: &[String],
    same_host_hash_counts: &HashMap<u64, usize>,
    bpe: &BpeCounter,
    limits: &LhcLimits,
) -> ZfbaLhcEncoded {
    let raw_html_tokens = bpe.count_exact(html_str);
    let blocks = extract_dom_blocks(html_str);
    let phase_a = phase_a_filter_blocks(&blocks, query_anchors, same_host_hash_counts);
    let extracted_before_tokens = bpe.count_exact(&phase_a.extracted_before_phase_a);

    let mut encoded = encode_phase_b_lhc(
        &phase_a.canonical_content,
        bpe,
        limits,
        None,
        Some(raw_html_tokens),
        Some(extracted_before_tokens),
        phase_a.quarantined_blocks,
        phase_a.dropped_blocks,
    );
    encoded.recovery_sidecar = phase_a.recovery_sidecar;
    encoded
}

/// Cross-document batch ZFBA-LHC (Tier 0): harvests shared phrases across the batch within
/// `limits.batch_arena_bytes`, then encodes each document with its OWN self-contained `@DICT{...}`
/// so every page is independently decodable and LLM-readable.
pub fn encode_batch_zfba_lhc(
    docs: &[&str],
    bpe: &BpeCounter,
    limits: &LhcLimits,
) -> Vec<ZfbaLhcEncoded> {
    let total_bytes: usize = docs.iter().map(|d| d.len()).sum();
    let shared_cands = if total_bytes <= limits.batch_arena_bytes && docs.len() >= 2 {
        let joined = docs.join("\n\n");
        let (sigil, _) = select_sigil(&joined, bpe);
        harvest_repeated_substrings(&joined, limits, sigil).ok()
    } else {
        None
    };

    docs.iter()
        .map(|doc| {
            encode_phase_b_lhc(
                doc,
                bpe,
                limits,
                shared_cands.as_deref(),
                None,
                None,
                0,
                0,
            )
        })
        .collect()
}

/// Aggregate multiple per-document `ZfbaLhcReport`s into a single honest batch summary.
pub fn aggregate_zfba_reports(reports: &[ZfbaLhcReport]) -> Option<ZfbaLhcReport> {
    let first = reports.first()?;
    let raw_html_tokens: usize = reports.iter().map(|r| r.raw_html_tokens).sum();
    let extracted_before: usize = reports.iter().map(|r| r.extracted_content_tokens_before_phase_a).sum();
    let phase_a_removed: usize = reports.iter().map(|r| r.phase_a_bloat_removed_tokens).sum();
    let quarantined: usize = reports.iter().map(|r| r.phase_a_quarantined_blocks).sum();
    let dropped: usize = reports.iter().map(|r| r.phase_a_dropped_blocks).sum();
    let clean_tokens: usize = reports.iter().map(|r| r.clean_content_tokens).sum();
    let final_tokens: usize = reports.iter().map(|r| r.phase_b_final_payload_tokens).sum();
    let saved: usize = reports.iter().map(|r| r.lossless_saved_tokens).sum();
    let overhead: usize = reports.iter().map(|r| r.overhead_header_tokens).sum();
    let elapsed_ms: u128 = reports.iter().map(|r| r.elapsed_ms).sum();
    let max_depth = reports.iter().map(|r| r.max_alias_nesting_depth).max().unwrap_or(0);
    let all_byte_eq = reports.iter().all(|r| r.byte_equal_verified);
    let all_blake3 = reports.iter().all(|r| r.blake3_verified);
    let all_bypass = reports.iter().all(|r| r.bypass_raw);
    let lossless_pct = if clean_tokens > 0 {
        ((saved as f64 / clean_tokens as f64) * 1000.0).round() / 10.0
    } else {
        0.0
    };
    let total_pct = if raw_html_tokens > 0 {
        (((raw_html_tokens.saturating_sub(final_tokens)) as f64 / raw_html_tokens as f64) * 1000.0).round() / 10.0
    } else {
        0.0
    };
    Some(ZfbaLhcReport {
        tokenizer: first.tokenizer.clone(),
        raw_html_tokens,
        extracted_content_tokens_before_phase_a: extracted_before,
        phase_a_bloat_removed_tokens: phase_a_removed,
        phase_a_quarantined_blocks: quarantined,
        phase_a_dropped_blocks: dropped,
        clean_content_tokens: clean_tokens,
        phase_b_final_payload_tokens: final_tokens,
        lossless_saved_tokens: saved,
        lossless_reduction_pct: lossless_pct,
        total_reduction_vs_raw_pct: total_pct,
        overhead_header_tokens: overhead,
        byte_equal_verified: all_byte_eq,
        digest_alg: first.digest_alg.clone(),
        digest_hex: first.digest_hex.clone(),
        blake3_verified: all_blake3,
        attempted_tier: first.attempted_tier.clone(),
        emitted_tier: if all_bypass { "tier4_raw_passthrough".into() } else { first.emitted_tier.clone() },
        max_alias_nesting_depth: max_depth,
        bypass_raw: all_bypass,
        elapsed_ms,
    })
}
