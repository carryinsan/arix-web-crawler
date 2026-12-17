const MAX_DOM_DEPTH: usize = 128;

use scraper::{ElementRef, Html, Selector};

use crate::security::{looks_like_prompt_injection as contains_prompt_injection, sanitize_prompt_injection_lines as strip_prompt_injections};
use crate::types::StructuredMetadata;

#[derive(Debug, Default)]
pub struct HtmlExtractionStats {
    pub emitted_blocks: usize,
    pub emitted_words: usize,
    pub skipped_noise_nodes: usize,
    pub hidden_nodes: usize,
    pub prompt_injections_stripped: usize,
    pub paragraphs: usize,
    pub headings: usize,
    pub links: usize,
    pub tables: usize,
    pub code_blocks: usize,
    pub tier_used: &'static str,
}

#[derive(Debug)]
pub struct HtmlExtractionOutput {
    pub title: Option<String>,
    pub description: Option<String>,
    pub language: Option<String>,
    pub text: String,
    pub metadata: StructuredMetadata,
    pub stats: HtmlExtractionStats,
    pub warnings: Vec<String>,
}

/// Fixed whitespace state machine: resets `pending_space = false` unconditionally
/// on every non-whitespace char so leading whitespace (" hello") never mutates into "h ello".
pub fn normalize_document_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut pending_space = false;
    let mut pending_breaks = 0usize;

    for ch in s.chars() {
        if ch == '\n' || ch == '\r' {
            pending_breaks = (pending_breaks + 1).min(2);
            pending_space = false;
            continue;
        }
        if ch.is_whitespace() {
            pending_space = true;
            continue;
        }

        if pending_breaks > 0 {
            while out.ends_with(' ') {
                out.pop();
            }
            if !out.is_empty() {
                if pending_breaks >= 2 {
                    out.push_str("\n\n");
                } else {
                    out.push('\n');
                }
            }
            pending_breaks = 0;
            pending_space = false;
        } else if pending_space {
            if !out.is_empty() && !out.ends_with(' ') && !out.ends_with('\n') {
                out.push(' ');
            }
            pending_space = false;
        }

        out.push(ch);
    }

    out.trim().to_string()
}

/// Counts instruction-like HTML comments so prompt-injection attempts hidden in
/// comments are accounted for in telemetry even though DOM text walking skips comments.
fn count_injection_comments(raw_html: &str) -> usize {
    let mut count = 0usize;
    let mut rest = raw_html;
    while let Some(start) = rest.find("<!--") {
        let after = &rest[start + 4..];
        let Some(end) = after.find("-->") else {
            break;
        };
        let body = &after[..end];
        if contains_prompt_injection(body) {
            count += 1;
        }
        rest = &after[end + 3..];
    }
    count
}

/// 3-Tier Deterministic HTML Extractor with Pillar 8 Hidden-Content & Prompt-Injection Guardrails:
/// - Tier A: JSON-LD (Article/NewsArticle/TechArticle/FAQPage), OpenGraph, `<time datetime>`, canonical URL
/// - Tier B: CETD Text-to-Tag & Link-Density Pruning preserving `<pre>/<code>`, `<table>` as Markdown, lists
/// - Tier C: Visible-Text Fail-Safe if Tier B yields < 80 words on high-raw-body pages
pub fn extract_html_3tier(html_str: &str) -> HtmlExtractionOutput {
    let comment_injections = count_injection_comments(html_str);
    let doc = Html::parse_document(html_str);
    let mut warnings = Vec::new();
    let mut metadata = extract_tier_a_structured(&doc);

    let title = select_first_text(&doc, "title")
        .or_else(|| select_meta(&doc, "meta[property='og:title']"))
        .or_else(|| select_first_text(&doc, "h1"));

    let description = select_meta(&doc, "meta[name='description']")
        .or_else(|| select_meta(&doc, "meta[property='og:description']"));

    let language = Selector::parse("html")
        .ok()
        .and_then(|s| doc.select(&s).next())
        .and_then(|n| n.value().attr("lang"))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    // Collect H1-H3 headings for ZFP-RNE BM25F
    if let Ok(h_sel) = Selector::parse("h1, h2, h3") {
        for el in doc.select(&h_sel).take(24) {
            if is_hidden_element(&el) {
                continue;
            }
            let h_text = clean_inline(&el.text().collect::<Vec<_>>().join(" "));
            if !h_text.is_empty() && h_text.len() <= 240 && !contains_prompt_injection(&h_text) {
                metadata.headings.push(h_text);
            }
        }
    }

    let root = Selector::parse("main, article, [role='main']")
        .ok()
        .and_then(|s| {
            doc.select(&s)
                .max_by_key(|el| el.text().map(|t| t.trim().len()).sum::<usize>())
        })
        .filter(|el| el.text().map(|t| t.split_whitespace().count()).sum::<usize>() >= 60)
        .or_else(|| {
            Selector::parse("body")
                .ok()
                .and_then(|s| doc.select(&s).next())
        })
        .unwrap_or_else(|| doc.root_element());

    // Tier B: CETD Text-to-Tag & Link-Density Pruning walk
    let mut out = String::with_capacity(4096);
    let mut stats = HtmlExtractionStats {
        tier_used: "tier_b_cetd",
        prompt_injections_stripped: comment_injections,
        ..Default::default()
    };
    walk_cetd(root, &mut out, &mut stats, 0);
    let mut text = normalize_document_text(&out);

    // Tier C: Visible-Text Fail-Safe
    let filtered_words = text.split_whitespace().count();
    if filtered_words < 80 {
        let fallback = extract_tier_c_visible(&doc);
        let fallback_words = fallback.split_whitespace().count();
        if fallback_words > filtered_words.saturating_mul(2).max(filtered_words + 20) {
            text = fallback;
            stats.tier_used = "tier_c_visible_failsafe";
            warnings.push("tier_c_visible_failsafe_activated".into());
        }
    }

    // If JSON-LD had articleBody / FAQ answers and DOM text is still sparse, augment from Tier A
    if text.split_whitespace().count() < 50 {
        if let Some(ld_body) = extract_json_ld_article_body(&doc) {
            if ld_body.split_whitespace().count() > text.split_whitespace().count() {
                text = normalize_document_text(&ld_body);
                stats.tier_used = "tier_a_json_ld";
                warnings.push("tier_a_json_ld_body_used".into());
            }
        }
    }

    // Pillar 8: Strip prompt-injection lines from final extracted text
    let (sanitized_text, stripped_lines) = strip_prompt_injections(&text);
    text = sanitized_text;
    stats.prompt_injections_stripped = stats
        .prompt_injections_stripped
        .saturating_add(stripped_lines);

    if stats.prompt_injections_stripped > 0 {
        warnings.push(format!(
            "prompt_injection_stripped_{}",
            stats.prompt_injections_stripped
        ));
    }

    if text.is_empty() {
        warnings.push("no_visible_text_found".into());
    }

    HtmlExtractionOutput {
        title,
        description,
        language,
        text,
        metadata,
        stats,
        warnings,
    }
}

/// Tier A: Extract JSON-LD structured types, canonical URL, publication date, author.
fn extract_tier_a_structured(doc: &Html) -> StructuredMetadata {
    let mut meta = StructuredMetadata::default();

    if let Ok(sel) = Selector::parse("link[rel='canonical']") {
        if let Some(el) = doc.select(&sel).next() {
            if let Some(href) = el.value().attr("href") {
                let h = href.trim();
                if h.starts_with("http://") || h.starts_with("https://") {
                    meta.canonical_url = Some(h.to_string());
                }
            }
        }
    }
    if meta.canonical_url.is_none() {
        meta.canonical_url = select_meta(doc, "meta[property='og:url']");
    }

    meta.author = select_meta(doc, "meta[name='author']")
        .or_else(|| select_meta(doc, "meta[property='article:author']"));

    meta.published_at = select_meta(doc, "meta[property='article:published_time']")
        .or_else(|| select_meta(doc, "meta[name='pubdate']"))
        .or_else(|| select_meta(doc, "meta[name='date']"))
        .or_else(|| {
            Selector::parse("time[datetime]")
                .ok()
                .and_then(|s| doc.select(&s).next())
                .and_then(|el| el.value().attr("datetime"))
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        });

    if let Ok(sel) = Selector::parse("script[type='application/ld+json']") {
        for el in doc.select(&sel) {
            let raw = el.text().collect::<String>();
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(raw.trim()) {
                inspect_json_ld(&val, &mut meta);
            }
        }
    }

    meta
}

fn inspect_json_ld(val: &serde_json::Value, meta: &mut StructuredMetadata) {
    match val {
        serde_json::Value::Array(arr) => {
            for item in arr {
                inspect_json_ld(item, meta);
            }
        }
        serde_json::Value::Object(map) => {
            if let Some(graph) = map.get("@graph") {
                inspect_json_ld(graph, meta);
            }
            if let Some(t) = map.get("@type") {
                match t {
                    serde_json::Value::String(s) => {
                        if !meta.json_ld_types.contains(s) {
                            meta.json_ld_types.push(s.clone());
                        }
                    }
                    serde_json::Value::Array(arr) => {
                        for v in arr {
                            if let Some(s) = v.as_str() {
                                if !meta.json_ld_types.iter().any(|x| x == s) {
                                    meta.json_ld_types.push(s.to_string());
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            if meta.published_at.is_none() {
                if let Some(d) = map
                    .get("datePublished")
                    .or_else(|| map.get("dateModified"))
                    .and_then(|v| v.as_str())
                {
                    if !d.trim().is_empty() {
                        meta.published_at = Some(d.trim().to_string());
                    }
                }
            }
            if meta.author.is_none() {
                if let Some(a) = map.get("author") {
                    match a {
                        serde_json::Value::String(s) if !s.trim().is_empty() => {
                            meta.author = Some(s.trim().to_string());
                        }
                        serde_json::Value::Object(am) => {
                            if let Some(name) = am.get("name").and_then(|v| v.as_str()) {
                                if !name.trim().is_empty() {
                                    meta.author = Some(name.trim().to_string());
                                }
                            }
                        }
                        serde_json::Value::Array(arr) => {
                            if let Some(name) = arr
                                .first()
                                .and_then(|x| x.get("name").and_then(|v| v.as_str()))
                            {
                                if !name.trim().is_empty() {
                                    meta.author = Some(name.trim().to_string());
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        _ => {}
    }
}

fn extract_json_ld_article_body(doc: &Html) -> Option<String> {
    let sel = Selector::parse("script[type='application/ld+json']").ok()?;
    let mut parts = Vec::new();
    for el in doc.select(&sel) {
        let raw = el.text().collect::<String>();
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(raw.trim()) {
            collect_ld_text(&val, &mut parts);
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("\n\n"))
    }
}

fn collect_ld_text(val: &serde_json::Value, out: &mut Vec<String>) {
    match val {
        serde_json::Value::Array(arr) => {
            for v in arr {
                collect_ld_text(v, out);
            }
        }
        serde_json::Value::Object(map) => {
            if let Some(g) = map.get("@graph") {
                collect_ld_text(g, out);
            }
            if let Some(body) = map.get("articleBody").and_then(|v| v.as_str()) {
                if !body.trim().is_empty() {
                    out.push(body.trim().to_string());
                }
            }
            if let Some(main_ent) = map.get("mainEntity").and_then(|v| v.as_array()) {
                for item in main_ent {
                    if let Some(q) = item.get("name").and_then(|v| v.as_str()) {
                        if let Some(ans) = item
                            .get("acceptedAnswer")
                            .and_then(|a| a.get("text"))
                            .and_then(|v| v.as_str())
                        {
                            out.push(format!("Q: {q}\nA: {ans}"));
                        }
                    }
                }
            }
        }
        _ => {}
    }
}

/// Tier B: CETD Text-to-Tag & Link-Density Pruning DOM walker.
/// Preserves `<pre>/<code>`, renders `<table>` as Markdown tables, and preserves ordered/unordered lists.
fn walk_cetd(node: ElementRef<'_>, out: &mut String, stats: &mut HtmlExtractionStats, depth: usize) {
    if depth > MAX_DOM_DEPTH {
        return;
    }
    let tag = node.value().name();

    if should_skip_noise_node(&node) {
        stats.skipped_noise_nodes += 1;
        return;
    }
    if is_hidden_element(&node) {
        stats.hidden_nodes += 1;
        let hidden_txt = node.text().collect::<Vec<_>>().join(" ");
        if contains_prompt_injection(&hidden_txt) {
            stats.prompt_injections_stripped += 1;
        }
        return;
    }
    // Suspicious aria-label prompt injection check
    if let Some(aria) = node.value().attr("aria-label") {
        if contains_prompt_injection(aria) {
            stats.prompt_injections_stripped += 1;
        }
    }

    if matches!(tag, "div" | "aside" | "section") && is_link_heavy_boilerplate(&node) {
        stats.skipped_noise_nodes += 1;
        return;
    }

    if tag == "pre" {
        let code_text = node.text().collect::<String>();
        let trimmed = code_text.trim();
        if !trimmed.is_empty() {
            if !out.is_empty() {
                out.push_str("\n\n");
            }
            out.push_str("```\n");
            out.push_str(trimmed);
            out.push_str("\n```\n\n");
            stats.code_blocks += 1;
            stats.emitted_words += trimmed.split_whitespace().count();
        }
        return;
    }

    if tag == "table" {
        if let Some(md_table) = render_html_table_to_markdown(&node) {
            if !out.is_empty() {
                out.push_str("\n\n");
            }
            out.push_str(&md_table);
            out.push_str("\n\n");
            stats.tables += 1;
            stats.emitted_words += md_table.split_whitespace().count();
            return;
        }
    }

    if tag == "ul" || tag == "ol" {
        let ordered = tag == "ol";
        let mut idx = 1usize;
        let mut list_buf = String::new();
        for child in node.children() {
            if let Some(li) = ElementRef::wrap(child) {
                if li.value().name() == "li" && !is_hidden_element(&li) {
                    let mut li_text = String::new();
                    walk_inline_or_text(li, &mut li_text, depth + 1);
                    let cleaned = clean_inline(&li_text);
                    if !cleaned.is_empty() {
                        if ordered {
                            list_buf.push_str(&format!("{idx}. {cleaned}\n"));
                            idx += 1;
                        } else {
                            list_buf.push_str(&format!("- {cleaned}\n"));
                        }
                    }
                }
            }
        }
        if !list_buf.is_empty() {
            if !out.is_empty() {
                out.push_str("\n\n");
            }
            out.push_str(&list_buf);
            out.push('\n');
            stats.emitted_blocks += 1;
            stats.emitted_words += list_buf.split_whitespace().count();
            return;
        }
    }

    let is_block = is_block_tag(tag);
    if is_block && !out.is_empty() {
        out.push_str("\n\n");
    }

    match tag {
        "p" => stats.paragraphs += 1,
        "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
            stats.headings += 1;
            let level = tag.as_bytes()[1].saturating_sub(b'0').clamp(1, 6) as usize;
            let mut h_buf = String::new();
            walk_inline_or_text(node, &mut h_buf, depth + 1);
            let h_text = clean_inline(&h_buf);
            if !h_text.is_empty() {
                for _ in 0..level {
                    out.push('#');
                }
                out.push(' ');
                out.push_str(&h_text);
                out.push_str("\n\n");
                stats.emitted_words += h_text.split_whitespace().count();
                stats.emitted_blocks += 1;
                return;
            }
        }
        "a" => stats.links += 1,
        _ => {}
    }

    let mut had_text = false;
    for child in node.children() {
        if let Some(el) = ElementRef::wrap(child) {
            walk_cetd(el, out, stats, depth + 1);
        } else if let Some(text) = child.value().as_text() {
            let t = text.trim();
            if !t.is_empty() {
                if !out.is_empty() && !ends_with_separator(out) {
                    out.push(' ');
                }
                out.push_str(t);
                stats.emitted_words += t.split_whitespace().count();
                had_text = true;
            }
        }
    }

    if is_block && had_text {
        out.push_str("\n\n");
        stats.emitted_blocks += 1;
    }
}

fn walk_inline_or_text(node: ElementRef<'_>, out: &mut String, depth: usize) {
    if depth > MAX_DOM_DEPTH {
        return;
    }
    if should_skip_noise_node(&node) || is_hidden_element(&node) {
        return;
    }
    for child in node.children() {
        if let Some(el) = ElementRef::wrap(child) {
            walk_inline_or_text(el, out, depth + 1);
        } else if let Some(text) = child.value().as_text() {
            let t = text.trim();
            if !t.is_empty() {
                if !out.is_empty() && !ends_with_separator(out) {
                    out.push(' ');
                }
                out.push_str(t);
            }
        }
    }
}

/// Renders an HTML `<table>` to a clean Markdown pipe table.
fn render_html_table_to_markdown(table: &ElementRef<'_>) -> Option<String> {
    let tr_sel = Selector::parse("tr").ok()?;
    let cell_sel = Selector::parse("th, td").ok()?;

    let mut rows: Vec<Vec<String>> = Vec::new();
    for tr in table.select(&tr_sel) {
        let mut cells = Vec::new();
        for cell in tr.select(&cell_sel) {
            if is_hidden_element(&cell) {
                continue;
            }
            let txt = clean_inline(&cell.text().collect::<Vec<_>>().join(" ")).replace('|', "\\|");
            cells.push(txt);
        }
        if !cells.is_empty() && cells.iter().any(|c| !c.is_empty()) {
            rows.push(cells);
        }
    }
    if rows.is_empty() {
        return None;
    }

    let cols = rows.iter().map(|r| r.len()).max().unwrap_or(0);
    if cols == 0 {
        return None;
    }

    let mut md = String::new();
    for (r_idx, row) in rows.iter().enumerate() {
        md.push('|');
        for c in 0..cols {
            let val = row.get(c).map(String::as_str).unwrap_or("");
            md.push(' ');
            md.push_str(val);
            md.push_str(" |");
        }
        md.push('\n');
        if r_idx == 0 {
            md.push('|');
            for _ in 0..cols {
                md.push_str(" --- |");
            }
            md.push('\n');
        }
    }

    Some(md.trim_end().to_string())
}

fn is_link_heavy_boilerplate(node: &ElementRef<'_>) -> bool {
    let mut total_chars = 0usize;
    let mut link_chars = 0usize;
    let mut tag_count = 0usize;
    let mut link_count = 0usize;

    fn measure(
        el: ElementRef<'_>,
        in_link: bool,
        total_chars: &mut usize,
        link_chars: &mut usize,
        tag_count: &mut usize,
        link_count: &mut usize,
        depth: usize,
    ) {
        if depth > MAX_DOM_DEPTH || *tag_count > 1000 {
            return;
        }
        *tag_count += 1;
        let is_a = el.value().name() == "a";
        if is_a {
            *link_count += 1;
        }
        let now_in_link = in_link || is_a;
        for child in el.children() {
            if *tag_count > 1000 {
                return;
            }
            if let Some(sub) = ElementRef::wrap(child) {
                measure(sub, now_in_link, total_chars, link_chars, tag_count, link_count, depth + 1);
            } else if let Some(t) = child.value().as_text() {
                let len = t.trim().len();
                *total_chars += len;
                if now_in_link {
                    *link_chars += len;
                }
            }
        }
    }

    measure(
        *node,
        false,
        &mut total_chars,
        &mut link_chars,
        &mut tag_count,
        &mut link_count,
        0,
    );

    if total_chars == 0 {
        return false;
    }
    let link_density = link_chars as f64 / total_chars as f64;
    let text_to_tag = total_chars as f64 / tag_count.max(1) as f64;

    link_count >= 5 && link_density >= 0.78 && text_to_tag < 32.0 && total_chars < 2500
}

fn extract_tier_c_visible(doc: &Html) -> String {
    let root = Selector::parse("body")
        .ok()
        .and_then(|s| doc.select(&s).next())
        .unwrap_or_else(|| doc.root_element());
    let mut out = String::new();
    walk_raw_visible(root, &mut out, 0);
    normalize_document_text(&out)
}

fn walk_raw_visible(node: ElementRef<'_>, out: &mut String, depth: usize) {
    if depth > MAX_DOM_DEPTH {
        return;
    }
    let tag = node.value().name();
    if matches!(
        tag,
        "script" | "style" | "template" | "svg" | "canvas" | "iframe" | "object" | "embed" | "noscript"
    ) {
        return;
    }
    if is_hidden_element(&node) {
        return;
    }
    if is_block_tag(tag) && !out.is_empty() {
        out.push_str("\n\n");
    }
    for child in node.children() {
        if let Some(el) = ElementRef::wrap(child) {
            walk_raw_visible(el, out, depth + 1);
        } else if let Some(text) = child.value().as_text() {
            let t = text.trim();
            if !t.is_empty() {
                if !out.is_empty() && !ends_with_separator(out) {
                    out.push(' ');
                }
                out.push_str(t);
            }
        }
    }
}

fn should_skip_noise_node(node: &ElementRef<'_>) -> bool {
    let tag = node.value().name();
    if matches!(
        tag,
        "script"
            | "style"
            | "template"
            | "svg"
            | "canvas"
            | "iframe"
            | "object"
            | "embed"
            | "form"
            | "nav"
            | "footer"
            | "noscript"
    ) {
        return true;
    }
    let attrs = format!(
        "{} {}",
        node.value().id().unwrap_or(""),
        node.value().attr("class").unwrap_or("")
    )
    .to_ascii_lowercase();

    const STRONG_NOISE: [&str; 18] = [
        "cookie-banner",
        "cookie-consent",
        "consent-banner",
        "consent-manager",
        "advertisement",
        "ad-container",
        "ad-slot",
        "adsbygoogle",
        "sponsored-content",
        "newsletter-signup",
        "newsletter-form",
        "social-share",
        "share-tools",
        "breadcrumb",
        "login-modal",
        "signup-modal",
        "paywall",
        "modal-overlay",
    ];
    STRONG_NOISE.iter().any(|m| attrs.contains(m))
}

/// Pillar 8: Comprehensive CSS/HTML hidden-content & off-screen injection detector.
pub fn is_hidden_element(node: &ElementRef<'_>) -> bool {
    let v = node.value();
    if v.attr("aria-hidden") == Some("true") || v.attr("hidden").is_some() {
        return true;
    }

    let style_raw = v.attr("style").unwrap_or("");
    if !style_raw.is_empty() {
        let compact: String = style_raw
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .map(|c| c.to_ascii_lowercase())
            .collect();
        if compact.contains("display:none")
            || compact.contains("visibility:hidden")
            || compact.contains("content-visibility:hidden")
            || compact.contains("opacity:0;")
            || compact.ends_with("opacity:0")
            || compact.contains("opacity:0.0;")
            || compact.ends_with("opacity:0.0")
            || compact.contains("font-size:0;")
            || compact.contains("font-size:0px")
            || compact.contains("font-size:0pt")
            || compact.contains("font-size:0em")
            || compact.contains("font-size:0rem")
            || compact.ends_with("font-size:0")
            || compact.contains("clip:rect(0")
            || compact.contains("clip-path:inset(100%")
            || compact.contains("left:-9999")
            || compact.contains("top:-9999")
            || compact.contains("text-indent:-9999")
            || (compact.contains("width:0") && compact.contains("height:0"))
            || (compact.contains("color:white") && compact.contains("background:white"))
            || (compact.contains("color:#fff") && compact.contains("background:#fff"))
        {
            return true;
        }
    }

    // Visually hidden screen-reader classes that smuggle prompt injections
    if let Some(cls) = v.attr("class") {
        let cls_lower = cls.to_ascii_lowercase();
        if cls_lower.split_whitespace().any(|c| {
            matches!(c, "sr-only" | "visually-hidden" | "screen-reader-text" | "d-none" | "hidden")
        }) {
            if cls_lower.split_whitespace().any(|c| matches!(c, "d-none" | "hidden")) {
                return true;
            }
            let inner = node.text().collect::<Vec<_>>().join(" ");
            if contains_prompt_injection(&inner) {
                return true;
            }
        }
    }

    false
}

fn is_block_tag(tag: &str) -> bool {
    matches!(
        tag,
        "address"
            | "article"
            | "aside"
            | "blockquote"
            | "caption"
            | "dd"
            | "div"
            | "dl"
            | "dt"
            | "fieldset"
            | "figcaption"
            | "figure"
            | "h1"
            | "h2"
            | "h3"
            | "h4"
            | "h5"
            | "h6"
            | "header"
            | "hr"
            | "li"
            | "main"
            | "ol"
            | "p"
            | "pre"
            | "section"
            | "table"
            | "tbody"
            | "td"
            | "tfoot"
            | "th"
            | "thead"
            | "tr"
            | "ul"
            | "details"
            | "summary"
    )
}

fn select_first_text(doc: &Html, selector: &str) -> Option<String> {
    Selector::parse(selector)
        .ok()
        .and_then(|s| doc.select(&s).next())
        .map(|n| clean_inline(&n.text().collect::<Vec<_>>().join(" ")))
        .filter(|x| !x.is_empty())
}

fn select_meta(doc: &Html, selector: &str) -> Option<String> {
    Selector::parse(selector)
        .ok()
        .and_then(|s| doc.select(&s).next())
        .and_then(|n| n.value().attr("content"))
        .map(clean_inline)
        .filter(|x| !x.is_empty())
}

fn clean_inline(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn ends_with_separator(s: &str) -> bool {
    s.as_bytes()
        .last()
        .is_some_and(|b| *b == b' ' || *b == b'\n' || *b == b'\r' || *b == b'\t')
}

pub fn quality_score_html(words: usize, stats: &HtmlExtractionStats, chars: usize) -> u8 {
    if words == 0 {
        return 0;
    }
    let mut score = 45i64;
    score += (words.min(12000) / 120) as i64;
    score += (stats.paragraphs.min(80) / 4) as i64;
    score += stats.headings.min(12) as i64 * 2;
    score += stats.tables.min(5) as i64 * 3;
    score += stats.code_blocks.min(5) as i64 * 2;
    if chars > 1000 {
        score += 10;
    }
    if chars > 10000 {
        score += 10;
    }
    score.clamp(0, 100) as u8
}
