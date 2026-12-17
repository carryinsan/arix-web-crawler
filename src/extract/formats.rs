use std::collections::HashMap;
use std::io::{Cursor, Read};
use std::time::Duration;

use anyhow::{anyhow, Result};
use once_cell::sync::Lazy;
use regex::Regex;
use scraper::{Html, Selector};
use zip::ZipArchive;

use crate::types::{
    truncate_utf8_safely, CitationSpan, StructuredExtractionResult, StructuredMetadata,
};

static XML_TAG_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?s)<[^>]+>").unwrap());
static DOCX_PARA_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?is)<w:p\b[^>]*>(.*?)</w:p>").unwrap());
static DOCX_TEXT_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?is)<w:t\b[^>]*>(.*?)</w:t>").unwrap());
static PPTX_TEXT_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?is)<a:t\b[^>]*>(.*?)</a:t>").unwrap());

#[derive(Debug, Clone)]
pub struct FormatExtractResult {
    pub title: Option<String>,
    pub text: String,
    pub quality: u8,
    pub method: String,
    pub metadata: StructuredMetadata,
}

fn xml_unescape(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&#39;", "'")
}

/// Native Rust DOCX parser (reads `word/document.xml` from ZIP container).
pub fn extract_docx(bytes: &[u8]) -> Result<FormatExtractResult> {
    let cursor = Cursor::new(bytes);
    let mut archive = ZipArchive::new(cursor).map_err(|e| anyhow!("DOCX_ZIP_ERROR: {e}"))?;
    const MAX_DOCX_XML_BYTES: u64 = 16 * 1024 * 1024;
    let xml = {
        let doc_xml = archive
            .by_name("word/document.xml")
            .map_err(|_| anyhow!("DOCX_MISSING_DOCUMENT_XML"))?;
        let mut buf = Vec::new();
        doc_xml
            .take(MAX_DOCX_XML_BYTES)
            .read_to_end(&mut buf)
            .map_err(|e| anyhow!("DOCX_READ_ERROR: {e}"))?;
        String::from_utf8_lossy(&buf).into_owned()
    };

    let mut paragraphs = Vec::new();
    for p_cap in DOCX_PARA_RE.captures_iter(&xml) {
        let mut line = String::new();
        for t_cap in DOCX_TEXT_RE.captures_iter(&p_cap[1]) {
            line.push_str(&xml_unescape(&t_cap[1]));
        }
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            paragraphs.push(trimmed.to_string());
        }
    }

    let title = paragraphs
        .first()
        .cloned()
        .map(|s| truncate_utf8_safely(&s, 140));
    let text = paragraphs.join("\n\n");
    if text.is_empty() {
        return Err(anyhow!("DOCX_EMPTY_TEXT"));
    }

    Ok(FormatExtractResult {
        title,
        text,
        quality: 86,
        method: "native_docx_zip_xml".to_string(),
        metadata: StructuredMetadata::default(),
    })
}

/// Native Rust PPTX parser (reads ordered `ppt/slides/slide*.xml` from ZIP container).
pub fn extract_pptx(bytes: &[u8]) -> Result<FormatExtractResult> {
    let cursor = Cursor::new(bytes);
    let mut archive = ZipArchive::new(cursor).map_err(|e| anyhow!("PPTX_ZIP_ERROR: {e}"))?;

    let mut slide_names: Vec<(usize, String)> = Vec::new();
    for i in 0..archive.len() {
        if let Ok(file) = archive.by_index(i) {
            let name = file.name().to_string();
            if name.starts_with("ppt/slides/slide") && name.ends_with(".xml") {
                let num_str = name
                    .trim_start_matches("ppt/slides/slide")
                    .trim_end_matches(".xml");
                let num = num_str.parse::<usize>().unwrap_or(usize::MAX);
                slide_names.push((num, name));
            }
        }
    }
    slide_names.sort_by_key(|(n, _)| *n);

    let mut slides_out = Vec::new();
    let mut first_title: Option<String> = None;

    const MAX_PPTX_SLIDE_BYTES: u64 = 4 * 1024 * 1024;
    const MAX_PPTX_TOTAL_BYTES: usize = 32 * 1024 * 1024;
    let mut total_read = 0usize;
    for (idx, (_, name)) in slide_names.into_iter().enumerate() {
        if total_read >= MAX_PPTX_TOTAL_BYTES {
            break;
        }
        let Ok(f) = archive.by_name(&name) else {
            continue;
        };
        let mut buf = Vec::new();
        if f.take(MAX_PPTX_SLIDE_BYTES).read_to_end(&mut buf).is_err() {
            continue;
        }
        total_read = total_read.saturating_add(buf.len());
        let xml = String::from_utf8_lossy(&buf);
        let mut lines = Vec::new();
        for cap in PPTX_TEXT_RE.captures_iter(&xml) {
            let t = xml_unescape(cap[1].trim());
            if !t.is_empty() {
                lines.push(t);
            }
        }
        if !lines.is_empty() {
            if first_title.is_none() {
                first_title = Some(truncate_utf8_safely(&lines[0], 140));
            }
            slides_out.push(format!("## Slide {}\n{}", idx + 1, lines.join("\n")));
        }
    }

    let text = slides_out.join("\n\n");
    if text.is_empty() {
        return Err(anyhow!("PPTX_EMPTY_TEXT"));
    }

    Ok(FormatExtractResult {
        title: first_title,
        text,
        quality: 84,
        method: "native_pptx_zip_xml".to_string(),
        metadata: StructuredMetadata::default(),
    })
}

/// Deterministic CSV/TSV parser outputting clean Markdown table format.
pub fn extract_csv_tsv(raw: &str, delimiter: char) -> FormatExtractResult {
    let mut rows: Vec<Vec<String>> = Vec::new();
    for line in raw.lines().take(500) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        rows.push(parse_delimited_line(trimmed, delimiter));
    }

    if rows.is_empty() {
        return FormatExtractResult {
            title: None,
            text: raw.trim().to_string(),
            quality: 50,
            method: "native_csv_tsv".to_string(),
            metadata: StructuredMetadata::default(),
        };
    }

    let cols = rows.iter().map(|r| r.len()).max().unwrap_or(1);
    let mut md = String::with_capacity(raw.len() + 256);
    for (r_idx, row) in rows.iter().enumerate() {
        md.push('|');
        for c in 0..cols {
            let cell = row
                .get(c)
                .map(String::as_str)
                .unwrap_or("")
                .replace('|', "\\|");
            md.push(' ');
            md.push_str(cell.trim());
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

    FormatExtractResult {
        title: Some(format!(
            "Tabular Dataset ({} rows x {} cols)",
            rows.len(),
            cols
        )),
        text: md.trim_end().to_string(),
        quality: 85,
        method: if delimiter == '\t' {
            "native_tsv_table".to_string()
        } else {
            "native_csv_table".to_string()
        },
        metadata: StructuredMetadata::default(),
    }
}

fn parse_delimited_line(line: &str, delim: char) -> Vec<String> {
    let mut cells = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    cur.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                cur.push(c);
            }
        } else if c == '"' {
            in_quotes = true;
        } else if c == delim {
            cells.push(std::mem::take(&mut cur));
        } else {
            cur.push(c);
        }
    }
    cells.push(cur);
    cells
}

/// Deterministic Jupyter Notebook (`.ipynb`) parser extracting markdown, code, and text outputs.
pub fn extract_ipynb(raw: &str) -> Result<FormatExtractResult> {
    let val: serde_json::Value =
        serde_json::from_str(raw).map_err(|e| anyhow!("IPYNB_JSON_ERROR: {e}"))?;
    let cells = val
        .get("cells")
        .and_then(|v| v.as_array())
        .ok_or_else(|| anyhow!("IPYNB_MISSING_CELLS"))?;

    let lang = val
        .get("metadata")
        .and_then(|m| m.get("kernelspec"))
        .and_then(|k| k.get("language"))
        .and_then(|l| l.as_str())
        .unwrap_or("python");

    let mut sections = Vec::new();
    let mut title: Option<String> = None;

    for cell in cells {
        let ctype = cell.get("cell_type").and_then(|v| v.as_str()).unwrap_or("");
        let source = join_json_string_or_array(cell.get("source"));
        let trimmed = source.trim();
        if trimmed.is_empty() {
            continue;
        }
        match ctype {
            "markdown" => {
                if title.is_none() {
                    if let Some(h) = trimmed.lines().find(|l| l.starts_with('#')) {
                        title = Some(h.trim_start_matches('#').trim().to_string());
                    }
                }
                sections.push(trimmed.to_string());
            }
            "code" => {
                let mut block = format!("```{lang}\n{trimmed}\n```");
                if let Some(outputs) = cell.get("outputs").and_then(|v| v.as_array()) {
                    let mut out_texts = Vec::new();
                    for o in outputs.iter().take(4) {
                        if let Some(t) = o.get("text") {
                            let s = join_json_string_or_array(Some(t));
                            if !s.trim().is_empty() {
                                out_texts.push(truncate_utf8_safely(s.trim(), 800));
                            }
                        } else if let Some(plain) = o.get("data").and_then(|d| d.get("text/plain"))
                        {
                            let s = join_json_string_or_array(Some(plain));
                            if !s.trim().is_empty() {
                                out_texts.push(truncate_utf8_safely(s.trim(), 800));
                            }
                        }
                    }
                    if !out_texts.is_empty() {
                        block.push_str("\nOutput:\n");
                        block.push_str(&out_texts.join("\n"));
                    }
                }
                sections.push(block);
            }
            _ => sections.push(trimmed.to_string()),
        }
    }

    let text = sections.join("\n\n");
    if text.is_empty() {
        return Err(anyhow!("IPYNB_EMPTY"));
    }
    Ok(FormatExtractResult {
        title,
        text,
        quality: 88,
        method: "native_ipynb_notebook".to_string(),
        metadata: StructuredMetadata::default(),
    })
}

fn join_json_string_or_array(v: Option<&serde_json::Value>) -> String {
    match v {
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(serde_json::Value::Array(arr)) => arr
            .iter()
            .filter_map(|x| x.as_str())
            .collect::<Vec<_>>()
            .join(""),
        _ => String::new(),
    }
}

/// Deterministic XML / RSS / Atom text extractor.
pub fn extract_xml_rss(raw: &str) -> FormatExtractResult {
    static TITLE_RE: Lazy<Regex> = Lazy::new(|| {
        Regex::new(r"(?is)<title[^>]*>(?:<!\[CDATA\[)?(.*?)(?:\]\]>)?</title>").unwrap()
    });
    static ITEM_RE: Lazy<Regex> =
        Lazy::new(|| Regex::new(r"(?is)<(?:item|entry)\b[^>]*>(.*?)</(?:item|entry)>").unwrap());

    let feed_title = TITLE_RE
        .captures(raw)
        .map(|c| xml_unescape(c[1].trim()));

    let mut items = Vec::new();
    for cap in ITEM_RE.captures_iter(raw).take(100) {
        let stripped = XML_TAG_RE.replace_all(&cap[1], " ");
        let clean = xml_unescape(&stripped)
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        if !clean.is_empty() {
            items.push(format!("- {clean}"));
        }
    }

    let text = if !items.is_empty() {
        items.join("\n")
    } else {
        let stripped = XML_TAG_RE.replace_all(raw, "\n");
        xml_unescape(&stripped)
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect::<Vec<_>>()
            .join("\n")
    };

    FormatExtractResult {
        title: feed_title,
        text,
        quality: 78,
        method: "native_xml_rss".to_string(),
        metadata: StructuredMetadata::default(),
    }
}

/// Deterministic extractor for raw GitHub README / Markdown / source code files.
pub fn extract_raw_code_or_markdown(raw: &str, url_path: &str) -> FormatExtractResult {
    let lower = url_path.to_ascii_lowercase();
    let filename = url_path.rsplit('/').next().unwrap_or("source");
    let is_md = lower.ends_with(".md") || lower.ends_with(".markdown") || lower.ends_with(".rst");

    if is_md {
        let title = raw
            .lines()
            .find(|l| l.trim_start().starts_with("# "))
            .map(|l| l.trim_start().trim_start_matches("# ").trim().to_string())
            .or_else(|| Some(filename.to_string()));
        return FormatExtractResult {
            title,
            text: raw.trim().to_string(),
            quality: 90,
            method: "native_markdown_readme".to_string(),
            metadata: StructuredMetadata::default(),
        };
    }

    let ext = lower.rsplit('.').next().unwrap_or("txt");
    let fenced = format!("```{ext}\n{}\n```", raw.trim_end());
    FormatExtractResult {
        title: Some(filename.to_string()),
        text: fenced,
        quality: 84,
        method: "native_raw_code".to_string(),
        metadata: StructuredMetadata::default(),
    }
}

/// Computes deterministic byte & line offset citation anchors (`[s:byte_start..byte_end]`)
/// for every paragraph/section in extracted text so agents can cite verbatim spans.
pub fn compute_citation_spans(text: &str) -> Vec<CitationSpan> {
    let mut spans = Vec::new();
    let mut line_no = 1usize;
    let mut para_start_byte: Option<usize> = None;
    let mut para_start_line = 1usize;
    let mut byte_cursor = 0usize;

    for raw_line in text.split_inclusive('\n') {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            if let Some(start_b) = para_start_byte.take() {
                let mut end_b = byte_cursor;
                while end_b > start_b && matches!(text.as_bytes()[end_b - 1], b'\n' | b'\r') {
                    end_b -= 1;
                }
                if end_b > start_b {
                    let slice = text[start_b..end_b].trim();
                    if slice.len() >= 20 {
                        spans.push(CitationSpan {
                            anchor: format!("[s:{start_b}..{end_b}]"),
                            byte_start: start_b,
                            byte_end: end_b,
                            line_start: para_start_line,
                            line_end: line_no.saturating_sub(1).max(para_start_line),
                            preview: truncate_utf8_safely(slice, 120),
                        });
                        if spans.len() >= 64 {
                            return spans;
                        }
                    }
                }
            }
        } else if para_start_byte.is_none() {
            para_start_byte = Some(byte_cursor);
            para_start_line = line_no;
        }
        byte_cursor += raw_line.len();
        line_no += 1;
    }

    if let Some(start_b) = para_start_byte {
        let end_b = text.len();
        if end_b > start_b && spans.len() < 64 {
            let slice = text[start_b..end_b].trim();
            if slice.len() >= 20 {
                spans.push(CitationSpan {
                    anchor: format!("[s:{start_b}..{end_b}]"),
                    byte_start: start_b,
                    byte_end: end_b,
                    line_start: para_start_line,
                    line_end: line_no.saturating_sub(1).max(para_start_line),
                    preview: truncate_utf8_safely(slice, 120),
                });
            }
        }
    }

    spans
}

// =============================================================================
// Pillar 7: Structured JSON / CSS Schema / Auto-Structured / LLM Schema Extraction
// =============================================================================

/// Extracts all JSON-LD blocks, OpenGraph/Twitter meta tags, and semantic HTML tables as JSON.
pub fn extract_auto_structured(
    html_str: &str,
) -> (
    Vec<serde_json::Value>,
    HashMap<String, String>,
    Vec<serde_json::Value>,
) {
    let doc = Html::parse_document(html_str);
    let mut json_ld = Vec::new();
    let mut opengraph = HashMap::new();
    let mut tables = Vec::new();

    if let Ok(sel) = Selector::parse("script[type='application/ld+json']") {
        for el in doc.select(&sel).take(16) {
            let raw = el.text().collect::<String>();
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(raw.trim()) {
                json_ld.push(val);
            }
        }
    }

    if let Ok(sel) = Selector::parse("meta[property], meta[name]") {
        for el in doc.select(&sel) {
            let key = el
                .value()
                .attr("property")
                .or_else(|| el.value().attr("name"))
                .unwrap_or("")
                .trim();
            if key.starts_with("og:")
                || key.starts_with("twitter:")
                || key.starts_with("article:")
                || key == "description"
                || key == "author"
            {
                if let Some(content) = el.value().attr("content") {
                    let c = content.trim();
                    if !c.is_empty() {
                        opengraph.insert(key.to_string(), c.to_string());
                    }
                }
            }
        }
    }

    if let (Ok(tbl_sel), Ok(tr_sel), Ok(cell_sel)) = (
        Selector::parse("table"),
        Selector::parse("tr"),
        Selector::parse("th, td"),
    ) {
        for tbl in doc.select(&tbl_sel).take(12) {
            let mut raw_rows: Vec<Vec<String>> = Vec::new();
            for tr in tbl.select(&tr_sel).take(200) {
                let cells: Vec<String> = tr
                    .select(&cell_sel)
                    .map(|c| {
                        c.text()
                            .collect::<Vec<_>>()
                            .join(" ")
                            .split_whitespace()
                            .collect::<Vec<_>>()
                            .join(" ")
                    })
                    .collect();
                if !cells.is_empty() && cells.iter().any(|x| !x.is_empty()) {
                    raw_rows.push(cells);
                }
            }
            if raw_rows.len() >= 2 {
                let headers = &raw_rows[0];
                let mut objs = Vec::new();
                for row in raw_rows.iter().skip(1) {
                    let mut map = serde_json::Map::new();
                    for (i, val) in row.iter().enumerate() {
                        let col_name = headers
                            .get(i)
                            .filter(|h| !h.is_empty())
                            .cloned()
                            .unwrap_or_else(|| format!("col_{i}"));
                        map.insert(col_name, serde_json::Value::String(val.clone()));
                    }
                    objs.push(serde_json::Value::Object(map));
                }
                if !objs.is_empty() {
                    tables.push(serde_json::Value::Array(objs));
                }
            }
        }
    }

    (json_ld, opengraph, tables)
}

pub fn build_auto_structured_result(html_str: &str) -> StructuredExtractionResult {
    let (json_ld, opengraph, tables) = extract_auto_structured(html_str);
    let has_any = !json_ld.is_empty() || !opengraph.is_empty() || !tables.is_empty();
    let data = serde_json::json!({
        "json_ld": json_ld,
        "opengraph": opengraph,
        "tables": tables,
    });
    StructuredExtractionResult {
        mode: "auto_structured".to_string(),
        data,
        provenance: HashMap::new(),
        confidence: if has_any { 1.0 } else { 0.0 },
        validation_errors: Vec::new(),
        auto_json_ld: json_ld,
        auto_opengraph: opengraph,
        auto_tables: tables,
    }
}

/// Deterministic CSS-selector schema extraction with `[s:byte_start..byte_end]` provenance anchors.
/// Supports:
/// - `"h1"` -> first matched element text
/// - `".item[]"` -> array of matched elements' text
/// - `"a@href"` -> first matched element's `href` attribute
/// - `"a@href[]"` -> array of matched elements' `href` attributes
pub fn extract_css_schema(
    html_str: &str,
    fields: &HashMap<String, String>,
    extracted_text: &str,
) -> StructuredExtractionResult {
    let doc = Html::parse_document(html_str);
    let (auto_json_ld, auto_opengraph, auto_tables) = extract_auto_structured(html_str);
    let mut data_map = serde_json::Map::new();
    let mut provenance = HashMap::new();
    let mut validation_errors = Vec::new();
    let mut matched_count = 0usize;

    for (field_name, raw_spec) in fields {
        let mut spec = raw_spec.trim();
        let is_array = if let Some(stripped) = spec.strip_suffix("[]") {
            spec = stripped.trim();
            true
        } else {
            false
        };
        let (css_part, attr_name) = if let Some((left, right)) = spec.rsplit_once('@') {
            (left.trim(), Some(right.trim()))
        } else {
            (spec, None)
        };

        let Ok(sel) = Selector::parse(css_part) else {
            validation_errors.push(format!("invalid CSS selector for field '{field_name}': {raw_spec}"));
            data_map.insert(field_name.clone(), serde_json::Value::Null);
            continue;
        };

        if is_array {
            let mut vals: Vec<serde_json::Value> = Vec::new();
            let mut first_anchor: Option<String> = None;
            for el in doc.select(&sel).take(200) {
                let extracted = if let Some(attr) = attr_name {
                    el.value().attr(attr).map(|s| s.trim().to_string())
                } else {
                    let t = el
                        .text()
                        .collect::<Vec<_>>()
                        .join(" ")
                        .split_whitespace()
                        .collect::<Vec<_>>()
                        .join(" ");
                    if t.is_empty() { None } else { Some(t) }
                };
                if let Some(v) = extracted {
                    if !v.is_empty() {
                        if first_anchor.is_none() {
                            first_anchor = find_provenance_span(extracted_text, &v);
                        }
                        vals.push(serde_json::Value::String(v));
                    }
                }
            }
            if !vals.is_empty() {
                matched_count += 1;
            }
            if let Some(anc) = first_anchor {
                provenance.insert(field_name.clone(), anc);
            }
            data_map.insert(field_name.clone(), serde_json::Value::Array(vals));
        } else {
            let found = doc.select(&sel).find_map(|el| {
                if let Some(attr) = attr_name {
                    el.value()
                        .attr(attr)
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                } else {
                    let t = el
                        .text()
                        .collect::<Vec<_>>()
                        .join(" ")
                        .split_whitespace()
                        .collect::<Vec<_>>()
                        .join(" ");
                    if t.is_empty() { None } else { Some(t) }
                }
            });
            match found {
                Some(v) => {
                    matched_count += 1;
                    if let Some(anc) = find_provenance_span(extracted_text, &v) {
                        provenance.insert(field_name.clone(), anc);
                    }
                    data_map.insert(field_name.clone(), serde_json::Value::String(v));
                }
                None => {
                    data_map.insert(field_name.clone(), serde_json::Value::Null);
                }
            }
        }
    }

    let confidence = if fields.is_empty() {
        0.0
    } else {
        (matched_count as f64 / fields.len() as f64 * 1000.0).round() / 1000.0
    };

    StructuredExtractionResult {
        mode: "css_schema".to_string(),
        data: serde_json::Value::Object(data_map),
        provenance,
        confidence,
        validation_errors,
        auto_json_ld,
        auto_opengraph,
        auto_tables,
    }
}

fn find_provenance_span(haystack: &str, needle: &str) -> Option<String> {
    if needle.is_empty() || haystack.is_empty() {
        return None;
    }
    if let Some(pos) = haystack.find(needle) {
        return Some(format!("[s:{}..{}]", pos, pos + needle.len()));
    }
    None
}

/// Pure-Rust JSON Schema validator covering `type`, `required`, `properties`, `items`,
/// `enum`, `minimum`, `maximum`, `minLength`, `maxLength`.
pub fn validate_json_against_schema(
    value: &serde_json::Value,
    schema: &serde_json::Value,
) -> Vec<String> {
    let mut errors = Vec::new();
    validate_rec(value, schema, "$", &mut errors);
    errors
}

fn validate_rec(
    value: &serde_json::Value,
    schema: &serde_json::Value,
    path: &str,
    errors: &mut Vec<String>,
) {
    let Some(s_obj) = schema.as_object() else {
        return;
    };

    if let Some(enum_vals) = s_obj.get("enum").and_then(|v| v.as_array()) {
        if !value.is_null() && !enum_vals.iter().any(|e| e == value) {
            errors.push(format!("{path}: value not in allowed enum"));
        }
    }

    if let Some(type_val) = s_obj.get("type") {
        let allowed_types: Vec<&str> = match type_val {
            serde_json::Value::String(s) => vec![s.as_str()],
            serde_json::Value::Array(arr) => arr.iter().filter_map(|v| v.as_str()).collect(),
            _ => Vec::new(),
        };
        if !allowed_types.is_empty() {
            let actual = match value {
                serde_json::Value::Null => "null",
                serde_json::Value::Bool(_) => "boolean",
                serde_json::Value::Number(n) => {
                    if n.is_i64() || n.is_u64() {
                        if allowed_types.contains(&"integer") {
                            "integer"
                        } else {
                            "number"
                        }
                    } else {
                        "number"
                    }
                }
                serde_json::Value::String(_) => "string",
                serde_json::Value::Array(_) => "array",
                serde_json::Value::Object(_) => "object",
            };
            if !allowed_types.contains(&actual) {
                errors.push(format!(
                    "{path}: expected type {:?}, got {actual}",
                    allowed_types
                ));
                return;
            }
        }
    }

    match value {
        serde_json::Value::String(s) => {
            if let Some(min_l) = s_obj.get("minLength").and_then(|v| v.as_u64()) {
                if (s.chars().count() as u64) < min_l {
                    errors.push(format!("{path}: length < minLength {min_l}"));
                }
            }
            if let Some(max_l) = s_obj.get("maxLength").and_then(|v| v.as_u64()) {
                if (s.chars().count() as u64) > max_l {
                    errors.push(format!("{path}: length > maxLength {max_l}"));
                }
            }
        }
        serde_json::Value::Number(n) => {
            if let Some(f) = n.as_f64() {
                if let Some(min_v) = s_obj.get("minimum").and_then(|v| v.as_f64()) {
                    if f < min_v {
                        errors.push(format!("{path}: {f} < minimum {min_v}"));
                    }
                }
                if let Some(max_v) = s_obj.get("maximum").and_then(|v| v.as_f64()) {
                    if f > max_v {
                        errors.push(format!("{path}: {f} > maximum {max_v}"));
                    }
                }
            }
        }
        serde_json::Value::Object(map) => {
            if let Some(req) = s_obj.get("required").and_then(|v| v.as_array()) {
                for r in req.iter().filter_map(|x| x.as_str()) {
                    if !map.contains_key(r) {
                        errors.push(format!("{path}: missing required property '{r}'"));
                    }
                }
            }
            if let Some(props) = s_obj.get("properties").and_then(|v| v.as_object()) {
                for (k, prop_schema) in props {
                    if let Some(v) = map.get(k) {
                        if !v.is_null() {
                            validate_rec(v, prop_schema, &format!("{path}.{k}"), errors);
                        }
                    }
                }
            }
        }
        serde_json::Value::Array(arr) => {
            if let Some(item_schema) = s_obj.get("items") {
                for (i, item) in arr.iter().enumerate() {
                    validate_rec(item, item_schema, &format!("{path}[{i}]"), errors);
                }
            }
        }
        _ => {}
    }
}

/// Optional Pillar 7 LLM Schema Extractor using OpenAI-compatible `ARIX_LLM_BASE_URL`
/// with strict token budget cap, JSON Schema validation, 1 repair retry, and `null` + `confidence: 0`
/// for missing fields.
pub async fn extract_llm_schema(
    extracted_text: &str,
    schema: &serde_json::Value,
    html_str: &str,
) -> Result<StructuredExtractionResult> {
    let base_url = std::env::var("ARIX_LLM_BASE_URL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            anyhow!("LLM_SCHEMA_NOT_CONFIGURED: set ARIX_LLM_BASE_URL to enable llm_schema mode")
        })?;
    let endpoint = format!(
        "{}/v1/chat/completions",
        base_url.trim_end_matches('/').trim_end_matches("/v1")
    );
    let parsed_ep = crate::net::validate_sidecar_url(&endpoint)?;
    let api_key = std::env::var("ARIX_LLM_API_KEY").unwrap_or_default();
    let model = std::env::var("ARIX_LLM_MODEL").unwrap_or_else(|_| "gpt-4o-mini".to_string());

    // Strict input token budget cap (~6,000 chars ≈ ~1,500 tokens)
    let budgeted_text = truncate_utf8_safely(extracted_text, 6000);
    let schema_str = serde_json::to_string(schema).unwrap_or_else(|_| "{}".to_string());

    let mut messages = vec![
        serde_json::json!({
            "role": "system",
            "content": "You are a strict JSON extraction engine. Return ONLY a valid JSON object matching the provided JSON Schema. If a field is not explicitly present in the source text, set its value to null. Never invent facts."
        }),
        serde_json::json!({
            "role": "user",
            "content": format!("JSON Schema:\n{schema_str}\n\nSource Text:\n{budgeted_text}")
        }),
    ];

    let mut last_val = serde_json::Value::Null;
    let mut last_errors: Vec<String> = Vec::new();

    for attempt in 0..2 {
        let mut req = crate::net::sidecar_client()
            .post(parsed_ep.clone())
            .timeout(Duration::from_secs(18))
            .json(&serde_json::json!({
                "model": model,
                "temperature": 0.0,
                "max_tokens": 1024,
                "response_format": { "type": "json_object" },
                "messages": messages,
            }));
        if !api_key.is_empty() {
            req = req.header("Authorization", format!("Bearer {api_key}"));
        }

        let resp = req.send().await.map_err(|e| anyhow!("LLM_REQUEST_FAILED: {e}"))?;
        if !resp.status().is_success() {
            return Err(anyhow!("LLM_HTTP_{}", resp.status().as_u16()));
        }
        let body: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| anyhow!("LLM_RESPONSE_JSON_ERROR: {e}"))?;
        let raw_content = body
            .pointer("/choices/0/message/content")
            .and_then(|v| v.as_str())
            .unwrap_or("{}");

        let parsed_val = serde_json::from_str::<serde_json::Value>(raw_content.trim())
            .or_else(|_| {
                let cleaned = raw_content
                    .trim()
                    .trim_start_matches("```json")
                    .trim_start_matches("```")
                    .trim_end_matches("```")
                    .trim();
                serde_json::from_str::<serde_json::Value>(cleaned)
            })
            .unwrap_or_else(|_| serde_json::json!({}));

        let errs = validate_json_against_schema(&parsed_val, schema);
        last_val = parsed_val;
        last_errors = errs;
        if last_errors.is_empty() || attempt == 1 {
            break;
        }
        // 1 repair retry with exact validation error feedback
        messages.push(serde_json::json!({
            "role": "assistant",
            "content": raw_content
        }));
        messages.push(serde_json::json!({
            "role": "user",
            "content": format!("The previous JSON failed schema validation: {}. Fix it and return ONLY valid JSON, using null for missing fields.", last_errors.join("; "))
        }));
    }

    // Ensure missing schema properties are explicitly null and compute confidence
    let mut total_props = 0usize;
    let mut non_null_props = 0usize;
    if let (Some(props), Some(obj)) = (
        schema.get("properties").and_then(|p| p.as_object()),
        last_val.as_object_mut(),
    ) {
        for key in props.keys() {
            total_props += 1;
            match obj.get(key) {
                Some(v) if !v.is_null() => non_null_props += 1,
                _ => {
                    obj.insert(key.clone(), serde_json::Value::Null);
                }
            }
        }
    }

    let confidence = if total_props == 0 || non_null_props == 0 || !last_errors.is_empty() {
        0.0
    } else {
        (non_null_props as f64 / total_props as f64 * 1000.0).round() / 1000.0
    };

    let (auto_json_ld, auto_opengraph, auto_tables) = extract_auto_structured(html_str);
    Ok(StructuredExtractionResult {
        mode: "llm_schema".to_string(),
        data: last_val,
        provenance: HashMap::new(),
        confidence,
        validation_errors: last_errors,
        auto_json_ld,
        auto_opengraph,
        auto_tables,
    })
}
