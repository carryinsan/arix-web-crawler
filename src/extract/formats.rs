use std::io::{Cursor, Read};

use anyhow::{anyhow, Result};
use once_cell::sync::Lazy;
use regex::Regex;
use zip::ZipArchive;

use crate::types::{truncate_utf8_safely, CitationSpan, StructuredMetadata};

static XML_TAG_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?s)<[^>]+>").unwrap());
static DOCX_PARA_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?is)<w:p\b[^>]*>(.*?)</w:p>").unwrap());
static DOCX_TEXT_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?is)<w:t\b[^>]*>(.*?)</w:t>").unwrap());
static PPTX_TEXT_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?is)<a:t\b[^>]*>(.*?)</a:t>").unwrap());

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

    let title = paragraphs.first().cloned().map(|s| truncate_utf8_safely(&s, 140));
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
            let cell = row.get(c).map(String::as_str).unwrap_or("").replace('|', "\\|");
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
        title: Some(format!("Tabular Dataset ({} rows x {} cols)", rows.len(), cols)),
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
    let val: serde_json::Value = serde_json::from_str(raw).map_err(|e| anyhow!("IPYNB_JSON_ERROR: {e}"))?;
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
                        } else if let Some(plain) = o
                            .get("data")
                            .and_then(|d| d.get("text/plain"))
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
    static TITLE_RE: Lazy<Regex> =
        Lazy::new(|| Regex::new(r"(?is)<title[^>]*>(?:<!\[CDATA\[)?(.*?)(?:\]\]>)?</title>").unwrap());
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
