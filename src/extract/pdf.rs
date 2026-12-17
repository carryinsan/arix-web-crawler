use std::time::Instant;

use anyhow::{anyhow, Result};
use lopdf::{content::Content, Document, Object};

use crate::config::PDF_CPU_WATCHDOG_MS;
use crate::extract::html::normalize_document_text;
use crate::types::StructuredMetadata;

#[derive(Debug)]
pub struct PdfExtractionOutput {
    pub title: Option<String>,
    pub text: String,
    pub page_count: usize,
    pub metadata: StructuredMetadata,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone)]
struct TextRun {
    page: u32,
    y_band: i32, // quantized Y-band (higher Y is higher on page in PDF coordinates)
    x: f32,
    text: String,
}

/// In-Process Native Rust PDF Pipeline:
/// - Parses PDF byte stream in memory using `lopdf`
/// - Reconstructs reading order by sorting text runs by (page, Y-band descending, X ascending)
/// - Detects tabular columns via X-alignment clustering and formats as Markdown tables
/// - Extracts PDF Info dictionary (Title, Author, CreationDate/ModDate)
/// - Enforces strict 4-second per-document CPU watchdog so malformed PDFs never stall a batch
pub fn extract_pdf_in_memory(bytes: &[u8]) -> Result<PdfExtractionOutput> {
    let started = Instant::now();
    // Optional feature-flagged Pdfium high-accuracy extractor (CJK, ligatures, ToUnicode CMaps)
    #[cfg(feature = "pdfium")]
    if let Ok(pdfium_out) = try_extract_pdfium(bytes, started) {
        return Ok(pdfium_out);
    }

    let doc = Document::load_mem(bytes).map_err(|e| anyhow!("PDF_LOAD_FAILED: {e}"))?;
    let mut warnings = Vec::new();
    let mut metadata = StructuredMetadata::default();
    let mut title = None;

    // Extract PDF Info dictionary metadata (Title, Author, CreationDate, ModDate)
    if let Ok(info_ref) = doc.trailer.get(b"Info") {
        if let Ok(info_obj) = doc.dereference(info_ref).map(|(_, o)| o) {
            if let Ok(dict) = info_obj.as_dict() {
                if let Ok(t) = dict.get(b"Title") {
                    if let Some(s) = pdf_obj_to_string(t) {
                        if !s.is_empty() {
                            title = Some(s);
                        }
                    }
                }
                if let Ok(a) = dict.get(b"Author") {
                    if let Some(s) = pdf_obj_to_string(a) {
                        if !s.is_empty() {
                            metadata.author = Some(s);
                        }
                    }
                }
                let date_obj = dict
                    .get(b"CreationDate")
                    .or_else(|_| dict.get(b"ModDate"))
                    .ok();
                if let Some(d_obj) = date_obj {
                    if let Some(raw_date) = pdf_obj_to_string(d_obj) {
                        metadata.published_at = parse_pdf_date(&raw_date).or(Some(raw_date));
                    }
                }
            }
        }
    }

    let pages = doc.get_pages();
    let page_count = pages.len();
    let mut all_pages_text: Vec<String> = Vec::with_capacity(page_count);
    let mut watchdog_hit = false;

    for (&page_num, &page_id) in &pages {
        if started.elapsed().as_millis() as u64 >= PDF_CPU_WATCHDOG_MS {
            watchdog_hit = true;
            warnings.push(format!(
                "pdf_cpu_watchdog_4s_triggered_at_page_{page_num}"
            ));
            break;
        }

        let (mut runs, timed_out) = extract_page_runs(&doc, page_num, page_id, started);
        if timed_out {
            watchdog_hit = true;
            warnings.push(format!("pdf_cpu_watchdog_4s_triggered_at_page_{page_num}"));
            break;
        }
        if runs.is_empty() {
            // Fallback to lopdf built-in extract_text for this page
            if let Ok(fallback) = doc.extract_text(&[page_num]) {
                let cleaned = normalize_document_text(&fallback);
                if !cleaned.is_empty() {
                    all_pages_text.push(cleaned);
                }
            }
            continue;
        }

        // Reconstruct reading order: sort by (page, Y-band descending, X ascending)
        runs.sort_by(|a, b| {
            a.page
                .cmp(&b.page)
                .then_with(|| b.y_band.cmp(&a.y_band))
                .then_with(|| a.x.partial_cmp(&b.x).unwrap_or(std::cmp::Ordering::Equal))
        });

        let page_str = assemble_page_with_table_clustering(&runs);
        if !page_str.is_empty() {
            all_pages_text.push(page_str);
        }
    }

    #[allow(unused_mut)]
    let mut text = normalize_document_text(&all_pages_text.join("\n\n"));
    if text.is_empty() && !watchdog_hit {
        #[cfg(feature = "ocr")]
        {
            if let Some(ocr_text) = try_tesseract_ocr_pdf(bytes) {
                if !ocr_text.trim().is_empty() {
                    text = normalize_document_text(&ocr_text);
                    warnings.push("pdf_ocr_tesseract_fallback".into());
                }
            }
        }
        if text.is_empty() {
            warnings.push("pdf_no_extractable_text_layer".into());
        }
    }

    Ok(PdfExtractionOutput {
        title,
        text,
        page_count,
        metadata,
        warnings,
    })
}

fn extract_page_runs(
    doc: &Document,
    page_num: u32,
    page_id: lopdf::ObjectId,
    started: Instant,
) -> (Vec<TextRun>, bool) {
    let Ok(content_bytes) = doc.get_page_content(page_id) else {
        return (Vec::new(), false);
    };
    let Ok(content) = Content::decode(&content_bytes) else {
        return (Vec::new(), false);
    };
    let mut timed_out = false;

    let mut runs = Vec::new();
    let mut cur_x: f32 = 0.0;
    let mut cur_y: f32 = 0.0;
    let mut leading: f32 = 12.0;

    for (op_idx, op) in content.operations.iter().enumerate() {
        if op_idx % 256 == 0 && started.elapsed().as_millis() as u64 >= PDF_CPU_WATCHDOG_MS {
            timed_out = true;
            break;
        }
        match op.operator.as_str() {
            "BT" => {
                cur_x = 0.0;
                cur_y = 0.0;
            }
            "Tm" if op.operands.len() >= 6 => {
                if let (Some(tx), Some(ty)) = (obj_f32(&op.operands[4]), obj_f32(&op.operands[5])) {
                    cur_x = tx;
                    cur_y = ty;
                }
            }
            "Td" | "TD" if op.operands.len() >= 2 => {
                if let (Some(tx), Some(ty)) = (obj_f32(&op.operands[0]), obj_f32(&op.operands[1])) {
                    cur_x += tx;
                    cur_y += ty;
                    if op.operator == "TD" {
                        leading = -ty;
                    }
                }
            }
            "TL" if !op.operands.is_empty() => {
                if let Some(tl) = obj_f32(&op.operands[0]) {
                    leading = tl;
                }
            }
            "T*" => {
                cur_y -= leading;
            }
            "Tj" | "'" | "\"" => {
                if let Some(last) = op.operands.last() {
                    if let Some(txt) = pdf_obj_to_string(last) {
                        let t = txt.trim();
                        if !t.is_empty() {
                            runs.push(TextRun {
                                page: page_num,
                                y_band: (cur_y / 4.0).round() as i32,
                                x: cur_x,
                                text: t.to_string(),
                            });
                            cur_x += (t.len() as f32) * 5.0;
                        }
                    }
                }
            }
            "TJ" => {
                if let Some(Object::Array(arr)) = op.operands.first() {
                    let mut buf = String::new();
                    for item in arr {
                        match item {
                            Object::String(bytes, _) => {
                                buf.push_str(&decode_pdf_bytes(bytes));
                            }
                            Object::Integer(n) if *n < -180 => buf.push(' '),
                            Object::Real(r) if *r < -180.0 => buf.push(' '),
                            _ => {}
                        }
                    }
                    let t = buf.trim();
                    if !t.is_empty() {
                        runs.push(TextRun {
                            page: page_num,
                            y_band: (cur_y / 4.0).round() as i32,
                            x: cur_x,
                            text: t.to_string(),
                        });
                        cur_x += (t.len() as f32) * 5.0;
                    }
                }
            }
            _ => {}
        }
    }

    (runs, timed_out)
}

/// Groups runs into lines by Y-band and detects multi-column tabular rows via X-alignment clustering.
fn assemble_page_with_table_clustering(runs: &[TextRun]) -> String {
    let mut lines: Vec<Vec<&TextRun>> = Vec::new();
    for r in runs {
        if let Some(last) = lines.last_mut() {
            if last[0].y_band == r.y_band {
                last.push(r);
                continue;
            }
        }
        lines.push(vec![r]);
    }

    // Detect whether >= 3 consecutive lines share >= 2 well-separated X-columns (gap >= 40pt)
    let mut out = String::new();
    let mut i = 0usize;
    while i < lines.len() {
        let mut table_end = i;
        while table_end < lines.len() && is_tabular_line(&lines[table_end]) {
            table_end += 1;
        }
        if table_end - i >= 3 {
            // Render clustered Markdown table
            let col_count = lines[i..table_end]
                .iter()
                .map(|l| split_line_into_columns(l).len())
                .max()
                .unwrap_or(2);
            for (row_offset, line) in lines[i..table_end].iter().enumerate() {
                let cols = split_line_into_columns(line);
                out.push('|');
                for c in 0..col_count {
                    let v = cols.get(c).map(String::as_str).unwrap_or("");
                    out.push(' ');
                    out.push_str(&v.replace('|', "\\|"));
                    out.push_str(" |");
                }
                out.push('\n');
                if row_offset == 0 {
                    out.push('|');
                    for _ in 0..col_count {
                        out.push_str(" --- |");
                    }
                    out.push('\n');
                }
            }
            out.push('\n');
            i = table_end;
        } else {
            let joined = lines[i]
                .iter()
                .map(|r| r.text.as_str())
                .collect::<Vec<_>>()
                .join(" ");
            out.push_str(&joined);
            out.push('\n');
            i += 1;
        }
    }

    out
}

fn is_tabular_line(line: &[&TextRun]) -> bool {
    split_line_into_columns(line).len() >= 2
}

fn split_line_into_columns(line: &[&TextRun]) -> Vec<String> {
    if line.is_empty() {
        return Vec::new();
    }
    let mut cols: Vec<String> = Vec::new();
    let mut cur = line[0].text.clone();
    let mut prev_x = line[0].x;
    for r in line.iter().skip(1) {
        if r.x - prev_x >= 45.0 {
            cols.push(cur.trim().to_string());
            cur = r.text.clone();
        } else {
            cur.push(' ');
            cur.push_str(&r.text);
        }
        prev_x = r.x;
    }
    if !cur.trim().is_empty() {
        cols.push(cur.trim().to_string());
    }
    cols
}

fn obj_f32(obj: &Object) -> Option<f32> {
    match obj {
        Object::Real(r) => Some(*r),
        Object::Integer(i) => Some(*i as f32),
        _ => None,
    }
}

fn pdf_obj_to_string(obj: &Object) -> Option<String> {
    match obj {
        Object::String(bytes, _) => Some(decode_pdf_bytes(bytes)),
        _ => None,
    }
}

fn decode_pdf_bytes(bytes: &[u8]) -> String {
    if bytes.len() >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF {
        // UTF-16BE BOM
        let u16s: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&u16s);
    }
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_string(),
        Err(_) => {
            let (cow, _, _) = encoding_rs::WINDOWS_1252.decode(bytes);
            cow.into_owned()
        }
    }
}

/// Parses PDF date format `D:YYYYMMDDHHmmSS...` into ISO-8601 `YYYY-MM-DD`.
fn parse_pdf_date(raw: &str) -> Option<String> {
    let s = raw.trim().strip_prefix("D:").unwrap_or(raw.trim());
    if s.len() >= 8 && s.as_bytes()[..8].iter().all(|b| b.is_ascii_digit()) {
        Some(format!("{}-{}-{}", &s[0..4], &s[4..6], &s[6..8]))
    } else {
        None
    }
}

#[cfg(feature = "pdfium")]
fn try_extract_pdfium(bytes: &[u8], started: Instant) -> Result<PdfExtractionOutput> {
    use pdfium_render::prelude::*;
    let bindings = Pdfium::bind_to_system_library()
        .map_err(|e| anyhow!("PDFIUM_BIND_FAILED: {e}"))?;
    let pdfium = Pdfium::new(bindings);
    let doc = pdfium
        .load_pdf_from_byte_slice(bytes, None)
        .map_err(|e| anyhow!("PDFIUM_LOAD_FAILED: {e}"))?;
    let page_count = doc.pages().len() as usize;
    let mut pages_text = Vec::with_capacity(page_count);
    let mut warnings = Vec::new();
    for (idx, page) in doc.pages().iter().enumerate() {
        if started.elapsed().as_millis() as u64 >= PDF_CPU_WATCHDOG_MS {
            warnings.push(format!("pdfium_watchdog_4s_at_page_{}", idx + 1));
            break;
        }
        if let Ok(t) = page.text() {
            let clean = normalize_document_text(&t.all());
            if !clean.is_empty() {
                pages_text.push(clean);
            }
        }
    }
    let text = pages_text.join("\n\n");
    if text.trim().len() < 20 {
        #[cfg(feature = "ocr")]
        if let Some(ocr_text) = try_tesseract_ocr_pdf(bytes) {
            warnings.push("pdf_tesseract_ocr_fallback".to_string());
            return Ok(PdfExtractionOutput {
                title: None,
                text: ocr_text,
                page_count,
                metadata: StructuredMetadata::default(),
                warnings,
            });
        }
        return Err(anyhow!("PDFIUM_EMPTY_TEXT"));
    }
    Ok(PdfExtractionOutput {
        title: None,
        text,
        page_count,
        metadata: StructuredMetadata::default(),
        warnings,
    })
}

#[cfg(feature = "ocr")]
pub fn try_tesseract_ocr_pdf(bytes: &[u8]) -> Option<String> {
    use std::process::Command;
    let tmp_dir = std::env::temp_dir();
    let id = blake3::hash(bytes).to_hex().to_string();
    let pdf_path = tmp_dir.join(format!("arix_ocr_{}.pdf", &id[..16]));
    let img_prefix = tmp_dir.join(format!("arix_ocr_{}_pg", &id[..16]));
    std::fs::write(&pdf_path, bytes).ok()?;

    // Render first 5 pages to PNG via pdftoppm if available, then run local tesseract
    let render = Command::new("pdftoppm")
        .args(["-png", "-f", "1", "-l", "5", "-r", "150"])
        .arg(&pdf_path)
        .arg(&img_prefix)
        .output()
        .ok();

    let mut out_pages = Vec::new();
    if render.as_ref().is_some_and(|o| o.status.success()) {
        for page_idx in 1..=5 {
            let png_path = tmp_dir.join(format!("arix_ocr_{}_pg-{page_idx}.png", &id[..16]));
            if !png_path.exists() {
                continue;
            }
            if let Ok(tess) = Command::new("tesseract")
                .arg(&png_path)
                .arg("stdout")
                .args(["--psm", "3"])
                .output()
            {
                if tess.status.success() {
                    let t = String::from_utf8_lossy(&tess.stdout).trim().to_string();
                    if !t.is_empty() {
                        out_pages.push(t);
                    }
                }
            }
            let _ = std::fs::remove_file(&png_path);
        }
    }
    let _ = std::fs::remove_file(&pdf_path);
    if out_pages.is_empty() {
        None
    } else {
        Some(normalize_document_text(&out_pages.join("\n\n")))
    }
}
