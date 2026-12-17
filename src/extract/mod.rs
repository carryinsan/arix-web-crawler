pub mod html;
pub mod pdf;

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use futures_util::StreamExt;
use reqwest::{header, Client, StatusCode};

use crate::cache::TtlLruCache;
use crate::compress::bpe::BpeCounter;
use crate::compress::compress_poka_yoke;
use crate::config::{
    COMPRESS_BUDGET_MS, MAX_HTML_BYTES, MAX_PDF_BYTES, PAGE_CACHE_TTL_SECS, PAGE_FETCH_TIMEOUT,
};
use crate::extract::html::{extract_html_3tier, normalize_document_text, quality_score_html};
use crate::extract::pdf::extract_pdf_in_memory;
use crate::net::fetch_with_safe_redirects;
use crate::net::ssrf::normalize_host;
use crate::supervisor::{run_isolated_sync, Supervisor};
use crate::types::{
    safe_error_message, truncate_utf8_safely, ExtractedPage, ExtractionStages, Failure,
    StructuredMetadata,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SniffedKind {
    Pdf,
    Json,
    Html,
    PlainOrMarkdown,
    DisallowedBinary,
}

/// Magic-Byte & MIME Sniffing on the first 512 bytes.
pub fn sniff_content_kind(first_bytes: &[u8], content_type_lower: &str) -> SniffedKind {
    if first_bytes.starts_with(b"%PDF-") {
        return SniffedKind::Pdf;
    }
    if first_bytes.starts_with(&[0x89, b'P', b'N', b'G'])
        || first_bytes.starts_with(&[0xFF, 0xD8, 0xFF])
        || first_bytes.starts_with(b"GIF8")
        || first_bytes.starts_with(b"RIFF")
        || first_bytes.starts_with(&[0x50, 0x4B, 0x03, 0x04])
        || first_bytes.starts_with(&[0x1F, 0x8B])
        || first_bytes.starts_with(&[0x7F, b'E', b'L', b'F'])
        || first_bytes.starts_with(b"\0asm")
        || (first_bytes.len() >= 12 && &first_bytes[4..8] == b"ftyp")
    {
        return SniffedKind::DisallowedBinary;
    }

    if content_type_lower.starts_with("video/")
        || content_type_lower.starts_with("audio/")
        || content_type_lower.starts_with("image/")
        || content_type_lower.contains("application/octet-stream")
        || content_type_lower.contains("application/zip")
    {
        return SniffedKind::DisallowedBinary;
    }

    if content_type_lower.contains("application/pdf") {
        return SniffedKind::Pdf;
    }

    let trimmed = first_bytes
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map(|i| &first_bytes[i..])
        .unwrap_or(first_bytes);

    if content_type_lower.contains("application/json")
        || content_type_lower.contains("+json")
        || trimmed.starts_with(b"{")
        || trimmed.starts_with(b"[")
    {
        if !content_type_lower.contains("text/html") {
            return SniffedKind::Json;
        }
    }

    if content_type_lower.contains("text/html")
        || content_type_lower.contains("application/xhtml+xml")
        || trimmed.starts_with(b"<!DOCTYPE")
        || trimmed.starts_with(b"<!doctype")
        || trimmed.starts_with(b"<html")
        || trimmed.starts_with(b"<HTML")
    {
        return SniffedKind::Html;
    }

    if content_type_lower.contains("text/markdown")
        || content_type_lower.contains("text/plain")
        || content_type_lower.contains("text/csv")
        || content_type_lower.contains("application/xml")
        || content_type_lower.contains("text/xml")
        || content_type_lower.is_empty()
    {
        if content_type_lower.is_empty() && trimmed.starts_with(b"<") {
            return SniffedKind::Html;
        }
        return SniffedKind::PlainOrMarkdown;
    }

    SniffedKind::DisallowedBinary
}

pub fn decode_bytes_losslessly(bytes: &[u8], content_type: &str) -> String {
    if let Some((enc, bom_len)) = encoding_rs::Encoding::for_bom(bytes) {
        let (cow, _, _) = enc.decode(&bytes[bom_len..]);
        return cow.into_owned();
    }

    if let Some(idx) = content_type.to_ascii_lowercase().find("charset=") {
        let rest = &content_type[idx + 8..];
        let label = rest
            .split([';', ' ', '"', '\''])
            .find(|s| !s.is_empty())
            .unwrap_or("utf-8");
        if let Some(enc) = encoding_rs::Encoding::for_label(label.as_bytes()) {
            let (cow, _, _) = enc.decode(bytes);
            return cow.into_owned();
        }
    }

    if let Ok(s) = std::str::from_utf8(bytes) {
        return s.to_string();
    }

    let head_len = bytes.len().min(2048);
    let head = String::from_utf8_lossy(&bytes[..head_len]).to_ascii_lowercase();
    if let Some(pos) = head.find("charset=") {
        let after = &head[pos + 8..];
        let label: String = after
            .chars()
            .skip_while(|c| *c == '"' || *c == '\'' || c.is_whitespace())
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .collect();
        if let Some(enc) = encoding_rs::Encoding::for_label(label.as_bytes()) {
            let (cow, _, _) = enc.decode(bytes);
            return cow.into_owned();
        }
    }

    let (cow, _, _) = encoding_rs::WINDOWS_1252.decode(bytes);
    cow.into_owned()
}

/// Extracts a single URL end-to-end under DF-SHS supervision, L2 caching + ETag 304 revalidation,
/// RAII circuit breaker probe guard, global HTTP/2 pooling, magic-byte sniffing,
/// `spawn_blocking` CPU isolation for HTML/PDF/compression, and zero-clone byte handling.
pub async fn extract_one_url(
    client: &Client,
    supervisor: &Arc<Supervisor>,
    page_cache: &TtlLruCache<ExtractedPage>,
    raw_url: &str,
    max_text: Option<usize>,
    compress: bool,
    allow_loopback_for_test: bool,
) -> ExtractedPage {
    let started = Instant::now();
    let cache_key = format!("{}|{}|{:?}", raw_url.trim(), compress, max_text);

    if let Some(mut cached) = page_cache.get(&cache_key) {
        cached.latency_ms = started.elapsed().as_millis();
        cached.warnings.push("l2_cache_hit_zero_bandwidth".into());
        return cached;
    }

    let stale_etag_key = format!("etag|{}", cache_key);
    let prior_etag_page = page_cache.get(&stale_etag_key);
    let if_none_match = prior_etag_page.as_ref().and_then(|p| p.etag.clone());

    let domain = url::Url::parse(raw_url.trim())
        .map(|u| normalize_host(&u))
        .unwrap_or_default();

    let probe_guard = if !domain.is_empty() {
        match supervisor.circuit_breakers.try_acquire(&domain) {
            Some(g) => Some(g),
            None => {
                return failed_page(
                    raw_url.to_string(),
                    "CIRCUIT_OPEN",
                    &format!("Domain circuit breaker open for {domain}"),
                    true,
                    started.elapsed().as_millis(),
                );
            }
        }
    } else {
        None
    };

    let res = tokio::time::timeout(
        PAGE_FETCH_TIMEOUT + Duration::from_secs(2),
        extract_one_inner(
            client,
            raw_url,
            max_text,
            compress,
            if_none_match.as_deref(),
            prior_etag_page,
            allow_loopback_for_test,
        ),
    )
    .await;

    match res {
        Ok(Ok(mut page)) => {
            page.latency_ms = started.elapsed().as_millis();
            if let Some(g) = probe_guard {
                g.mark_success();
            }
            page_cache.insert(
                cache_key.clone(),
                page.clone(),
                Duration::from_secs(PAGE_CACHE_TTL_SECS),
            );
            if page.etag.is_some() {
                page_cache.insert(
                    stale_etag_key,
                    page.clone(),
                    Duration::from_secs(PAGE_CACHE_TTL_SECS * 6),
                );
            }
            page
        }
        Ok(Err(e)) => {
            let msg = safe_error_message(&e.to_string());
            let retryable = is_retryable_err(&msg);
            if let Some(g) = probe_guard {
                if retryable {
                    g.mark_failure();
                } else {
                    // Reachable 4xx / unsupported content proves host liveness -> close half-open probe
                    g.mark_success();
                }
            }
            failed_page(
                raw_url.to_string(),
                "EXTRACT_FAILED",
                &msg,
                retryable,
                started.elapsed().as_millis(),
            )
        }
        Err(_) => {
            if let Some(g) = probe_guard {
                g.mark_failure();
            }
            failed_page(
                raw_url.to_string(),
                "PAGE_TIMEOUT",
                "Per-page 8s deadline exceeded",
                true,
                started.elapsed().as_millis(),
            )
        }
    }
}

async fn extract_one_inner(
    client: &Client,
    raw_url: &str,
    max_text: Option<usize>,
    compress: bool,
    if_none_match: Option<&str>,
    prior_etag_page: Option<ExtractedPage>,
    allow_loopback_for_test: bool,
) -> Result<ExtractedPage> {
    let mut stages = ExtractionStages::default();
    let mut warnings = Vec::new();

    let t_fetch = Instant::now();
    let fetched = fetch_with_safe_redirects(
        client,
        raw_url,
        PAGE_FETCH_TIMEOUT,
        None,
        if_none_match,
        allow_loopback_for_test,
    )
    .await?;
    stages.fetch_ms = t_fetch.elapsed().as_millis();
    stages.redirect_ms = fetched.redirect_ms;

    let status = fetched.response.status();
    if status == StatusCode::NOT_MODIFIED {
        if let Some(mut cached) = prior_etag_page {
            cached.warnings.push("http_304_not_modified_revalidated".into());
            return Ok(cached);
        }
    }

    let final_url = fetched.final_url.to_string();
    let etag = fetched
        .response
        .headers()
        .get(header::ETAG)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let ctype_raw = fetched
        .response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let ctype_lower = ctype_raw.to_ascii_lowercase();

    if status == StatusCode::TOO_MANY_REQUESTS {
        return Err(anyhow!("RATE_LIMITED_429"));
    }
    if status == StatusCode::UNAUTHORIZED {
        return Err(anyhow!("AUTHENTICATION_REQUIRED"));
    }
    if status == StatusCode::FORBIDDEN {
        return Err(anyhow!("FORBIDDEN_OR_BOT_PROTECTION"));
    }
    if status.is_client_error() {
        return Err(anyhow!("HTTP_{}", status.as_u16()));
    }
    if status.is_server_error() {
        return Err(anyhow!("UPSTREAM_{}", status.as_u16()));
    }

    let declared_len = fetched.response.content_length();
    let mut max_bytes = if ctype_lower.contains("application/pdf") {
        MAX_PDF_BYTES
    } else {
        MAX_HTML_BYTES
    };
    if declared_len.is_some_and(|n| n > max_bytes as u64) {
        return Err(anyhow!("RESPONSE_TOO_LARGE"));
    }

    let t_read = Instant::now();
    let mut body_stream = fetched.response.bytes_stream();
    let mut bytes = Vec::with_capacity(declared_len.unwrap_or(16384).min(262_144) as usize);
    let mut sniffed: Option<SniffedKind> = None;

    while let Some(chunk) = body_stream.next().await {
        let chunk = chunk.context("BODY_READ_FAILED")?;
        if bytes.len().saturating_add(chunk.len()) > max_bytes {
            return Err(anyhow!("RESPONSE_TOO_LARGE"));
        }
        bytes.extend_from_slice(&chunk);
        if sniffed.is_none() && bytes.len() >= 16 {
            let k = sniff_content_kind(&bytes[..bytes.len().min(512)], &ctype_lower);
            if k == SniffedKind::DisallowedBinary {
                return Err(anyhow!("UNSUPPORTED_BINARY_CONTENT_TYPE:{}", ctype_raw));
            }
            if k == SniffedKind::Pdf {
                max_bytes = MAX_PDF_BYTES;
                if bytes.len() > MAX_PDF_BYTES {
                    return Err(anyhow!("RESPONSE_TOO_LARGE"));
                }
            }
            sniffed = Some(k);
        }
    }
    stages.read_ms = t_read.elapsed().as_millis();

    let kind = sniffed
        .unwrap_or_else(|| sniff_content_kind(&bytes[..bytes.len().min(512)], &ctype_lower));
    if kind == SniffedKind::DisallowedBinary {
        return Err(anyhow!("UNSUPPORTED_BINARY_CONTENT_TYPE:{}", ctype_raw));
    }

    // Capture source_bytes BEFORE moving `bytes` into spawn_blocking (zero-clone!)
    let source_bytes = bytes.len();
    let t_parse = Instant::now();

    let (title, description, language, mut text, metadata, method, mut quality) = match kind {
        SniffedKind::Pdf => {
            let pdf_out = tokio::task::spawn_blocking(move || {
                run_isolated_sync(|| extract_pdf_in_memory(&bytes))
            })
            .await
            .map_err(|e| anyhow!("PDF_TASK_JOIN_ERR: {e}"))?
            .map_err(|p| anyhow!("{p}"))??;
            stages.extraction_ms = t_parse.elapsed().as_millis();
            warnings.extend(pdf_out.warnings);
            let words = pdf_out.text.split_whitespace().count();
            let q = if words == 0 {
                10
            } else {
                (55 + (words.min(8000) / 100)).min(98) as u8
            };
            (
                pdf_out.title,
                None,
                None,
                pdf_out.text,
                pdf_out.metadata,
                format!("native-rust-pdf-{}p", pdf_out.page_count),
                q,
            )
        }
        SniffedKind::Json => {
            let ctype_c = ctype_raw.clone();
            let formatted = tokio::task::spawn_blocking(move || {
                let decoded = decode_bytes_losslessly(&bytes, &ctype_c);
                match serde_json::from_str::<serde_json::Value>(&decoded) {
                    Ok(v) => serde_json::to_string_pretty(&v).unwrap_or(decoded),
                    Err(_) => decoded,
                }
            })
            .await
            .map_err(|e| anyhow!("JSON_TASK_JOIN_ERR: {e}"))?;
            stages.extraction_ms = t_parse.elapsed().as_millis();
            let words = formatted.split_whitespace().count();
            (
                None,
                None,
                None,
                formatted,
                StructuredMetadata::default(),
                "structured-json".to_string(),
                if words > 10 { 85 } else { 40 },
            )
        }
        SniffedKind::PlainOrMarkdown => {
            let ctype_c = ctype_raw.clone();
            let normalized = tokio::task::spawn_blocking(move || {
                let decoded = decode_bytes_losslessly(&bytes, &ctype_c);
                normalize_document_text(&decoded)
            })
            .await
            .map_err(|e| anyhow!("TEXT_TASK_JOIN_ERR: {e}"))?;
            stages.extraction_ms = t_parse.elapsed().as_millis();
            let words = normalized.split_whitespace().count();
            (
                None,
                None,
                None,
                normalized,
                StructuredMetadata::default(),
                "plain-markdown-stream".to_string(),
                if words > 20 { 82 } else { 40 },
            )
        }
        SniffedKind::Html => {
            let ctype_c = ctype_raw.clone();
            let html_out = tokio::task::spawn_blocking(move || {
                let decoded = decode_bytes_losslessly(&bytes, &ctype_c);
                run_isolated_sync(|| extract_html_3tier(&decoded))
            })
            .await
            .map_err(|e| anyhow!("HTML_TASK_JOIN_ERR: {e}"))?
            .map_err(|p| anyhow!("{p}"))?;
            stages.extraction_ms = t_parse.elapsed().as_millis();
            warnings.extend(html_out.warnings);
            let words = html_out.text.split_whitespace().count();
            let q = quality_score_html(words, &html_out.stats, html_out.text.len());
            (
                html_out.title,
                html_out.description,
                html_out.language,
                html_out.text,
                html_out.metadata,
                html_out.stats.tier_used.to_string(),
                q,
            )
        }
        SniffedKind::DisallowedBinary => {
            return Err(anyhow!("UNSUPPORTED_BINARY_CONTENT_TYPE:{}", ctype_raw));
        }
    };
    stages.parse_ms = t_parse.elapsed().as_millis();

    if let Some(cap) = max_text {
        let cap = cap.max(1000);
        if text.len() > cap {
            text = truncate_utf8_safely(&text, cap);
            warnings.push("explicit_max_text_cap_applied".into());
        }
    }

    let t_audit = Instant::now();
    let words = text.split_whitespace().count();
    let lower = text.to_ascii_lowercase();
    if words < 30 {
        quality = quality.min(35);
        warnings.push("very_little_meaningful_text".into());
    }
    if lower.contains("enable javascript")
        || lower.contains("checking your browser")
        || lower.contains("verify you are human")
        || lower.contains("just a moment")
    {
        warnings.push("possible_js_or_bot_challenge".into());
        quality = quality.min(25);
    }
    stages.audit_ms = t_audit.elapsed().as_millis();

    let (compressed_text, compression) = if compress && !text.is_empty() {
        let t_comp = Instant::now();
        let text_clone = text.clone();
        let res = tokio::task::spawn_blocking(move || {
            let bpe = BpeCounter::cl100k();
            compress_poka_yoke(&text_clone, &bpe, COMPRESS_BUDGET_MS)
        })
        .await
        .map_err(|e| anyhow!("COMPRESS_TASK_JOIN_ERR: {e}"))?;
        stages.compress_ms = t_comp.elapsed().as_millis();
        (Some(res.text), Some(res.info))
    } else {
        (None, None)
    };

    let character_count = text.chars().count();
    Ok(ExtractedPage {
        ok: true,
        url: raw_url.to_string(),
        final_url: Some(final_url),
        title,
        description,
        language,
        content_type: if ctype_raw.is_empty() {
            None
        } else {
            Some(ctype_raw)
        },
        text: Some(text),
        compressed_text,
        compression,
        word_count: words,
        character_count,
        source_bytes,
        quality,
        method,
        latency_ms: 0,
        stages,
        metadata,
        etag,
        warnings,
        error: None,
    })
}

pub fn failed_page(
    url: String,
    code: &str,
    message: &str,
    retryable: bool,
    latency_ms: u128,
) -> ExtractedPage {
    ExtractedPage {
        ok: false,
        url,
        final_url: None,
        title: None,
        description: None,
        language: None,
        content_type: None,
        text: None,
        compressed_text: None,
        compression: None,
        word_count: 0,
        character_count: 0,
        source_bytes: 0,
        quality: 0,
        method: "failed-safe".into(),
        latency_ms,
        stages: ExtractionStages::default(),
        metadata: StructuredMetadata::default(),
        etag: None,
        warnings: Vec::new(),
        error: Some(Failure {
            code: code.to_string(),
            message: safe_error_message(message),
            retryable,
        }),
    }
}

fn is_retryable_err(msg: &str) -> bool {
    msg.contains("FETCH_FAILED")
        || msg.contains("FETCH_TIMEOUT")
        || msg.contains("DNS_FAILED")
        || msg.contains("BODY_READ_FAILED")
        || msg.contains("UPSTREAM_")
        || msg.contains("RATE_LIMITED")
}
