pub mod formats;
pub mod html;
pub mod pdf;

use std::sync::atomic::Ordering;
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
use crate::extract::formats::{
    compute_citation_spans, extract_csv_tsv, extract_docx, extract_ipynb, extract_pptx,
    extract_raw_code_or_markdown, extract_xml_rss,
};
use crate::extract::html::{extract_html_3tier, normalize_document_text, quality_score_html};
use crate::extract::pdf::extract_pdf_in_memory;
use crate::index::LocalSearchIndex;
use crate::metrics::MetricsRegistry;
use crate::net::fetch_with_safe_redirects;
use crate::net::robots::HostPolicyManager;
use crate::net::ssrf::normalize_host;
use crate::supervisor::{run_isolated_sync, Supervisor};
use crate::types::{
    safe_error_message, truncate_utf8_safely, ExtractedPage, ExtractionStages, Failure,
    StructuredMetadata,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SniffedKind {
    Pdf,
    Docx,
    Pptx,
    Ipynb,
    Csv,
    Tsv,
    Xml,
    Json,
    Html,
    CodeOrMarkdown,
    PlainOrMarkdown,
    DisallowedBinary,
}

/// Magic-Byte & MIME Sniffing on the first 512 bytes (with URL extension awareness for ZIP Office & code files).
pub fn sniff_content_kind(first_bytes: &[u8], content_type_lower: &str) -> SniffedKind {
    sniff_content_kind_with_url(first_bytes, content_type_lower, "")
}

pub fn sniff_content_kind_with_url(
    first_bytes: &[u8],
    content_type_lower: &str,
    url_lower: &str,
) -> SniffedKind {
    let url_path = url_lower.split('?').next().unwrap_or(url_lower);

    if first_bytes.starts_with(b"%PDF-") || content_type_lower.contains("application/pdf") {
        return SniffedKind::Pdf;
    }

    // Office Open XML ZIP containers (DOCX / PPTX) start with PK\x03\x04
    let is_zip_magic = first_bytes.starts_with(&[0x50, 0x4B, 0x03, 0x04]);
    if content_type_lower.contains("wordprocessingml.document")
        || (is_zip_magic && url_path.ends_with(".docx"))
    {
        return SniffedKind::Docx;
    }
    if content_type_lower.contains("presentationml.presentation")
        || (is_zip_magic && url_path.ends_with(".pptx"))
    {
        return SniffedKind::Pptx;
    }

    if first_bytes.starts_with(&[0x89, b'P', b'N', b'G'])
        || first_bytes.starts_with(&[0xFF, 0xD8, 0xFF])
        || first_bytes.starts_with(b"GIF8")
        || first_bytes.starts_with(b"RIFF")
        || is_zip_magic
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

    if url_path.ends_with(".ipynb")
        || content_type_lower.contains("application/x-ipynb+json")
    {
        return SniffedKind::Ipynb;
    }
    if content_type_lower.contains("text/tab-separated-values") || url_path.ends_with(".tsv") {
        return SniffedKind::Tsv;
    }
    if content_type_lower.contains("text/csv") || url_path.ends_with(".csv") {
        return SniffedKind::Csv;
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

    if content_type_lower.contains("application/rss+xml")
        || content_type_lower.contains("application/atom+xml")
        || content_type_lower.contains("application/xml")
        || content_type_lower.contains("text/xml")
        || trimmed.starts_with(b"<?xml")
        || trimmed.starts_with(b"<rss")
        || trimmed.starts_with(b"<feed")
    {
        if !content_type_lower.contains("text/html") {
            return SniffedKind::Xml;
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

    if url_path.ends_with(".md")
        || url_path.ends_with(".markdown")
        || url_path.ends_with(".rs")
        || url_path.ends_with(".py")
        || url_path.ends_with(".ts")
        || url_path.ends_with(".js")
        || url_path.ends_with(".go")
        || url_path.ends_with(".toml")
        || url_path.ends_with(".yaml")
        || url_path.ends_with(".yml")
        || url_path.ends_with(".c")
        || url_path.ends_with(".cpp")
        || url_path.ends_with(".java")
    {
        return SniffedKind::CodeOrMarkdown;
    }

    if content_type_lower.contains("text/markdown")
        || content_type_lower.contains("text/plain")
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

/// Backward-compatible single-URL extractor.
pub async fn extract_one_url(
    client: &Client,
    supervisor: &Arc<Supervisor>,
    page_cache: &TtlLruCache<ExtractedPage>,
    raw_url: &str,
    max_text: Option<usize>,
    compress: bool,
    allow_loopback_for_test: bool,
) -> ExtractedPage {
    extract_one_url_with_context(
        client,
        supervisor,
        page_cache,
        None,
        None,
        None,
        raw_url,
        max_text,
        compress,
        allow_loopback_for_test,
    )
    .await
}

/// Full-context single-URL extractor with SQLite FTS5 indexing, PageDiff,
/// Retry-After host policy, headless browser SPA fallback, citation anchors, and Prometheus metrics.
#[allow(clippy::too_many_arguments)]
pub fn extract_same_origin_links_from_html(
    html: &str,
    base_url: &url::Url,
    seed_host: &str,
    seed_port: Option<u16>,
) -> Vec<String> {
    let doc = scraper::Html::parse_document(html);
    let Ok(sel) = scraper::Selector::parse("a[href]") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for el in doc.select(&sel) {
        if let Some(href) = el.value().attr("href") {
            let trimmed = href.trim();
            if trimmed.is_empty()
                || trimmed.starts_with('#')
                || trimmed.starts_with("javascript:")
                || trimmed.starts_with("mailto:")
            {
                continue;
            }
            if let Ok(mut joined) = base_url.join(trimmed) {
                joined.set_fragment(None);
                let same_host = joined
                    .host_str()
                    .map(|h| h.eq_ignore_ascii_case(seed_host))
                    .unwrap_or(false);
                if same_host && joined.port_or_known_default() == seed_port {
                    out.push(joined.to_string());
                    if out.len() >= 120 {
                        break;
                    }
                }
            }
        }
    }
    out
}

pub async fn extract_one_url_with_context(
    client: &Client,
    supervisor: &Arc<Supervisor>,
    page_cache: &TtlLruCache<ExtractedPage>,
    local_index: Option<&LocalSearchIndex>,
    host_policy: Option<&HostPolicyManager>,
    metrics: Option<&MetricsRegistry>,
    raw_url: &str,
    max_text: Option<usize>,
    compress: bool,
    allow_loopback_for_test: bool,
) -> ExtractedPage {
    extract_one_url_full(
        client,
        supervisor,
        page_cache,
        local_index,
        host_policy,
        metrics,
        raw_url,
        max_text,
        compress,
        allow_loopback_for_test,
        false,
        None,
    )
    .await
    .0
}

#[allow(clippy::too_many_arguments)]
pub async fn extract_one_url_with_links(
    client: &Client,
    supervisor: &Arc<Supervisor>,
    page_cache: &TtlLruCache<ExtractedPage>,
    local_index: Option<&LocalSearchIndex>,
    host_policy: Option<&HostPolicyManager>,
    metrics: Option<&MetricsRegistry>,
    raw_url: &str,
    max_text: Option<usize>,
    compress: bool,
    allow_loopback_for_test: bool,
    seed_host: &str,
    seed_port: Option<u16>,
) -> (ExtractedPage, Vec<String>) {
    extract_one_url_full(
        client,
        supervisor,
        page_cache,
        local_index,
        host_policy,
        metrics,
        raw_url,
        max_text,
        compress,
        allow_loopback_for_test,
        true,
        Some((seed_host, seed_port)),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn extract_one_url_full(
    client: &Client,
    supervisor: &Arc<Supervisor>,
    page_cache: &TtlLruCache<ExtractedPage>,
    local_index: Option<&LocalSearchIndex>,
    host_policy: Option<&HostPolicyManager>,
    metrics: Option<&MetricsRegistry>,
    raw_url: &str,
    max_text: Option<usize>,
    compress: bool,
    allow_loopback_for_test: bool,
    skip_host_throttle: bool,
    link_filter: Option<(&str, Option<u16>)>,
) -> (ExtractedPage, Vec<String>) {
    let started = Instant::now();
    let cache_key = format!("{}|{}|{:?}", raw_url.trim(), compress, max_text);

    if link_filter.is_none() {
        if let Some(mut cached) = page_cache.get(&cache_key) {
            cached.latency_ms = started.elapsed().as_millis();
            cached.warnings.push("l2_cache_hit_zero_bandwidth".into());
            return (cached, Vec::new());
        }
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
                if let Some(m) = metrics {
                    m.circuit_breaker_trips.fetch_add(1, Ordering::Relaxed);
                }
                return (
                    failed_page(
                        raw_url.to_string(),
                        "CIRCUIT_OPEN",
                        &format!("Domain circuit breaker open for {domain}"),
                        true,
                        started.elapsed().as_millis(),
                    ),
                    Vec::new(),
                );
            }
        }
    } else {
        None
    };

    if !skip_host_throttle {
        if let Some(hp) = host_policy {
            if !domain.is_empty() {
                hp.wait_if_throttled(&domain, None).await;
            }
        }
    }

    let res = tokio::time::timeout(
        PAGE_FETCH_TIMEOUT + Duration::from_secs(3),
        extract_one_inner(
            client,
            host_policy,
            metrics,
            raw_url,
            max_text,
            compress,
            if_none_match.as_deref(),
            prior_etag_page,
            allow_loopback_for_test,
            link_filter,
        ),
    )
    .await;

    match res {
        Ok(Ok((mut page, discovered_links))) => {
            page.latency_ms = started.elapsed().as_millis();
            if let Some(g) = probe_guard {
                g.mark_success();
            }

            // Index into persistent SQLite FTS5 & compute PageDiff on blocking pool (never stall Tokio workers)
            if let (Some(idx), Some(ref text)) = (local_index, &page.text) {
                let idx_cl = idx.clone();
                let index_url = page.final_url.clone().unwrap_or_else(|| page.url.clone());
                let canonical = page.metadata.canonical_url.clone();
                let dom_cl = domain.clone();
                let title_cl = page.title.clone().unwrap_or_default();
                let text_cl = text.clone();
                let pub_cl = page.metadata.published_at.clone();
                let etag_cl = page.etag.clone();
                if let Ok(diff) = tokio::task::spawn_blocking(move || {
                    idx_cl.upsert_page_and_diff(
                        &index_url,
                        canonical.as_deref(),
                        &dom_cl,
                        &title_cl,
                        &text_cl,
                        pub_cl.as_deref(),
                        etag_cl.as_deref(),
                    )
                })
                .await
                {
                    page.page_diff = diff;
                }
            }

            if let Some(m) = metrics {
                m.record_extract_ms(page.latency_ms);
                if let Some(ref c) = page.compression {
                    m.record_compression_tier(&c.tier, c.saved_tokens);
                }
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
            (page, discovered_links)
        }
        Ok(Err(e)) => {
            let msg = e.to_string();
            let is_ssrf = msg.contains("PRIVATE_") || msg.contains("BLOCKED_") || msg.contains("UNSUPPORTED_SCHEME");
            if is_ssrf {
                if let Some(m) = metrics {
                    m.ssrf_blocks.fetch_add(1, Ordering::Relaxed);
                }
            }
            let retryable = msg.contains("TIMEOUT")
                || msg.contains("HTTP_429")
                || msg.contains("HTTP_5")
                || msg.contains("FETCH_FAILED");
            if let Some(g) = probe_guard {
                if retryable {
                    g.mark_failure();
                } else {
                    g.mark_success();
                }
            }
            (
                failed_page(
                    raw_url.to_string(),
                    "EXTRACT_FAILED",
                    &msg,
                    retryable,
                    started.elapsed().as_millis(),
                ),
                Vec::new(),
            )
        }
        Err(_) => {
            if let Some(g) = probe_guard {
                g.mark_failure();
            }
            (
                failed_page(
                    raw_url.to_string(),
                    "EXTRACT_TIMEOUT",
                    "Page extraction exceeded per-URL timeout",
                    true,
                    started.elapsed().as_millis(),
                ),
                Vec::new(),
            )
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn extract_one_inner(
    client: &Client,
    host_policy: Option<&HostPolicyManager>,
    metrics: Option<&MetricsRegistry>,
    raw_url: &str,
    max_text: Option<usize>,
    compress: bool,
    if_none_match: Option<&str>,
    prior_etag_page: Option<ExtractedPage>,
    allow_loopback_for_test: bool,
    link_filter: Option<(&str, Option<u16>)>,
) -> Result<(ExtractedPage, Vec<String>)> {
    let mut stages = ExtractionStages::default();
    let val_start = Instant::now();
    let _validated = crate::net::ssrf::validate_url_syntax(raw_url, allow_loopback_for_test)?;
    stages.validation_ms = val_start.elapsed().as_millis();

    let fetch_start = Instant::now();
    let outcome = fetch_with_safe_redirects(
        client,
        raw_url,
        PAGE_FETCH_TIMEOUT,
        None,
        if_none_match,
        allow_loopback_for_test,
    )
    .await?;
    stages.fetch_ms = fetch_start.elapsed().as_millis();
    stages.redirect_ms = outcome.redirect_ms;

    let status = outcome.response.status();

    // Respect Retry-After header if returned
    if let (Some(hp), Some(ra)) = (
        host_policy,
        outcome
            .response
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok()),
    ) {
        let h = normalize_host(&outcome.final_url);
        hp.record_retry_after(&h, ra);
    }

    if status == StatusCode::NOT_MODIFIED {
        if let Some(mut prior) = prior_etag_page {
            prior.warnings.push("etag_304_not_modified_reused".into());
            prior.stages.fetch_ms = stages.fetch_ms;
            return Ok((prior, Vec::new()));
        }
        return Err(anyhow!("HTTP_304_WITHOUT_CACHE"));
    }

    if !status.is_success() {
        return Err(anyhow!("HTTP_{}", status.as_u16()));
    }

    let resp_etag = outcome
        .response
        .headers()
        .get(header::ETAG)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    let ct_header = outcome
        .response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let ct_lower = ct_header.to_ascii_lowercase();
    let final_url_str = outcome.final_url.to_string();
    let final_url_lower = final_url_str.to_ascii_lowercase();

    let is_pdf_hint = ct_lower.contains("application/pdf");
    let mut byte_limit = if is_pdf_hint { MAX_PDF_BYTES } else { MAX_HTML_BYTES };

    if let Some(cl) = outcome
        .response
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<usize>().ok())
    {
        if cl > byte_limit {
            return Err(anyhow!("RESPONSE_TOO_LARGE"));
        }
    }

    let read_start = Instant::now();
    let mut stream = outcome.response.bytes_stream();
    let mut bytes = Vec::with_capacity(65_536);
    let mut sniffed_kind: Option<SniffedKind> = None;

    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res.context("STREAM_READ_ERROR")?;
        if bytes.len() + chunk.len() > byte_limit {
            return Err(anyhow!("RESPONSE_TOO_LARGE"));
        }
        bytes.extend_from_slice(&chunk);

        if sniffed_kind.is_none() && bytes.len() >= 16 {
            let kind = sniff_content_kind_with_url(&bytes[..bytes.len().min(512)], &ct_lower, &final_url_lower);
            if kind == SniffedKind::DisallowedBinary {
                return Err(anyhow!("UNSUPPORTED_BINARY_CONTENT_TYPE"));
            }
            if kind == SniffedKind::Pdf {
                byte_limit = MAX_PDF_BYTES;
                if bytes.len() > byte_limit {
                    return Err(anyhow!("RESPONSE_TOO_LARGE"));
                }
            }
            sniffed_kind = Some(kind);
        }
    }
    stages.read_ms = read_start.elapsed().as_millis();

    let source_bytes = bytes.len();
    let kind = sniffed_kind.unwrap_or_else(|| {
        sniff_content_kind_with_url(&bytes[..bytes.len().min(512)], &ct_lower, &final_url_lower)
    });
    if kind == SniffedKind::DisallowedBinary {
        return Err(anyhow!("UNSUPPORTED_BINARY_CONTENT_TYPE"));
    }

    let parse_start = Instant::now();
    let mut warnings = Vec::new();
    let mut discovered_links: Vec<String> = Vec::new();
    let mut title: Option<String> = None;
    let mut description: Option<String> = None;
    let mut language: Option<String> = None;
    let mut metadata = StructuredMetadata::default();
    let method: String;
    let quality: u8;
    let mut text: String;

    match kind {
        SniffedKind::Pdf => {
            let pdf_out = tokio::task::spawn_blocking(move || {
                run_isolated_sync(|| extract_pdf_in_memory(&bytes))
            })
            .await
            .map_err(|_| anyhow!("PDF_WORKER_JOIN_ERROR"))?
            .map_err(|p| anyhow!("PDF_PANIC: {p}"))??;
            title = pdf_out.title;
            text = pdf_out.text;
            metadata = pdf_out.metadata;
            warnings.extend(pdf_out.warnings);
            method = "in_process_native_pdf".into();
            quality = if text.len() > 200 { 88 } else { 65 };
        }
        SniffedKind::Docx => {
            let out = tokio::task::spawn_blocking(move || {
                run_isolated_sync(|| extract_docx(&bytes))
            })
            .await
            .map_err(|_| anyhow!("DOCX_WORKER_JOIN_ERROR"))?
            .map_err(|p| anyhow!("DOCX_PANIC: {p}"))??;
            title = out.title;
            text = out.text;
            metadata = out.metadata;
            method = out.method;
            quality = out.quality;
        }
        SniffedKind::Pptx => {
            let out = tokio::task::spawn_blocking(move || {
                run_isolated_sync(|| extract_pptx(&bytes))
            })
            .await
            .map_err(|_| anyhow!("PPTX_WORKER_JOIN_ERROR"))?
            .map_err(|p| anyhow!("PPTX_PANIC: {p}"))??;
            title = out.title;
            text = out.text;
            metadata = out.metadata;
            method = out.method;
            quality = out.quality;
        }
        SniffedKind::Html => {
            let ct_clone = ct_header.clone();
            let raw_html = tokio::task::spawn_blocking(move || decode_bytes_losslessly(&bytes, &ct_clone))
                .await
                .map_err(|_| anyhow!("HTML_DECODE_JOIN_ERROR"))?;

            let html_for_parse = raw_html.clone();
            let mut ext = tokio::task::spawn_blocking(move || {
                run_isolated_sync(|| extract_html_3tier(&html_for_parse))
            })
            .await
            .map_err(|_| anyhow!("HTML_WORKER_JOIN_ERROR"))?
            .map_err(|p| anyhow!("HTML_PANIC: {p}"))?;

            // Optional Self-Hosted Headless Browser Sidecar Fallback (ARIX_BROWSER_URL)
            // for JS-only SPAs (< 80 visible words or empty app shell)
            let wc = ext.text.split_whitespace().count();
            if wc < 80 && looks_like_js_spa(&raw_html) {
                if let Ok(browser_url) = std::env::var("ARIX_BROWSER_URL") {
                    if !browser_url.trim().is_empty() {
                        if let Some(rendered_html) =
                            fetch_rendered_spa_via_sidecar(client, browser_url.trim(), &final_url_str)
                                .await
                        {
                            if let Ok(Ok(re_ext)) = tokio::task::spawn_blocking(move || {
                                run_isolated_sync(|| extract_html_3tier(&rendered_html))
                            })
                            .await
                            {
                                if re_ext.text.split_whitespace().count() > wc {
                                    ext = re_ext;
                                    warnings.push("headless_browser_sidecar_rendered".into());
                                }
                            }
                        }
                    }
                }
            }

            if let Some((seed_host, seed_port)) = link_filter {
                let base_u = url::Url::parse(&final_url_str).unwrap_or_else(|_| url::Url::parse(raw_url).unwrap());
                let sh = seed_host.to_string();
                let html_links = raw_html;
                if let Ok(links) = tokio::task::spawn_blocking(move || {
                    extract_same_origin_links_from_html(&html_links, &base_u, &sh, seed_port)
                })
                .await
                {
                    discovered_links = links;
                }
            }
            title = ext.title;
            description = ext.description;
            language = ext.language;
            metadata = ext.metadata;
            method = ext.stats.tier_used.to_string();
            let final_wc = ext.text.split_whitespace().count();
            quality = quality_score_html(final_wc, &ext.stats, ext.text.len());
            warnings.extend(ext.warnings);
            text = ext.text;
        }
        SniffedKind::Ipynb => {
            let ct_clone = ct_header.clone();
            let out = tokio::task::spawn_blocking(move || {
                let decoded = decode_bytes_losslessly(&bytes, &ct_clone);
                extract_ipynb(&decoded)
            })
            .await
            .map_err(|_| anyhow!("IPYNB_JOIN_ERROR"))??;
            title = out.title;
            text = out.text;
            metadata = out.metadata;
            method = out.method;
            quality = out.quality;
        }
        SniffedKind::Csv | SniffedKind::Tsv => {
            let ct_clone = ct_header.clone();
            let delim = if kind == SniffedKind::Tsv { '\t' } else { ',' };
            let out = tokio::task::spawn_blocking(move || {
                let decoded = decode_bytes_losslessly(&bytes, &ct_clone);
                extract_csv_tsv(&decoded, delim)
            })
            .await
            .map_err(|_| anyhow!("CSV_JOIN_ERROR"))?;
            title = out.title;
            text = out.text;
            metadata = out.metadata;
            method = out.method;
            quality = out.quality;
        }
        SniffedKind::Xml => {
            let ct_clone = ct_header.clone();
            let out = tokio::task::spawn_blocking(move || {
                let decoded = decode_bytes_losslessly(&bytes, &ct_clone);
                extract_xml_rss(&decoded)
            })
            .await
            .map_err(|_| anyhow!("XML_JOIN_ERROR"))?;
            title = out.title;
            text = out.text;
            metadata = out.metadata;
            method = out.method;
            quality = out.quality;
        }
        SniffedKind::CodeOrMarkdown => {
            let ct_clone = ct_header.clone();
            let path_clone = outcome.final_url.path().to_string();
            let out = tokio::task::spawn_blocking(move || {
                let decoded = decode_bytes_losslessly(&bytes, &ct_clone);
                extract_raw_code_or_markdown(&decoded, &path_clone)
            })
            .await
            .map_err(|_| anyhow!("CODE_JOIN_ERROR"))?;
            title = out.title;
            text = out.text;
            metadata = out.metadata;
            method = out.method;
            quality = out.quality;
        }
        SniffedKind::Json => {
            let ct_clone = ct_header.clone();
            text = tokio::task::spawn_blocking(move || {
                let decoded = decode_bytes_losslessly(&bytes, &ct_clone);
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&decoded) {
                    serde_json::to_string_pretty(&v).unwrap_or(decoded)
                } else {
                    decoded
                }
            })
            .await
            .map_err(|_| anyhow!("JSON_WORKER_JOIN_ERROR"))?;
            method = "json_native".into();
            quality = 85;
        }
        SniffedKind::PlainOrMarkdown => {
            let ct_clone = ct_header.clone();
            text = tokio::task::spawn_blocking(move || {
                let decoded = decode_bytes_losslessly(&bytes, &ct_clone);
                normalize_document_text(&decoded)
            })
            .await
            .map_err(|_| anyhow!("PLAIN_WORKER_JOIN_ERROR"))?;
            method = "plain_or_markdown".into();
            quality = 82;
        }
        SniffedKind::DisallowedBinary => unreachable!(),
    }
    stages.parse_ms = parse_start.elapsed().as_millis();

    if let Some(limit) = max_text {
        if limit > 0 && text.len() > limit {
            text = truncate_utf8_safely(&text, limit);
            warnings.push(format!("text_truncated_by_caller_max_text_{limit}"));
        }
    }

    let word_count = text.split_whitespace().count();
    let character_count = text.chars().count();
    let citation_spans = compute_citation_spans(&text);

    let (compressed_text, compression) = if compress && !text.is_empty() {
        let comp_start = Instant::now();
        let text_for_comp = text.clone();
        let packed = tokio::task::spawn_blocking(move || {
            let bpe = BpeCounter::cl100k();
            compress_poka_yoke(&text_for_comp, &bpe, COMPRESS_BUDGET_MS)
        })
        .await
        .map_err(|_| anyhow!("COMPRESS_WORKER_JOIN_ERROR"))?;
        stages.compress_ms = comp_start.elapsed().as_millis();
        if let Some(m) = metrics {
            m.record_compress_ms(stages.compress_ms);
        }
        (Some(packed.text), Some(packed.info))
    } else {
        (None, None)
    };

    Ok((ExtractedPage {
        ok: true,
        url: raw_url.to_string(),
        final_url: Some(final_url_str),
        title,
        description,
        language,
        content_type: if ct_header.is_empty() {
            None
        } else {
            Some(ct_header)
        },
        text: Some(text),
        compressed_text,
        compression,
        word_count,
        character_count,
        source_bytes,
        quality,
        method,
        latency_ms: 0,
        stages,
        metadata,
        etag: resp_etag,
        citation_spans,
        page_diff: None,
        warnings,
        error: None,
    }, discovered_links))
}

fn looks_like_js_spa(raw_html: &str) -> bool {
    let mut end = raw_html.len().min(12_000);
    while end > 0 && !raw_html.is_char_boundary(end) {
        end -= 1;
    }
    let lower = raw_html[..end].to_ascii_lowercase();
    lower.contains("id=\"root\"")
        || lower.contains("id=\"app\"")
        || lower.contains("id=\"__next\"")
        || lower.contains("enable javascript")
        || lower.contains("you need to enable javascript")
        || lower.contains("<noscript>")
}

async fn fetch_rendered_spa_via_sidecar(
    _client: &Client,
    sidecar_base: &str,
    target_url: &str,
) -> Option<String> {
    let endpoint = format!("{}/render", sidecar_base.trim_end_matches('/'));
    let parsed_ep = crate::net::validate_sidecar_url(&endpoint).ok()?;
    let resp = crate::net::sidecar_client()
        .post(parsed_ep)
        .timeout(Duration::from_secs(8))
        .header("X-Arix-Memory-Cap-MB", "256")
        .json(&serde_json::json!({
            "url": target_url,
            "timeout_ms": 7500,
            "wait_until": "networkidle"
        }))
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body_bytes = crate::net::read_body_capped(resp, MAX_HTML_BYTES).await.ok()?;
    let body = String::from_utf8_lossy(&body_bytes).into_owned();
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(&body) {
        if let Some(html) = v.get("html").and_then(|h| h.as_str()) {
            return Some(html.to_string());
        }
    }
    Some(body)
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
        method: "failed".into(),
        latency_ms,
        stages: ExtractionStages::default(),
        metadata: StructuredMetadata::default(),
        etag: None,
        citation_spans: Vec::new(),
        page_diff: None,
        warnings: Vec::new(),
        error: Some(Failure {
            code: code.to_string(),
            message: safe_error_message(message),
            retryable,
        }),
    }
}
