pub mod cache;
pub mod compress;
pub mod config;
pub mod cpesc;
pub mod crawl;
pub mod extract;
pub mod index;
pub mod mcp;
pub mod metrics;
pub mod net;
pub mod rank;
pub mod search;
pub mod security;
pub mod supervisor;
pub mod types;
pub mod zfba_lhc;

use std::collections::HashSet;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::Deserialize;
use tokio::task::JoinSet;
use tokio_stream::wrappers::ReceiverStream;
use tower_http::compression::predicate::{DefaultPredicate, NotForContentType, Predicate};
use tower_http::compression::CompressionLayer;
use tower_http::cors::{Any, CorsLayer};
use tower_http::limit::RequestBodyLimitLayer;

use crate::compress::bpe::BpeCounter;
use crate::compress::{compress_poka_yoke, decompress_and_verify};
use crate::config::{
    BATCH_DEADLINE_SECS, COMPRESS_BUDGET_MS, ENGINE_NAME, ENGINE_VERSION, MAX_INPUT_BYTES,
    MAX_QUERY_LEN, MAX_URLS_PER_REQUEST, MAX_URL_LEN,
};
use crate::crawl::{run_site_crawl, run_site_map, submit_async_crawl};
use crate::extract::{extract_one_url_with_options, failed_page};
use crate::mcp::handle_mcp_rpc;
use crate::search::{run_search_and_extract_pipeline, EngineState};
use crate::security::{emit_audit_log, next_request_id as generate_request_id, AuditLogEvent, AuthenticatedTenant};
use crate::types::{
    BatchExtractResponse, CompressRequest, CrawlRequest, CrawlStreamEvent, DecompressRequest,
    ExtractRequest, ExtractedPage, ExtractionOptions, MapRequest, SchedulerTelemetry,
    SearchAndExtractRequest, StreamEvent, ZfbaLhcDecodeRequest, ZfbaLhcEncodeRequest,
};

const EMBEDDED_INDEX_HTML: &str = include_str!("../web/index.html");
const EMBEDDED_DEVELOPERS_HTML: &str = include_str!("../web/developers.html");
const EMBEDDED_OPENAPI_YAML: &str = include_str!("../openapi.yaml");

pub fn build_router(state: Arc<EngineState>) -> Router {
    let secret = std::env::var("ARIX_INTERNAL_PROXY_SECRET")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    build_router_with_proxy_secret(state, secret)
}

pub fn build_router_with_proxy_secret(
    state: Arc<EngineState>,
    proxy_secret: Option<String>,
) -> Router {
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods(Any)
        .allow_headers(Any);

    let compression_predicate = DefaultPredicate::new()
        .and(NotForContentType::new("application/x-ndjson"))
        .and(NotForContentType::new("text/event-stream"));

    let secret_arc: Arc<Option<String>> = Arc::new(
        proxy_secret
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
    );

    let protected = Router::new()
        .route("/v1/search-and-extract", post(search_and_extract_handler))
        .route("/v1/extract", post(extract_handler))
        .route("/api/crawler", post(extract_handler))
        .route("/v1/map", post(map_handler))
        .route("/v1/crawl", post(crawl_handler))
        .route("/v1/crawl/:job_id", get(crawl_job_get_handler))
        .route("/v1/crawl/:job_id", delete(crawl_job_delete_handler))
        .route("/v1/compress", post(compress_handler))
        .route("/v1/decompress", post(decompress_handler))
        .route("/v1/zfba-lhc/encode", post(zfba_lhc_encode_handler))
        .route("/v1/zfba-lhc/decode", post(zfba_lhc_decode_handler))
        .route("/v1/auth/signup", post(auth_signup_handler))
        .route("/v1/auth/signin", post(auth_signin_handler))
        .route("/v1/auth/login", post(auth_signin_handler))
        .route("/v1/auth/signout", post(auth_signout_handler))
        .route("/v1/auth/keys/create", post(auth_keys_create_handler))
        .route("/v1/auth/keys/rotate", post(auth_keys_rotate_handler))
        .route("/v1/auth/keys/revoke", post(auth_keys_revoke_handler))
        .route("/v1/usage", get(usage_handler))
        .route("/v1/openapi.json", get(openapi_json_handler))
        .route("/v1/openapi.yaml", get(openapi_yaml_handler))
        .route("/mcp/sse", get(mcp_sse_handler))
        .route("/mcp/messages", post(mcp_messages_handler))
        .route_layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            request_id_and_audit_middleware,
        ))
        .route_layer(middleware::from_fn_with_state(
            secret_arc,
            proxy_secret_middleware,
        ));

    Router::new()
        .route("/", get(serve_index))
        .route("/developers", get(serve_developers))
        .route("/dev", get(serve_developers))
        .route("/dashboard", get(serve_developers))
        .route("/health", get(health_handler))
        .route("/metrics", get(metrics_handler))
        .merge(protected)
        .fallback(json_not_found_handler)
        .layer(RequestBodyLimitLayer::new(MAX_INPUT_BYTES))
        .layer(CompressionLayer::new().compress_when(compression_predicate))
        .layer(cors)
        .with_state(state)
}

async fn proxy_secret_middleware(
    State(expected_opt): State<Arc<Option<String>>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    if let Some(expected) = expected_opt.as_deref() {
        let provided = req
            .headers()
            .get("x-arix-internal-secret")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .unwrap_or("");
        if blake3::hash(expected.as_bytes()) != blake3::hash(provided.as_bytes()) {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({
                    "ok": false,
                    "error": {
                        "code": "INVALID_API_KEY",
                        "message": "Direct backend access blocked. Route requests through the Vercel edge gateway."
                    }
                })),
            )
                .into_response();
        }
    }
    next.run(req).await
}

/// Pillar 8: Request-ID propagation, optional per-key rate limiting, and structured JSON audit logging.
#[derive(Debug, Clone, Copy)]
struct RequestUsageMeta {
    urls_count: usize,
    tokens_saved: usize,
    cost: i64,
    ai_minimal: bool,
}

async fn request_id_and_audit_middleware(
    State(state): State<Arc<EngineState>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let started = Instant::now();
    let method = req.method().as_str().to_string();
    let path = req.uri().path().to_string();

    let req_id = req
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 64 && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'))
        .map(str::to_string)
        .unwrap_or_else(generate_request_id);

    // Check API key if provided (or if ARIX_REQUIRE_API_KEY=true on /v1/ data endpoints)
    let raw_key = extract_bearer_or_api_key(req.headers());
    let is_data_endpoint = (path.starts_with("/v1/")
        && !path.starts_with("/v1/auth/")
        && path != "/v1/usage"
        && path != "/v1/openapi.json"
        && path != "/v1/openapi.yaml")
        || path == "/api/crawler"
        || path.starts_with("/mcp/");
    let require_key = std::env::var("ARIX_REQUIRE_API_KEY")
        .map(|v| v.eq_ignore_ascii_case("true") || v == "1")
        .unwrap_or(false);

    let mut req = req;
    let mut auth_ctx: Option<AuthenticatedTenant> = None;
    let mut quota_remaining: Option<(i64, i64)> = None;
    if is_data_endpoint {
        if let Some(ref key_str) = raw_key {
            if key_str.starts_with("arix_live_") {
                match state.auth_store.authenticate_api_key(key_str) {
                    Ok(k) => {
                        match state.auth_store.check_quota(&k, 1) {
                            Ok((rem_day, rem_month)) => {
                                quota_remaining = Some((rem_day, rem_month));
                                req.extensions_mut().insert(k.clone());
                                auth_ctx = Some(k);
                            }
                            Err((_, code, _)) => {
                                state.metrics.rate_limit_blocks.fetch_add(1, Ordering::Relaxed);
                                let mut resp = (
                                    StatusCode::TOO_MANY_REQUESTS,
                                    Json(serde_json::json!({
                                        "ok": false,
                                        "request_id": req_id,
                                        "error": {
                                            "code": "RATE_LIMITED",
                                            "message": format!("Quota or rate limit exceeded ({code})")
                                        }
                                    })),
                                )
                                    .into_response();
                                if let Ok(hv) = HeaderValue::from_str(&req_id) {
                                    resp.headers_mut().insert("x-request-id", hv);
                                }
                                resp.headers_mut()
                                    .insert(header::RETRY_AFTER, HeaderValue::from_static("5"));
                                return resp;
                            }
                        }
                    }
                    Err(_) if require_key => {
                        return (
                            StatusCode::UNAUTHORIZED,
                            Json(serde_json::json!({
                                "ok": false,
                                "request_id": req_id,
                                "error": {
                                    "code": "INVALID_API_KEY",
                                    "message": "Invalid or revoked Arix API key"
                                }
                            })),
                        )
                            .into_response();
                    }
                    Err(_) => {}
                }
            } else if require_key {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(serde_json::json!({
                        "ok": false,
                        "request_id": req_id,
                        "error": {
                            "code": "INVALID_API_KEY",
                            "message": "Invalid API key format; expected arix_live_..."
                        }
                    })),
                )
                    .into_response();
            }
        } else if require_key {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({
                    "ok": false,
                    "request_id": req_id,
                    "error": {
                        "code": "INVALID_API_KEY",
                        "message": "Authorization: Bearer arix_live_... header required"
                    }
                })),
            )
                .into_response();
        }
    }

    let mut resp = next.run(req).await;
    let latency_ms = started.elapsed().as_millis();
    let status = resp.status().as_u16();

    if let Ok(hv) = HeaderValue::from_str(&req_id) {
        resp.headers_mut().insert("x-request-id", hv);
    }
    if let Some((rem_day, rem_month)) = quota_remaining {
        let lim_day = state.auth_store.daily_limit();
        let lim_month = state.auth_store.monthly_limit();
        for (name, val) in [
            ("x-ratelimit-limit-day", lim_day.to_string()),
            ("x-ratelimit-remaining-day", rem_day.to_string()),
            ("x-ratelimit-limit-month", lim_month.to_string()),
            ("x-ratelimit-remaining-month", rem_month.to_string()),
        ] {
            if let Ok(hv) = HeaderValue::from_str(&val) {
                resp.headers_mut().insert(name, hv);
            }
        }
    }

    let usage_meta = resp.extensions().get::<RequestUsageMeta>().copied();
    let is_ai_minimal = usage_meta.map(|m| m.ai_minimal).unwrap_or(auth_ctx.is_some());
    let recorded_cost = usage_meta.map(|m| m.cost).unwrap_or(1);
    let recorded_urls = usage_meta.map(|m| m.urls_count).unwrap_or(0);
    let recorded_tokens_saved = usage_meta.map(|m| m.tokens_saved).unwrap_or(0);
    if let Some(ref k) = auth_ctx {
        state.auth_store.record_usage(
            k,
            &path,
            status,
            recorded_cost,
            latency_ms as u64,
            recorded_urls,
            recorded_tokens_saved,
            is_ai_minimal,
        );
    }

    emit_audit_log(&AuditLogEvent {
        ts: chrono::Utc::now().to_rfc3339(),
        request_id: req_id.clone(),
        key_hash: auth_ctx.as_ref().map(|k| k.key_hash.clone()).unwrap_or_default(),
        endpoint: format!("{method} {path}"),
        status,
        urls_count: recorded_urls,
        bytes: 0,
        tokens_saved: recorded_tokens_saved,
        duration_ms: latency_ms as u64,
        ai_minimal: is_ai_minimal,
    });

    resp
}

fn extract_bearer_or_api_key(headers: &HeaderMap) -> Option<String> {
    if let Some(auth) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        if let Some(tok) = auth.trim().strip_prefix("Bearer ").or_else(|| auth.trim().strip_prefix("bearer ")) {
            let t = tok.trim();
            if !t.is_empty() {
                return Some(t.to_string());
            }
        }
    }
    if let Some(k) = headers.get("x-api-key").and_then(|v| v.to_str().ok()) {
        let t = k.trim();
        if !t.is_empty() {
            return Some(t.to_string());
        }
    }
    None
}

fn extract_session_cookie(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        if let Some((k, v)) = part.trim().split_once('=') {
            if k.trim() == "arix_session" {
                let val = v.trim();
                if !val.is_empty() {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

async fn serve_index() -> Html<&'static str> {
    Html(EMBEDDED_INDEX_HTML)
}

async fn serve_developers() -> Html<&'static str> {
    Html(EMBEDDED_DEVELOPERS_HTML)
}

async fn openapi_yaml_handler() -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/yaml; charset=utf-8")
        .body(Body::from(EMBEDDED_OPENAPI_YAML))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn openapi_json_handler() -> impl IntoResponse {
    Json(serde_json::json!({
        "openapi": "3.1.0",
        "info": {
            "title": "Arix Enterprise Search, Extraction & Crawl API",
            "version": ENGINE_VERSION,
            "description": "Zero-AI Rust search, extraction, JS/SPA sidecar rendering, persistent async crawl, structured schema extraction, and DB-TLGC v2 / ZFBA-LHC compression API."
        },
        "paths": {
            "/v1/search-and-extract": { "post": { "summary": "Search web and extract compressed content" } },
            "/v1/extract": { "post": { "summary": "Extract URLs with optional CSS/Auto/LLM structured schema & PII redaction" } },
            "/v1/map": { "post": { "summary": "Fast site URL discovery via robots.txt, recursive sitemaps, and optional shallow BFS" } },
            "/v1/crawl": { "post": { "summary": "Sync, NDJSON streaming, or async (202 Accepted) persistent site crawl with webhooks" } },
            "/v1/crawl/{job_id}": {
                "get": { "summary": "Inspect async crawl job status, delta counts, and extracted pages" },
                "delete": { "summary": "Cooperatively cancel a running async crawl job" }
            },
            "/v1/compress": { "post": { "summary": "DB-TLGC v2 lossless compression" } },
            "/v1/decompress": { "post": { "summary": "DB-TLGC v2 decompression and BLAKE3 verification" } },
            "/v1/zfba-lhc/encode": { "post": { "summary": "Algorithm 7 ZFBA-LHC encoding" } },
            "/v1/zfba-lhc/decode": { "post": { "summary": "Algorithm 7 ZFBA-LHC decoding" } },
            "/v1/auth/signup": { "post": { "summary": "Create developer account and issue initial API key" } },
            "/v1/auth/signin": { "post": { "summary": "Sign in to developer analytics portal" } },
            "/v1/auth/signout": { "post": { "summary": "Sign out and clear session cookie" } },
            "/v1/auth/keys/create": { "post": { "summary": "Create an active API key (max 2 active)" } },
            "/v1/auth/keys/rotate": { "post": { "summary": "Rotate an API key" } },
            "/v1/auth/keys/revoke": { "post": { "summary": "Revoke an API key" } },
            "/v1/usage": { "get": { "summary": "Retrieve developer quota, 14-day chart, and recent API logs" } },
            "/v1/openapi.json": { "get": { "summary": "OpenAPI 3.1 JSON specification" } },
            "/health": { "get": { "summary": "Health and supervisor telemetry" } },
            "/metrics": { "get": { "summary": "Prometheus metrics" } },
            "/mcp/sse": { "get": { "summary": "MCP Server-Sent Events endpoint" } },
            "/mcp/messages": { "post": { "summary": "MCP JSON-RPC message endpoint" } }
        },
        "components": {
            "schemas": {
                "ErrorCode": {
                    "type": "string",
                    "enum": ["RATE_LIMITED", "SSRF_BLOCKED", "ROBOTS_DISALLOWED", "CHALLENGE_FAILED", "TIMEOUT", "INVALID_API_KEY", "BAD_REQUEST", "NOT_FOUND"]
                }
            }
        }
    }))
}

fn wants_ai_minimal(
    headers: &HeaderMap,
    ai_minimal: bool,
    format: Option<&str>,
    verbose: bool,
) -> bool {
    if verbose {
        return false;
    }
    if let Some(f) = format.map(str::trim) {
        if f.eq_ignore_ascii_case("full") {
            return false;
        }
        if f.eq_ignore_ascii_case("ai") || f.eq_ignore_ascii_case("minimal") {
            return true;
        }
    }
    if ai_minimal {
        return true;
    }
    if let Some(m) = headers
        .get("x-arix-mode")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
    {
        if m.eq_ignore_ascii_case("full") || m.eq_ignore_ascii_case("verbose") {
            return false;
        }
        if m.eq_ignore_ascii_case("ai")
            || m.eq_ignore_ascii_case("minimal")
            || m.eq_ignore_ascii_case("ai_minimal")
        {
            return true;
        }
    }
    // Strict AI-Minimal default for API-key callers unless verbose/debug/format=full requested
    if let Some(k) = extract_bearer_or_api_key(headers) {
        if k.starts_with("arix_live_") {
            return true;
        }
    }
    false
}

async fn health_handler(State(state): State<Arc<EngineState>>) -> impl IntoResponse {
    let (dc_proxies, res_proxies) = crate::net::global_proxy_pool().counts();
    Json(serde_json::json!({
        "ok": true,
        "engine": ENGINE_NAME,
        "version": ENGINE_VERSION,
        "ai_dependencies": 0,
        "max_urls_per_request": MAX_URLS_PER_REQUEST,
        "max_crawl_pages": crate::config::effective_max_crawl_pages(),
        "aimd_permits": state.supervisor.aimd.current_ceiling(),
        "in_flight": state.supervisor.aimd.in_flight(),
        "search_cache_entries": state.search_cache.len(),
        "page_cache_entries": state.page_cache.len(),
        "local_index_docs": state.local_index.doc_count(),
        "proxy_pool": { "datacenter": dc_proxies, "residential": res_proxies },
        "browser_sidecar_configured": std::env::var("ARIX_BROWSER_URL").map(|v| !v.trim().is_empty()).unwrap_or(false),
        "rerank_feature_enabled": cfg!(feature = "rerank"),
        "rerank_backend": crate::rank::rerank::rerank_backend_status(),
        "tls_impersonation": crate::net::tls_impersonation_backend(),
        "circuit_breakers": state.supervisor.circuit_breakers.snapshot(),
        "provider_ewma_ms": state.supervisor.hedge_tracker.ewma_snapshot(),
    }))
}

async fn metrics_handler(State(state): State<Arc<EngineState>>) -> Response {
    let body = state.metrics.render_prometheus(
        state.supervisor.aimd.current_ceiling(),
        state.supervisor.aimd.in_flight(),
        state.local_index.doc_count(),
    );
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")
        .body(Body::from(body))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn mcp_sse_handler() -> Response {
    let body = "event: endpoint\ndata: /mcp/messages\n\n";
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/event-stream; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from(body))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn mcp_messages_handler(
    State(state): State<Arc<EngineState>>,
    Json(payload): Json<serde_json::Value>,
) -> Response {
    match handle_mcp_rpc(&state, payload).await {
        Some(reply) => (StatusCode::OK, Json(reply)).into_response(),
        None => StatusCode::ACCEPTED.into_response(),
    }
}

async fn map_handler(
    State(state): State<Arc<EngineState>>,
    Json(req): Json<MapRequest>,
) -> Response {
    state.metrics.total_requests.fetch_add(1, Ordering::Relaxed);
    if req.url.trim().is_empty() || req.url.len() > MAX_URL_LEN {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error": { "code": "BAD_REQUEST", "message": "Provide a valid HTTP(S) URL" }
            })),
        )
            .into_response();
    }
    match run_site_map(&state, &req).await {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(msg) => {
            let code = if msg.starts_with("SSRF_BLOCKED") {
                "SSRF_BLOCKED"
            } else {
                "BAD_REQUEST"
            };
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "ok": false,
                    "error": { "code": code, "message": msg }
                })),
            )
                .into_response()
        }
    }
}

async fn search_and_extract_handler(
    State(state): State<Arc<EngineState>>,
    headers: HeaderMap,
    Json(mut req): Json<SearchAndExtractRequest>,
) -> Response {
    let ai_min = wants_ai_minimal(
        &headers,
        req.ai_minimal,
        req.format.as_deref(),
        req.verbose || req.debug,
    );
    if ai_min {
        req.compress = true;
    }
    let q = req.query.trim();
    if q.len() < 2 || q.len() > MAX_QUERY_LEN {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error": {
                    "code": "BAD_REQUEST",
                    "message": format!("Query must be between 2 and {MAX_QUERY_LEN} characters")
                }
            })),
        )
            .into_response();
    }

    let wants_ndjson = req.stream
        || headers
            .get(header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|a| a.contains("application/x-ndjson"));

    if wants_ndjson {
        let (ev_tx, mut ev_rx) = tokio::sync::mpsc::channel::<StreamEvent>(64);
        let (tx, rx) = tokio::sync::mpsc::channel::<Result<String, std::io::Error>>(64);
        let state_c = Arc::clone(&state);

        tokio::spawn(async move {
            let handle = tokio::spawn(async move {
                run_search_and_extract_pipeline(&state_c, &req, Some(ev_tx)).await
            });

            loop {
                tokio::select! {
                    biased;
                    _ = tx.closed() => {
                        handle.abort();
                        return;
                    }
                    maybe_ev = ev_rx.recv() => {
                        match maybe_ev {
                            Some(ev) => {
                                if let Ok(mut line) = serde_json::to_string(&ev) {
                                    line.push('\n');
                                    if tx.send(Ok(line)).await.is_err() {
                                        handle.abort();
                                        return;
                                    }
                                }
                            }
                            None => break,
                        }
                    }
                }
            }

            if let Err(join_err) = handle.await {
                let message = if join_err.is_panic() {
                    "Search worker encountered an unexpected error".to_string()
                } else {
                    "Search request cancelled".to_string()
                };
                if let Ok(mut line) = serde_json::to_string(&StreamEvent::Error {
                    code: "PIPELINE_PANIC".into(),
                    message,
                }) {
                    line.push('\n');
                    let _ = tx.send(Ok(line)).await;
                }
            }
        });

        let body = Body::from_stream(ReceiverStream::new(rx));
        return Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/x-ndjson; charset=utf-8")
            .header(header::CACHE_CONTROL, "no-store")
            .body(body)
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
    }

    let response = run_search_and_extract_pipeline(&state, &req, None).await;
    let tokens_saved: usize = response
        .batch_compression
        .as_ref()
        .map(|b| b.raw_tokens.saturating_sub(b.compressed_tokens))
        .unwrap_or_else(|| {
            response
                .results
                .iter()
                .filter_map(|r| r.compression.as_ref())
                .map(|c| c.raw_tokens.saturating_sub(c.compressed_tokens))
                .sum()
        });
    let usage_meta = RequestUsageMeta {
        urls_count: response.results.len(),
        tokens_saved,
        cost: if req.deep { 3 } else { 1 },
        ai_minimal: ai_min,
    };
    let mut http_resp = if ai_min {
        let lean: Vec<serde_json::Value> = response
            .results
            .into_iter()
            .filter_map(|r| {
                let content = r.compressed_text.or(r.text)?;
                if content.is_empty() {
                    return None;
                }
                Some(serde_json::json!({ "url": r.final_url, "content": content }))
            })
            .collect();
        (StatusCode::OK, Json(lean)).into_response()
    } else {
        (StatusCode::OK, Json(response)).into_response()
    };
    http_resp.extensions_mut().insert(usage_meta);
    http_resp
}

async fn crawl_handler(
    State(state): State<Arc<EngineState>>,
    headers: HeaderMap,
    tenant_ext: Option<axum::Extension<AuthenticatedTenant>>,
    Json(mut req): Json<CrawlRequest>,
) -> Response {
    state.metrics.total_requests.fetch_add(1, Ordering::Relaxed);
    if req.url.trim().is_empty() || req.url.len() > MAX_URL_LEN {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error": {"code": "BAD_REQUEST", "message": "Provide a valid starting HTTP(S) URL"}
            })),
        )
            .into_response();
    }

    // Pillar 4: Async persistent crawl job -> 202 Accepted (with per-tenant & global concurrency caps)
    if req.async_mode {
        let owner_hash = tenant_ext
            .as_ref()
            .map(|axum::Extension(t)| t.key_hash.clone())
            .unwrap_or_default();
        if state.crawl_jobs.count_active_jobs(None) >= 20
            || (!owner_hash.is_empty() && state.crawl_jobs.count_active_jobs(Some(&owner_hash)) >= 5)
        {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                Json(serde_json::json!({
                    "ok": false,
                    "error": { "code": "RATE_LIMITED", "message": "Too many concurrent async crawl jobs" }
                })),
            )
                .into_response();
        }
        return match submit_async_crawl(&state, &req).await {
            Ok(accepted) => {
                if !owner_hash.is_empty() {
                    state.crawl_jobs.set_job_owner(&accepted.job_id, &owner_hash);
                }
                (StatusCode::ACCEPTED, Json(accepted)).into_response()
            }
            Err(msg) => {
                let code = if msg.starts_with("SSRF_BLOCKED") {
                    "SSRF_BLOCKED"
                } else {
                    "BAD_REQUEST"
                };
                (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "ok": false,
                        "error": { "code": code, "message": msg }
                    })),
                )
                    .into_response()
            }
        };
    }

    let ai_min = wants_ai_minimal(
        &headers,
        req.ai_minimal,
        req.format.as_deref(),
        req.verbose || req.debug,
    );
    if ai_min {
        req.compress = true;
    }

    let wants_ndjson = req.stream
        || headers
            .get(header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|a| a.contains("application/x-ndjson"));

    if wants_ndjson {
        let (ev_tx, mut ev_rx) = tokio::sync::mpsc::channel::<CrawlStreamEvent>(64);
        let (tx, rx) = tokio::sync::mpsc::channel::<Result<String, std::io::Error>>(64);
        let state_c = Arc::clone(&state);

        tokio::spawn(async move {
            let handle =
                tokio::spawn(async move { run_site_crawl(&state_c, &req, Some(ev_tx)).await });

            loop {
                tokio::select! {
                    biased;
                    _ = tx.closed() => {
                        handle.abort();
                        return;
                    }
                    maybe_ev = ev_rx.recv() => {
                        match maybe_ev {
                            Some(ev) => {
                                if let Ok(mut line) = serde_json::to_string(&ev) {
                                    line.push('\n');
                                    if tx.send(Ok(line)).await.is_err() {
                                        handle.abort();
                                        return;
                                    }
                                }
                            }
                            None => break,
                        }
                    }
                }
            }

            match handle.await {
                Ok(Err(msg)) => {
                    if let Ok(mut line) = serde_json::to_string(&CrawlStreamEvent::Error {
                        code: "CRAWL_FAILED".into(),
                        message: msg,
                    }) {
                        line.push('\n');
                        let _ = tx.send(Ok(line)).await;
                    }
                }
                Err(_) => {
                    if let Ok(mut line) = serde_json::to_string(&CrawlStreamEvent::Error {
                        code: "CRAWL_ABORTED".into(),
                        message: "Site crawl worker aborted".into(),
                    }) {
                        line.push('\n');
                        let _ = tx.send(Ok(line)).await;
                    }
                }
                Ok(Ok(_)) => {}
            }
        });

        let body = Body::from_stream(ReceiverStream::new(rx));
        return Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/x-ndjson; charset=utf-8")
            .header(header::CACHE_CONTROL, "no-store")
            .body(body)
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
    }

    match run_site_crawl(&state, &req, None).await {
        Ok(resp) => {
            let tokens_saved: usize = resp
                .pages
                .iter()
                .filter_map(|p| p.page.compression.as_ref())
                .map(|c| c.raw_tokens.saturating_sub(c.compressed_tokens))
                .sum();
            let usage_meta = RequestUsageMeta {
                urls_count: resp.pages.len(),
                tokens_saved,
                cost: 1,
                ai_minimal: ai_min,
            };
            let mut http_resp = if ai_min {
                let lean: Vec<serde_json::Value> = resp
                    .pages
                    .into_iter()
                    .filter(|p| p.page.ok)
                    .filter_map(|p| {
                        let content = p.page.compressed_text.or(p.page.text)?;
                        if content.is_empty() {
                            return None;
                        }
                        Some(serde_json::json!({
                            "url": p.page.final_url.unwrap_or(p.page.url),
                            "content": content
                        }))
                    })
                    .collect();
                (StatusCode::OK, Json(lean)).into_response()
            } else {
                (StatusCode::OK, Json(resp)).into_response()
            };
            http_resp.extensions_mut().insert(usage_meta);
            http_resp
        }
        Err(msg) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error": {"code": "CRAWL_FAILED", "message": msg}
            })),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct CrawlJobQuery {
    #[serde(default)]
    include_pages: Option<bool>,
}

async fn crawl_job_get_handler(
    State(state): State<Arc<EngineState>>,
    Path(job_id): Path<String>,
    Query(q): Query<CrawlJobQuery>,
    tenant_ext: Option<axum::Extension<AuthenticatedTenant>>,
) -> Response {
    let caller_hash = tenant_ext
        .as_ref()
        .map(|axum::Extension(t)| t.key_hash.as_str())
        .unwrap_or("");
    if !state.crawl_jobs.check_job_owner(&job_id, caller_hash) {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "ok": false,
                "error": { "code": "NOT_FOUND", "message": "Crawl job not found" }
            })),
        )
            .into_response();
    }
    let include_pages = q.include_pages.unwrap_or(true);
    match state.crawl_jobs.get_job_status(&job_id, include_pages) {
        Some(st) => (StatusCode::OK, Json(st)).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "ok": false,
                "error": { "code": "NOT_FOUND", "message": "Crawl job not found" }
            })),
        )
            .into_response(),
    }
}

async fn crawl_job_delete_handler(
    State(state): State<Arc<EngineState>>,
    Path(job_id): Path<String>,
    tenant_ext: Option<axum::Extension<AuthenticatedTenant>>,
) -> Response {
    let caller_hash = tenant_ext
        .as_ref()
        .map(|axum::Extension(t)| t.key_hash.as_str())
        .unwrap_or("");
    if !state.crawl_jobs.check_job_owner(&job_id, caller_hash) {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "ok": false,
                "error": { "code": "NOT_FOUND", "message": "Crawl job not found" }
            })),
        )
            .into_response();
    }
    if state.crawl_jobs.cancel_job(&job_id) {
        (
            StatusCode::OK,
            Json(serde_json::json!({ "ok": true, "job_id": job_id, "status": "cancelled" })),
        )
            .into_response()
    } else if state.crawl_jobs.get_job_status(&job_id, false).is_some() {
        (
            StatusCode::OK,
            Json(serde_json::json!({ "ok": true, "job_id": job_id, "status": "already_finished" })),
        )
            .into_response()
    } else {
        (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "ok": false,
                "error": { "code": "NOT_FOUND", "message": "Crawl job not found" }
            })),
        )
            .into_response()
    }
}

async fn extract_handler(
    State(state): State<Arc<EngineState>>,
    headers: HeaderMap,
    Json(mut input): Json<ExtractRequest>,
) -> Response {
    let ai_min = wants_ai_minimal(
        &headers,
        input.ai_minimal,
        input.format.as_deref(),
        input.verbose || input.debug || input.extract_mode != crate::types::ExtractMode::Markdown,
    );
    if ai_min {
        input.compress = true;
    }
    state.metrics.total_requests.fetch_add(1, Ordering::Relaxed);
    let started = Instant::now();
    let mut raw_urls = Vec::new();
    if let Some(list) = input.urls {
        for entry in list {
            let t = entry.trim();
            if !t.is_empty() {
                raw_urls.push(t.to_string());
            }
        }
    }
    if let Some(single) = input.url {
        for token in single.split_whitespace() {
            let t = token.trim();
            if !t.is_empty() {
                raw_urls.push(t.to_string());
            }
        }
    }

    let mut seen = HashSet::new();
    let mut normalized = Vec::with_capacity(raw_urls.len().min(MAX_URLS_PER_REQUEST));
    for raw in raw_urls {
        let u = raw.trim().to_string();
        if u.is_empty() || u.len() > MAX_URL_LEN {
            continue;
        }
        if seen.insert(u.clone()) {
            normalized.push(u);
        }
    }

    if normalized.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error": {"code": "BAD_REQUEST", "message": "Provide at least one HTTP(S) URL"}
            })),
        )
            .into_response();
    }

    if normalized.len() > MAX_URLS_PER_REQUEST {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(serde_json::json!({
                "ok": false,
                "error": {
                    "code": "BAD_REQUEST",
                    "message": format!("Maximum {MAX_URLS_PER_REQUEST} URLs per request")
                }
            })),
        )
            .into_response();
    }

    let ext_opts = Arc::new(ExtractionOptions {
        extract_mode: input.extract_mode,
        fields: input.fields,
        schema: input.schema,
        render_options: input.render_options,
        redact_pii: input.redact_pii,
        domain_allowlist: input.domain_allowlist,
        domain_denylist: input.domain_denylist,
        session_id: input.session_id,
        if_modified_since: None,
        if_none_match: None,
    });

    let requested = normalized.len();
    let fallback_urls = normalized.clone();
    let mut join_set: JoinSet<(usize, ExtractedPage)> = JoinSet::new();
    for (idx, u) in normalized.into_iter().enumerate() {
        let state_c = Arc::clone(&state);
        let opts_c = Arc::clone(&ext_opts);
        let max_text = input.max_text;
        let compress = input.compress;
        join_set.spawn(async move {
            let _permit = state_c.supervisor.aimd.acquire().await;
            let page = extract_one_url_with_options(
                &state_c.client,
                &state_c.supervisor,
                &state_c.page_cache,
                Some(&state_c.local_index),
                Some(&state_c.host_policy),
                Some(&state_c.metrics),
                &u,
                max_text,
                compress,
                state_c.allow_loopback_for_test,
                &opts_c,
            )
            .await;
            (idx, page)
        });
    }

    let mut ordered: Vec<Option<ExtractedPage>> = vec![None; requested];
    let batch_deadline = tokio::time::Instant::now() + Duration::from_secs(BATCH_DEADLINE_SECS);
    loop {
        match tokio::time::timeout_at(batch_deadline, join_set.join_next()).await {
            Ok(Some(Ok((idx, page)))) => {
                if idx < ordered.len() {
                    ordered[idx] = Some(page);
                }
            }
            Ok(Some(Err(_))) => {}
            Ok(None) => break,
            Err(_) => {
                join_set.abort_all();
                break;
            }
        }
    }

    let results: Vec<ExtractedPage> = ordered
        .into_iter()
        .enumerate()
        .map(|(idx, slot)| {
            slot.unwrap_or_else(|| {
                failed_page(
                    fallback_urls[idx].clone(),
                    "TIMEOUT",
                    "Batch 45s deadline exceeded or worker aborted",
                    true,
                    started.elapsed().as_millis(),
                )
            })
        })
        .collect();

    let succeeded = results.iter().filter(|r| r.ok).count();
    let failed = results.len().saturating_sub(succeeded);
    if failed == 0 && succeeded > 0 {
        state.supervisor.aimd.record_clean_batch();
    } else if failed > succeeded {
        state.supervisor.aimd.record_congestion_spike();
    }

    let ex_tokens_saved: usize = results
        .iter()
        .filter_map(|r| r.compression.as_ref())
        .map(|c| c.raw_tokens.saturating_sub(c.compressed_tokens))
        .sum();
    let ex_usage_meta = RequestUsageMeta {
        urls_count: results.len(),
        tokens_saved: ex_tokens_saved,
        cost: 1,
        ai_minimal: ai_min,
    };

    if ai_min {
        let lean: Vec<serde_json::Value> = results
            .into_iter()
            .filter(|r| r.ok)
            .filter_map(|r| {
                let content = r.compressed_text.or(r.text)?;
                if content.is_empty() {
                    return None;
                }
                Some(serde_json::json!({ "url": r.final_url.unwrap_or(r.url), "content": content }))
            })
            .collect();
        let mut r = (StatusCode::OK, Json(lean)).into_response();
        r.extensions_mut().insert(ex_usage_meta);
        return r;
    }

    let resp = (
        StatusCode::OK,
        Json(BatchExtractResponse {
            ok: failed == 0,
            engine: format!("{ENGINE_NAME} v{ENGINE_VERSION} (Zero-AI)"),
            count: results.len(),
            succeeded,
            failed,
            latency_ms: started.elapsed().as_millis(),
            scheduler: SchedulerTelemetry {
                requested,
                max_urls_per_request: MAX_URLS_PER_REQUEST,
                aimd_permits: state.supervisor.aimd.current_ceiling(),
                strategy: "DF-SHS AIMD JoinSet with per-page panic & timeout isolation".into(),
            },
            results,
        }),
    )
        .into_response();
    let mut r = resp;
    r.extensions_mut().insert(ex_usage_meta);
    r
}

// =============================================================================
// Developer Portal Auth & Analytics Endpoints (Rust Single Source of Truth)
// =============================================================================

#[derive(Debug, Deserialize)]
struct AuthCreds {
    email: String,
    password: String,
}

#[derive(Debug, Deserialize)]
struct KeyPrefixBody {
    #[serde(alias = "key_prefix")]
    prefix: String,
}

#[derive(Debug, Deserialize, Default)]
struct RotateKeyBody {
    #[serde(default, alias = "key_prefix")]
    prefix: Option<String>,
}

fn build_session_cookie_header(token: &str, clear: bool) -> HeaderValue {
    let val = if clear {
        "arix_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0".to_string()
    } else {
        format!("arix_session={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=604800")
    };
    HeaderValue::from_str(&val).unwrap_or_else(|_| HeaderValue::from_static("arix_session=; Path=/; Max-Age=0"))
}

async fn auth_signup_handler(
    State(state): State<Arc<EngineState>>,
    Json(body): Json<AuthCreds>,
) -> Response {
    let norm_email = body.email.trim().to_ascii_lowercase();
    match state.auth_store.signup(&body.email, &body.password) {
        Ok((raw_key, session_tok, prefix)) => {
            let mut resp = (
                StatusCode::OK,
                Json(serde_json::json!({
                    "ok": true,
                    "email": norm_email,
                    "user": { "email": norm_email, "plan": "free" },
                    "api_key": raw_key,
                    "prefix": prefix,
                    "session_token": session_tok,
                })),
            )
                .into_response();
            resp.headers_mut()
                .insert(header::SET_COOKIE, build_session_cookie_header(&session_tok, false));
            resp
        }
        Err((st, code, msg)) => (
            StatusCode::from_u16(st).unwrap_or(StatusCode::BAD_REQUEST),
            Json(serde_json::json!({
                "ok": false,
                "error": { "code": code, "message": msg }
            })),
        )
            .into_response(),
    }
}

async fn auth_signin_handler(
    State(state): State<Arc<EngineState>>,
    Json(body): Json<AuthCreds>,
) -> Response {
    match state.auth_store.signin(&body.email, &body.password) {
        Ok((session_tok, norm_email)) => {
            let mut resp = (
                StatusCode::OK,
                Json(serde_json::json!({
                    "ok": true,
                    "email": norm_email,
                    "user": { "email": norm_email, "plan": "free" },
                    "session_token": session_tok,
                })),
            )
                .into_response();
            resp.headers_mut()
                .insert(header::SET_COOKIE, build_session_cookie_header(&session_tok, false));
            resp
        }
        Err((st, code, msg)) => (
            StatusCode::from_u16(st).unwrap_or(StatusCode::UNAUTHORIZED),
            Json(serde_json::json!({
                "ok": false,
                "error": { "code": code, "message": msg }
            })),
        )
            .into_response(),
    }
}

async fn auth_signout_handler(
    State(state): State<Arc<EngineState>>,
    headers: HeaderMap,
) -> Response {
    if let Some(tok) = extract_session_cookie(&headers).or_else(|| extract_bearer_or_api_key(&headers)) {
        state.auth_store.signout(&tok);
    }
    let mut resp = (StatusCode::OK, Json(serde_json::json!({ "ok": true }))).into_response();
    resp.headers_mut()
        .insert(header::SET_COOKIE, build_session_cookie_header("", true));
    resp
}

fn resolve_portal_session_user(state: &EngineState, headers: &HeaderMap) -> Option<String> {
    if let Some(tok) = extract_session_cookie(headers) {
        if let Some((uid, _)) = state.auth_store.verify_session(&tok) {
            return Some(uid);
        }
    }
    if let Some(key) = extract_bearer_or_api_key(headers) {
        if let Some((uid, _)) = state.auth_store.verify_session(&key) {
            return Some(uid);
        }
    }
    None
}

fn resolve_portal_user(state: &EngineState, headers: &HeaderMap) -> Option<String> {
    if let Some(uid) = resolve_portal_session_user(state, headers) {
        return Some(uid);
    }
    if let Some(key) = extract_bearer_or_api_key(headers) {
        if let Ok(k) = state.auth_store.authenticate_api_key(&key) {
            return Some(k.user_id);
        }
    }
    None
}

async fn auth_keys_create_handler(
    State(state): State<Arc<EngineState>>,
    headers: HeaderMap,
) -> Response {
    let Some(uid) = resolve_portal_session_user(&state, &headers) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": { "code": "INVALID_API_KEY", "message": "Sign in required" } })),
        )
            .into_response();
    };
    match state.auth_store.create_key_for_user(&uid) {
        Ok((raw_key, prefix)) => (
            StatusCode::OK,
            Json(serde_json::json!({ "ok": true, "api_key": raw_key, "prefix": prefix })),
        )
            .into_response(),
        Err((st, code, msg)) => (
            StatusCode::from_u16(st).unwrap_or(StatusCode::BAD_REQUEST),
            Json(serde_json::json!({ "ok": false, "error": { "code": code, "message": msg } })),
        )
            .into_response(),
    }
}

async fn auth_keys_rotate_handler(
    State(state): State<Arc<EngineState>>,
    headers: HeaderMap,
    body: Option<Json<RotateKeyBody>>,
) -> Response {
    let Some(uid) = resolve_portal_session_user(&state, &headers) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": { "code": "INVALID_API_KEY", "message": "Sign in required" } })),
        )
            .into_response();
    };
    let pref = body.and_then(|Json(b)| b.prefix).filter(|p| !p.trim().is_empty());
    match state.auth_store.rotate_key(&uid, pref.as_deref()) {
        Ok((raw_key, prefix)) => (
            StatusCode::OK,
            Json(serde_json::json!({ "ok": true, "api_key": raw_key, "prefix": prefix })),
        )
            .into_response(),
        Err((st, code, msg)) => (
            StatusCode::from_u16(st).unwrap_or(StatusCode::BAD_REQUEST),
            Json(serde_json::json!({ "ok": false, "error": { "code": code, "message": msg } })),
        )
            .into_response(),
    }
}

async fn auth_keys_revoke_handler(
    State(state): State<Arc<EngineState>>,
    headers: HeaderMap,
    Json(body): Json<KeyPrefixBody>,
) -> Response {
    let Some(uid) = resolve_portal_session_user(&state, &headers) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": { "code": "INVALID_API_KEY", "message": "Sign in required" } })),
        )
            .into_response();
    };
    match state.auth_store.revoke_key_by_prefix(&uid, &body.prefix) {
        Ok(()) => (StatusCode::OK, Json(serde_json::json!({ "ok": true }))).into_response(),
        Err((st, code, msg)) => (
            StatusCode::from_u16(st).unwrap_or(StatusCode::BAD_REQUEST),
            Json(serde_json::json!({ "ok": false, "error": { "code": code, "message": msg } })),
        ).into_response(),
    }
}

async fn usage_handler(State(state): State<Arc<EngineState>>, headers: HeaderMap) -> Response {
    let Some(uid) = resolve_portal_user(&state, &headers) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": { "code": "INVALID_API_KEY", "message": "Sign in or provide API key" } })),
        )
            .into_response();
    };
    let dash = state.auth_store.get_usage_dashboard(&uid);
    (StatusCode::OK, Json(dash)).into_response()
}

async fn compress_handler(
    State(state): State<Arc<EngineState>>,
    Json(req): Json<CompressRequest>,
) -> Response {
    state.metrics.total_requests.fetch_add(1, Ordering::Relaxed);
    let budget = req.budget_ms.unwrap_or(COMPRESS_BUDGET_MS);
    let tokenizer = req.tokenizer;
    let text = req.text;
    match tokio::task::spawn_blocking(move || {
        let bpe = BpeCounter::from_name(tokenizer.as_deref());
        compress_poka_yoke(&text, &bpe, budget)
    })
    .await
    {
        Ok(out) => {
            state.metrics.record_compress_ms(out.info.elapsed_ms);
            state
                .metrics
                .record_compression_tier(&out.info.tier, out.info.saved_tokens);
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "ok": true,
                    "compressed_payload": out.text,
                    "compression": out.info,
                })),
            )
                .into_response()
        }
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({
                "ok": false,
                "error": {"code": "COMPRESS_PANIC", "message": "Compression worker failed"}
            })),
        )
            .into_response(),
    }
}

async fn decompress_handler(Json(req): Json<DecompressRequest>) -> Response {
    let payload = req.payload;
    let expected = req.expected_blake3;
    match tokio::task::spawn_blocking(move || decompress_and_verify(&payload, expected.as_deref()))
        .await
    {
        Ok(Ok((text, blake3_hex, verified))) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "text": text,
                "blake3_hex": blake3_hex,
                "verified": verified,
            })),
        )
            .into_response(),
        Ok(Err(e)) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error": {"code": "BAD_REQUEST", "message": e}
            })),
        )
            .into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({
                "ok": false,
                "error": {"code": "DECOMPRESS_PANIC", "message": "Decompression worker failed"}
            })),
        )
            .into_response(),
    }
}

async fn zfba_lhc_encode_handler(
    State(state): State<Arc<EngineState>>,
    Json(req): Json<ZfbaLhcEncodeRequest>,
) -> Response {
    state.metrics.total_requests.fetch_add(1, Ordering::Relaxed);
    let tokenizer = req.tokenizer.or_else(|| Some("o200k_base".to_string()));
    let mut limits = crate::zfba_lhc::LhcLimits::default();
    if let Some(b) = req.budget_ms {
        limits.budget_ms = b.clamp(5, 2000);
    }
    limits.force_tier = req.force_tier;

    match tokio::task::spawn_blocking(move || {
        let bpe = BpeCounter::from_name(tokenizer.as_deref());
        if let Some(html) = req.html {
            let empty_counts = std::collections::HashMap::new();
            crate::zfba_lhc::run_zfba_lhc_on_html(
                &html,
                &req.query_anchors,
                &empty_counts,
                &bpe,
                &limits,
            )
        } else {
            let text = req.text.unwrap_or_default();
            crate::zfba_lhc::encode_phase_b_lhc(&text, &bpe, &limits, None, None, None, 0, 0)
        }
    })
    .await
    {
        Ok(encoded) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "algorithm": "ZFBA-LHC (Algorithm 7)",
                "payload": encoded.payload,
                "report": encoded.report,
                "recovery_sidecar": encoded.recovery_sidecar,
            })),
        )
            .into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({
                "ok": false,
                "error": {"code": "ZFBA_ENCODE_PANIC", "message": "ZFBA-LHC encoder failed"}
            })),
        )
            .into_response(),
    }
}

async fn zfba_lhc_decode_handler(Json(req): Json<ZfbaLhcDecodeRequest>) -> Response {
    let payload = req.payload;
    match tokio::task::spawn_blocking(move || crate::zfba_lhc::decode_zfba_lhc(&payload)).await {
        Ok(Ok((text, expected_hash))) => {
            let actual_hash = blake3::hash(text.as_bytes()).to_hex().to_string();
            let verified = expected_hash
                .as_deref()
                .is_some_and(|h| h.len() >= 16 && actual_hash.starts_with(h));
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "ok": true,
                    "text": text,
                    "digest_alg": "blake3",
                    "blake3_hex": actual_hash,
                    "verified": verified,
                })),
            )
                .into_response()
        }
        Ok(Err(e)) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error": {"code": "BAD_REQUEST", "message": e}
            })),
        )
            .into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({
                "ok": false,
                "error": {"code": "ZFBA_DECODE_PANIC", "message": "ZFBA-LHC decoder failed"}
            })),
        )
            .into_response(),
    }
}

async fn json_not_found_handler(req: Request<Body>) -> Response {
    let path = req.uri().path().to_string();
    (
        StatusCode::NOT_FOUND,
        Json(serde_json::json!({
            "ok": false,
            "error": {
                "code": "NOT_FOUND",
                "message": format!("Endpoint not found on Arix v4 backend: {path}")
            }
        })),
    )
        .into_response()
}
