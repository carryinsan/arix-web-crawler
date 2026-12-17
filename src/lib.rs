pub mod cache;
pub mod compress;
pub mod config;
pub mod extract;
pub mod net;
pub mod rank;
pub mod search;
pub mod supervisor;
pub mod types;

use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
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
use crate::extract::{extract_one_url, failed_page};
use crate::search::{run_search_and_extract_pipeline, EngineState};
use crate::types::{
    BatchExtractResponse, CompressRequest, DecompressRequest, ExtractRequest, ExtractedPage,
    SchedulerTelemetry, SearchAndExtractRequest, StreamEvent,
};

const EMBEDDED_INDEX_HTML: &str = include_str!("../web/index.html");

pub fn build_router(state: Arc<EngineState>) -> Router {
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods(Any)
        .allow_headers(Any);

    // Exempt NDJSON streaming from compression buffering so events flush immediately.
    let compression_predicate =
        DefaultPredicate::new().and(NotForContentType::new("application/x-ndjson"));

    Router::new()
        .route("/", get(serve_index))
        .route("/health", get(health_handler))
        .route("/v1/search-and-extract", post(search_and_extract_handler))
        .route("/v1/extract", post(extract_handler))
        .route("/api/crawler", post(extract_handler))
        .route("/v1/compress", post(compress_handler))
        .route("/v1/decompress", post(decompress_handler))
        .layer(RequestBodyLimitLayer::new(MAX_INPUT_BYTES))
        .layer(CompressionLayer::new().compress_when(compression_predicate))
        .layer(cors)
        .with_state(state)
}

async fn serve_index() -> Html<&'static str> {
    Html(EMBEDDED_INDEX_HTML)
}

async fn health_handler(State(state): State<Arc<EngineState>>) -> impl IntoResponse {
    Json(serde_json::json!({
        "ok": true,
        "engine": ENGINE_NAME,
        "version": ENGINE_VERSION,
        "ai_dependencies": 0,
        "max_urls_per_request": MAX_URLS_PER_REQUEST,
        "aimd_permits": state.supervisor.aimd.current_ceiling(),
        "in_flight": state.supervisor.aimd.in_flight(),
        "search_cache_entries": state.search_cache.len(),
        "page_cache_entries": state.page_cache.len(),
        "circuit_breakers": state.supervisor.circuit_breakers.snapshot(),
        "provider_ewma_ms": state.supervisor.hedge_tracker.ewma_snapshot(),
    }))
}

async fn search_and_extract_handler(
    State(state): State<Arc<EngineState>>,
    headers: HeaderMap,
    Json(req): Json<SearchAndExtractRequest>,
) -> Response {
    let q = req.query.trim();
    if q.len() < 2 || q.len() > MAX_QUERY_LEN {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error": {
                    "code": "INVALID_QUERY",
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
                    "Search pipeline worker panicked".to_string()
                } else {
                    "Search pipeline cancelled".to_string()
                };
                if let Ok(mut line) = serde_json::to_string(&StreamEvent::Error { code: "PIPELINE_PANIC".into(), message }) {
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
    (StatusCode::OK, Json(response)).into_response()
}

async fn extract_handler(
    State(state): State<Arc<EngineState>>,
    Json(input): Json<ExtractRequest>,
) -> Response {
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
                "error": {"code": "NO_URLS", "message": "Provide at least one HTTP(S) URL"}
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
                    "code": "TOO_MANY_URLS",
                    "message": format!("Maximum {MAX_URLS_PER_REQUEST} URLs per request")
                }
            })),
        )
            .into_response();
    }

    let requested = normalized.len();
    let fallback_urls = normalized.clone();
    let mut join_set: JoinSet<(usize, ExtractedPage)> = JoinSet::new();
    for (idx, u) in normalized.into_iter().enumerate() {
        let state_c = Arc::clone(&state);
        let max_text = input.max_text;
        let compress = input.compress;
        join_set.spawn(async move {
            let _permit = state_c.supervisor.aimd.acquire().await;
            let page = extract_one_url(
                &state_c.client,
                &state_c.supervisor,
                &state_c.page_cache,
                &u,
                max_text,
                compress,
                state_c.allow_loopback_for_test,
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
                    "BATCH_TIMEOUT",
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

    (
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
        .into_response()
}

async fn compress_handler(Json(req): Json<CompressRequest>) -> Response {
    let budget = req.budget_ms.unwrap_or(COMPRESS_BUDGET_MS);
    let tokenizer = req.tokenizer;
    let text = req.text;
    match tokio::task::spawn_blocking(move || {
        let bpe = BpeCounter::from_name(tokenizer.as_deref());
        compress_poka_yoke(&text, &bpe, budget)
    })
    .await
    {
        Ok(out) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "compressed_payload": out.text,
                "compression": out.info,
            })),
        )
            .into_response(),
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
                "error": {"code": "DECOMPRESS_FAILED", "message": e}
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
