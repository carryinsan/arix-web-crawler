use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::time::Instant;

use axum::routing::get;
use axum::{http::header, Router};

use arix_v4::build_router;
use arix_v4::compress::bpe::BpeCounter;
use arix_v4::compress::{compress_poka_yoke, decompress_and_verify};
use arix_v4::config::{ENGINE_NAME, ENGINE_VERSION};
use arix_v4::extract::extract_one_url_with_context;
use arix_v4::mcp::run_mcp_stdio;
use arix_v4::search::EngineState;

#[tokio::main]
async fn main() {
    let subcmd = std::env::args().nth(1).unwrap_or_else(|| "serve".to_string());

    match subcmd.as_str() {
        "mcp" => {
            let state = EngineState::production();
            run_mcp_stdio(state).await;
        }
        "decode" => {
            let mut buf = String::new();
            if let Err(e) = io::stdin().read_to_string(&mut buf) {
                eprintln!("decode read error: {e}");
                std::process::exit(1);
            }
            let expected = std::env::args().nth(2);
            match decompress_and_verify(&buf, expected.as_deref()) {
                Ok((text, hash, ok)) if ok => {
                    let _ = io::stdout().write_all(text.as_bytes());
                    eprintln!("verified=true blake3={hash}");
                }
                Ok((_, hash, _)) => {
                    eprintln!("BLAKE3_MISMATCH computed={hash}");
                    std::process::exit(2);
                }
                Err(e) => {
                    eprintln!("decode error: {e}");
                    std::process::exit(1);
                }
            }
        }
        "bench" => {
            run_reproducible_benchmark_180().await;
        }
        "serve" | _ => {
            run_http_server().await;
        }
    }
}

async fn run_http_server() {
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(8080);

    let host = std::env::var("HOST").unwrap_or_else(|_| "0.0.0.0".to_string());
    let addr: SocketAddr = format!("{host}:{port}")
        .parse()
        .expect("invalid HOST:PORT address");

    let state = EngineState::production();
    let app = build_router(state);

    eprintln!(
        "{{\"event\":\"server_start\",\"engine\":\"{}\",\"version\":\"{}\",\"addr\":\"{}\"}}",
        ENGINE_NAME, ENGINE_VERSION, addr
    );

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("failed to bind TCP listener");

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .expect("server error");
}

/// Reproducible 180-URL local benchmark harness testing throughput, extraction accuracy,
/// flat-arena SAM speed, and exact tiktoken-rs BPE token savings.
async fn run_reproducible_benchmark_180() {
    let mock = Router::new().route(
        "/page/:id",
        get(|axum::extract::Path(id): axum::extract::Path<usize>| async move {
            let body = format!(
                "<html><head><title>Arix Benchmark Page {id}</title></head><body><main>\
                 <h1>Deterministic Web Engine Benchmark {id}</h1>\
                 <p>Zero-AI deterministic web search and lossless token compression benchmark document {id}. \
                 Repeated specification clause for exact BPE savings verification across 180 concurrent pages.</p>\
                 <p>Repeated specification clause for exact BPE savings verification across 180 concurrent pages.</p>\
                 </main></body></html>"
            );
            ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], body)
        }),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, mock).await;
    });

    let state = EngineState::for_testing();
    let started = Instant::now();
    let mut set = tokio::task::JoinSet::new();
    for i in 0..180 {
        let st = std::sync::Arc::clone(&state);
        let url = format!("http://{addr}/page/{i}");
        set.spawn(async move {
            let _p = st.supervisor.aimd.acquire().await;
            extract_one_url_with_context(
                &st.client,
                &st.supervisor,
                &st.page_cache,
                Some(&st.local_index),
                Some(&st.host_policy),
                Some(&st.metrics),
                &url,
                None,
                true,
                true,
            )
            .await
        });
    }

    let mut ok = 0usize;
    let mut raw_toks = 0usize;
    let mut saved_toks = 0usize;
    while let Some(res) = set.join_next().await {
        if let Ok(page) = res {
            if page.ok {
                ok += 1;
                if let Some(c) = page.compression {
                    raw_toks += c.raw_tokens;
                    saved_toks += c.saved_tokens;
                }
            }
        }
    }
    let elapsed_ms = started.elapsed().as_millis();

    let bpe = BpeCounter::cl100k();
    let sam_sample = "Arix Engine flat arena Suffix Automaton benchmark paragraph. ".repeat(1500);
    let t_sam = Instant::now();
    let comp = compress_poka_yoke(&sam_sample, &bpe, 25);
    let sam_ms = t_sam.elapsed().as_millis();

    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "benchmark": "arix_v4_180_url_harness",
            "urls_requested": 180,
            "urls_succeeded": ok,
            "elapsed_ms": elapsed_ms,
            "local_index_docs": state.local_index.doc_count(),
            "exact_bpe_raw_tokens": raw_toks,
            "exact_bpe_saved_tokens": saved_toks,
            "sam_90kb_elapsed_ms": sam_ms,
            "sam_90kb_reduction_pct": comp.info.reduction_pct,
            "sam_90kb_verified": comp.info.round_trip_verified
        }))
        .unwrap()
    );
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    eprintln!("{{\"event\":\"server_shutdown\"}}");
}
