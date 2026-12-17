use std::sync::Arc;

use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use crate::compress::bpe::BpeCounter;
use crate::compress::{compress_poka_yoke, decompress_and_verify};
use crate::config::{COMPRESS_BUDGET_MS, ENGINE_NAME, ENGINE_VERSION};
use crate::crawl::run_site_crawl;
use crate::extract::extract_one_url_with_context;
use crate::search::{run_search_and_extract_pipeline, EngineState};
use crate::types::{CrawlRequest, SearchAndExtractRequest};

/// Returns the MCP tool manifest (`tools/list`) exposing all 5 Arix tools.
pub fn mcp_tools_list() -> Value {
    json!({
        "tools": [
            {
                "name": "arix_search_and_extract",
                "description": "Zero-AI web search and full-page reader supporting up to 180 sources with optional lossless compression and debug ranking trace.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": { "type": "string", "description": "Search query" },
                        "count": { "type": "integer", "minimum": 1, "maximum": 180, "default": 10 },
                        "mode": { "type": "string", "enum": ["auto", "deep", "gov", "doc"], "default": "auto" },
                        "content_type": { "type": "string", "enum": ["mixed", "web", "news", "doc", "gov"], "default": "mixed" },
                        "compress": { "type": "boolean", "default": false },
                        "debug": { "type": "boolean", "default": false }
                    },
                    "required": ["query"]
                }
            },
            {
                "name": "arix_extract",
                "description": "Read and extract clean text, tables, citation spans, and metadata from one or more URLs (HTML, PDF, DOCX, PPTX, CSV, JSON, IPYNB, Markdown).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "urls": { "type": "array", "items": { "type": "string" } },
                        "compress": { "type": "boolean", "default": false }
                    },
                    "required": ["urls"]
                }
            },
            {
                "name": "arix_crawl",
                "description": "Recursively crawl a website within the same origin respecting robots.txt and sitemap.xml (up to 25 pages).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "url": { "type": "string" },
                        "max_depth": { "type": "integer", "minimum": 0, "maximum": 5, "default": 2 },
                        "max_pages": { "type": "integer", "minimum": 1, "maximum": 180, "default": 10 },
                        "compress": { "type": "boolean", "default": false }
                    },
                    "required": ["url"]
                }
            },
            {
                "name": "arix_compress",
                "description": "Losslessly compress text with exact BPE token accounting and BLAKE3-256 verification.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "text": { "type": "string" },
                        "tokenizer": { "type": "string", "enum": ["cl100k_base", "o200k_base"], "default": "cl100k_base" }
                    },
                    "required": ["text"]
                }
            },
            {
                "name": "arix_decompress",
                "description": "Deterministically decode an Arix compressed payload and verify its BLAKE3-256 checksum.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "payload": { "type": "string" },
                        "expected_blake3": { "type": "string" }
                    },
                    "required": ["payload"]
                }
            }
        ]
    })
}

/// Handles a single JSON-RPC 2.0 MCP request (shared by both stdio `arix-v4 mcp` and HTTP `/mcp/messages`).
pub async fn handle_mcp_rpc(state: &Arc<EngineState>, req: Value) -> Option<Value> {
    let id = req.get("id").cloned();
    let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

    // Notifications (no id) receive no response
    if method.starts_with("notifications/") && id.is_none() {
        return None;
    }

    let result_or_err: Result<Value, (i64, String)> = match method {
        "initialize" => Ok(json!({
            "protocolVersion": "2024-11-05",
            "capabilities": { "tools": {} },
            "serverInfo": {
                "name": ENGINE_NAME,
                "version": ENGINE_VERSION
            }
        })),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(mcp_tools_list()),
        "tools/call" => {
            let tool_name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            match call_mcp_tool(state, tool_name, args).await {
                Ok(val) => Ok(json!({
                    "content": [
                        {
                            "type": "text",
                            "text": serde_json::to_string(&val).unwrap_or_default()
                        }
                    ],
                    "isError": false
                })),
                Err(msg) => Ok(json!({
                    "content": [{ "type": "text", "text": msg }],
                    "isError": true
                })),
            }
        }
        _ => Err((-32601, format!("Method not found: {method}"))),
    };

    let resp_id = id.unwrap_or(Value::Null);
    match result_or_err {
        Ok(res) => Some(json!({
            "jsonrpc": "2.0",
            "id": resp_id,
            "result": res
        })),
        Err((code, message)) => Some(json!({
            "jsonrpc": "2.0",
            "id": resp_id,
            "error": { "code": code, "message": message }
        })),
    }
}

async fn call_mcp_tool(state: &Arc<EngineState>, name: &str, args: Value) -> Result<Value, String> {
    match name {
        "arix_search_and_extract" => {
            let mut req: SearchAndExtractRequest =
                serde_json::from_value(args).map_err(|e| format!("Invalid arguments: {e}"))?;
            let minimal = !req.verbose && !req.debug;
            if minimal {
                req.compress = true;
            }
            let resp = run_search_and_extract_pipeline(state, &req, None).await;
            if minimal {
                let lean: Vec<Value> = resp
                    .results
                    .into_iter()
                    .filter_map(|r| {
                        let content = r.compressed_text.or(r.text)?;
                        if content.is_empty() {
                            return None;
                        }
                        Some(json!({ "url": r.final_url, "content": content }))
                    })
                    .collect();
                Ok(Value::Array(lean))
            } else {
                serde_json::to_value(resp).map_err(|e| e.to_string())
            }
        }
        "arix_extract" => {
            let urls: Vec<String> = args
                .get("urls")
                .and_then(|v| serde_json::from_value(v.clone()).ok())
                .ok_or_else(|| "Missing required 'urls' array".to_string())?;
            let verbose = args.get("verbose").and_then(|v| v.as_bool()).unwrap_or(false);
            let debug = args.get("debug").and_then(|v| v.as_bool()).unwrap_or(false);
            let minimal = !verbose && !debug;
            let compress = if minimal {
                true
            } else {
                args.get("compress").and_then(|v| v.as_bool()).unwrap_or(false)
            };
            let capped: Vec<String> = urls
                .into_iter()
                .take(crate::config::MAX_URLS_PER_REQUEST)
                .collect();
            let mut join_set = tokio::task::JoinSet::new();
            for (idx, u) in capped.into_iter().enumerate() {
                let st = Arc::clone(state);
                join_set.spawn(async move {
                    let _permit = st.supervisor.aimd.acquire().await;
                    let page = extract_one_url_with_context(
                        &st.client,
                        &st.supervisor,
                        &st.page_cache,
                        Some(&st.local_index),
                        Some(&st.host_policy),
                        Some(&st.metrics),
                        &u,
                        None,
                        compress,
                        st.allow_loopback_for_test,
                    )
                    .await;
                    (idx, page)
                });
            }
            let mut indexed = Vec::new();
            let deadline = tokio::time::Instant::now()
                + std::time::Duration::from_secs(crate::config::BATCH_DEADLINE_SECS);
            loop {
                match tokio::time::timeout_at(deadline, join_set.join_next()).await {
                    Ok(Some(Ok(item))) => indexed.push(item),
                    Ok(Some(Err(_))) => {}
                    Ok(None) | Err(_) => {
                        join_set.abort_all();
                        break;
                    }
                }
            }
            indexed.sort_by_key(|(idx, _)| *idx);
            let results: Vec<_> = indexed.into_iter().map(|(_, p)| p).collect();
            if minimal {
                let lean: Vec<Value> = results
                    .into_iter()
                    .filter(|p| p.ok)
                    .filter_map(|p| {
                        let content = p.compressed_text.or(p.text)?;
                        if content.is_empty() {
                            return None;
                        }
                        Some(json!({ "url": p.final_url.unwrap_or(p.url), "content": content }))
                    })
                    .collect();
                Ok(Value::Array(lean))
            } else {
                serde_json::to_value(json!({ "ok": true, "results": results })).map_err(|e| e.to_string())
            }
        }
        "arix_crawl" => {
            let mut req: CrawlRequest =
                serde_json::from_value(args).map_err(|e| format!("Invalid arguments: {e}"))?;
            let minimal = !req.verbose && !req.debug;
            if minimal {
                req.compress = true;
            }
            let resp = run_site_crawl(state, &req, None).await?;
            if minimal {
                let lean: Vec<Value> = resp
                    .pages
                    .into_iter()
                    .filter(|p| p.page.ok)
                    .filter_map(|p| {
                        let content = p.page.compressed_text.or(p.page.text)?;
                        if content.is_empty() {
                            return None;
                        }
                        Some(json!({ "url": p.page.final_url.unwrap_or(p.page.url), "content": content }))
                    })
                    .collect();
                Ok(Value::Array(lean))
            } else {
                serde_json::to_value(resp).map_err(|e| e.to_string())
            }
        }
        "arix_compress" => {
            let text = args
                .get("text")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "Missing required 'text'".to_string())?
                .to_string();
            let tokenizer = args.get("tokenizer").and_then(|v| v.as_str()).map(str::to_string);
            let out = tokio::task::spawn_blocking(move || {
                let bpe = BpeCounter::from_name(tokenizer.as_deref());
                compress_poka_yoke(&text, &bpe, COMPRESS_BUDGET_MS)
            })
            .await
            .map_err(|_| "Compression worker error".to_string())?;
            Ok(json!({
                "ok": true,
                "compressed_payload": out.text,
                "compression": out.info
            }))
        }
        "arix_decompress" => {
            let payload = args
                .get("payload")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "Missing required 'payload'".to_string())?
                .to_string();
            let expected = args
                .get("expected_blake3")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let (text, blake3_hex, verified) = tokio::task::spawn_blocking(move || {
                decompress_and_verify(&payload, expected.as_deref())
            })
            .await
            .map_err(|_| "Decompression worker error".to_string())??;
            Ok(json!({
                "ok": true,
                "text": text,
                "blake3_hex": blake3_hex,
                "verified": verified
            }))
        }
        _ => Err(format!("Unknown tool: {name}")),
    }
}

/// Runs the native MCP JSON-RPC 2.0 server over stdin/stdout (`arix-v4 mcp`).
pub async fn run_mcp_stdio(state: Arc<EngineState>) {
    let stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut lines = BufReader::new(stdin).lines();

    while let Ok(Some(line)) = lines.next_line().await {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parsed: Result<Value, _> = serde_json::from_str(trimmed);
        let resp = match parsed {
            Ok(val) => handle_mcp_rpc(&state, val).await,
            Err(e) => Some(json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32700, "message": format!("Parse error: {e}") }
            })),
        };
        if let Some(reply) = resp {
            if let Ok(mut s) = serde_json::to_string(&reply) {
                s.push('\n');
                if stdout.write_all(s.as_bytes()).await.is_err() {
                    break;
                }
                let _ = stdout.flush().await;
            }
        }
    }
}
