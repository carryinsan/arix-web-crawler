# Arix Engine (Zero-AI Unified Web Search, Crawl, Extraction & Lossless Compression)

Arix Engine is a self-hosted, zero-API-key, zero-AI web search, recursive site crawl, multi-format document extraction, and lossless token compression engine written in Rust, paired with a clean web interface and a Vercel-ready serverless API handler.

## Key Capabilities

1. **Keyless Search Discovery & Resilience**
   - 20+ keyless surfaces: Bing, Bing RSS, Brave, DuckDuckGo, Google News RSS, arXiv, Crossref, OpenAlex, GitHub, MDN, Wikipedia/MediaWiki, Hacker News Algolia, Semantic Scholar, PubMed E-utilities, StackExchange, Crates.io, npm, PyPI, IETF/RFC, W3C, and dynamic Common Crawl CDX (`collinfo.json`).
   - Optional self-hosted SearXNG sidecar via `SEARXNG_URL`.
   - Persistent SQLite FTS5 local search index (`ARIX_DB_PATH`, default `arix_index.db`) with sub-50ms repeat lookups, historical snapshots, and content-hash page diffs.
   - Smart anti-block transport: rotating browser headers, persistent per-domain cookie jars, `robots.txt` `Disallow` & `Crawl-delay`, `Retry-After` backoff, and CAPTCHA/429 circuit-breaker auto-tripping.
   - Zero-key deterministic query expansion (acronyms, RFC/CVE patterns, version tags, synonyms) when primary discovery yields `< 20` qualified URLs.
   - Direct `sitemap.xml` & RSS/Atom freshness poller with `ETag` (`If-None-Match`) and `Last-Modified` (`If-Modified-Since`) caching.

2. **Full-Page & Multi-Format Extraction**
   - Fast pure-Rust HTTP/2 streaming extractor with optional headless browser fallback (`ARIX_BROWSER_URL`) for JS-only SPAs.
   - Native Rust extractors for HTML, PDF (`lopdf` default + optional `--features pdfium,ocr` with `pdfium-render` and local Tesseract OCR), DOCX, PPTX, CSV/TSV, XML/RSS/Atom, Jupyter `.ipynb`, JSON, and raw source code/Markdown.
   - Recursive same-origin BFS site crawl (`POST /v1/crawl`, up to 180 pages/job, single-fetch link discovery, `robots.txt` + `sitemap.xml`, live NDJSON streaming).
   - Deterministic `[s:byte_start..byte_end]` citation anchors and SQLite page diffing.

3. **Lossless Token Compression (DB-TLGC v2)**
   - Exact offline `tiktoken-rs` BPE tables (`cl100k_base` & `o200k_base`, zero network calls).
   - Flat-arena linear-time `SuffixAutomaton` (contiguous `Vec<Edge>`, no per-state `HashMap`).
   - Universal `@TUPLE` / `@PTUPLE` folding for compact JSON arrays, pretty-printed JSON arrays, and Markdown tables.
   - Streaming incremental batch compressor (`StreamingBatchCompressor`) bounded to 64 MB.
   - Standalone `arix-decode` CLI binary and `fuzz/` cargo-fuzz round-trip suite proving `Decode(Encode(D)) === D` bit-for-bit with BLAKE3-256 verification.

4. **Ranking & Transparency**
   - Persistent Global IDF from SQLite blended with batch IDF, exact bigram/trigram phrase-order scoring, deterministic authority (`rel="canonical"`, HTTPS, `.gov`/`.edu`/docs, cross-engine consensus), freshness (`datePublished`/`dateModified`), 64-bit SimHash near-duplicate collapse, and Greedy MMR domain diversity.
   - Explainable per-URL ranking/rejection trace via `debug: true`.

5. **Agent Integration, Security & Ops**
   - Native MCP Server over stdio (`arix-v4 mcp`) and HTTP SSE (`/mcp/sse`, `/mcp/messages`) exposing `arix_search_and_extract`, `arix_extract`, `arix_crawl`, `arix_compress`, and `arix_decompress`.
   - Prometheus `/metrics` endpoint (per-stage p50/p95/p99 latencies, circuit-breaker trips, SSRF/robots/CAPTCHA blocks, compression tier ratios).
   - Reproducible 180-URL load & compression benchmark harness (`arix-v4 bench --urls 180`).
   - Strict IPv4 + 128-bit IPv6 SSRF protection with DNS-pinned connections and manual redirect validation.

## Quick Start

### Local Rust Server
```bash
cargo build --release --locked
./target/release/arix-v4 serve       # Starts HTTP server + Web UI on http://127.0.0.1:8787
./target/release/arix-v4 mcp         # Runs native MCP JSON-RPC 2.0 server over stdio
./target/release/arix-v4 bench       # Runs 180-URL extraction + 90 KB SAM benchmark
./target/release/arix-decode --help  # Standalone lossless decoder CLI
```

### Optional PDFium + OCR Build
```bash
cargo build --release --features pdfium,ocr
```

### Vercel Deployment
Deploy this repository directly to Vercel:
- `web/index.html` serves the web interface at `/`.
- `api/index.js` handles `/v1/*`, `/mcp/*`, `/health`, and `/metrics` natively on Vercel Serverless (zero HTTP 405 errors).
- Optionally set `ARIX_BACKEND_URL` in Vercel environment variables to proxy all API requests to your self-hosted Rust `arix-v4` instance.

### Docker / Fly.io
```bash
docker build -t arix-v4 .
docker run -p 8080:8080 -e ARIX_DB_PATH=/data/arix_index.db arix-v4
```


## Neural ONNX Reranker & Developer Portal
- **Optional ONNX Cross-Encoder (`--features rerank`)**: Pure-Rust `tract-onnx` inference with `ARIX_RERANK_MODEL_PATH` and `ARIX_RERANK_TOKENIZER_PATH` (zero external search API keys; deterministic hybrid fallback when unset).
- **Tier 2 TLS/HTTP2 Impersonation**: BoringSSL-backed `wreq` (`Chrome131` / `Firefox133` / `Safari18`) with `SafeDnsResolver` SSRF parity.
- **Developer Analytics Portal**: Visit `/developers` to manage `arix_live_*` API keys, inspect per-key token savings, latency, and endpoint usage, and test strict AI-Minimal `[{ url, content }]` output.
