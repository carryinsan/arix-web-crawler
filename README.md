# Arix v4 Unified Engine — Zero-AI 180-Source Search, Extraction & Lossless Token Compression

A single-binary Rust (`axum` + `tokio`) web intelligence engine that merges `Arix-Crawler` and `WEB-CRAWLER`, strips 100% of AI/LLM dependencies, enforces a hard 180-URL pre-crawl gate, extracts HTML (3-tier) and native PDFs in-process, ranks with zero false positives, and compresses output tokens losslessly with BLAKE3-256 round-trip verification.

## Core Algorithms
1. **HP-MSPG (`src/search/`)** — Deterministic Query AST & Intent Lattice, 4–6 Orthogonal Query Arms, Multi-Surface Parallel Discovery (Bing HTML/RSS, Brave, DuckDuckGo, Google News RSS, arXiv, Crossref, OpenAlex, GitHub, MDN, dynamic Common Crawl `collinfo.json` cached 24h), Redirect Unwrapping + Canonicalization, and Hard Pre-Crawl Gatekeeper (`S_pre`, per-domain cap `<= 4`, hard cap `<= 180`).
2. **ZFP-RNE (`src/rank/`)** — 5-Field BM25F (Title 4.5, H1–H3 3.0, Lead 250 2.5, URL 2.0, Body 1.0), Min-Span Proximity & Cohesion, 64-bit Character 4-Gram SimHash Near-Duplicate Collapse (Hamming `<= 3`), Neyman-Pearson Dual-Threshold Rejection + Recall Safety Net, and Greedy MMR Domain-Diversity Reranking (`lambda = 0.78`).
3. **SS-DPE (`src/extract/` + `src/net/`)** — Global connection-pooled HTTP/2 `reqwest::Client` with `SafeDnsResolver` (SSRF protection on every redirect hop), Magic-Byte & Streaming Charset Sniffing (`encoding_rs` + early binary stream abort after <= 512 bytes), 3-Tier HTML Extractor (JSON-LD/OG/dates, CETD link-density pruning with Markdown tables & code blocks, Visible-Text Fail-Safe), and In-Process Native Rust PDF Pipeline (`lopdf`, reading-order Y/X sorting, table clustering, 4s CPU watchdog).
4. **DF-SHS (`src/supervisor/`)** — Per-Provider & Per-Domain 3-State Circuit Breaker (`Closed -> Open -> HalfOpen`, 60s window, >50% errors min 5 samples, 30s open), EWMA Hedged Requests (`alpha = 0.2`, p90 threshold), AIMD Adaptive Concurrency Controller (`8..180`), and Panic Isolation (`JoinSet` + `catch_unwind`).
5. **DB-TLGC (`src/compress/`)** — 6-Stage Poka-Yoke Lossless Token Compressor: Collision-Free Sigil Guard `{§, ¤, ◊, ∆, ¶}` + Canonical URL/Table Width Folding, Linear-Time `O(N)` Suffix Automaton + BPE-Cost Re-Pair (`cl100k_base`/`o200k_base`), `@DICT` Rule Hoisting + `@TUPLE` Columnar Folding, Monotonicity Token-Budget Gate, Mandatory In-Memory Bijection + BLAKE3-256 Round-Trip Proof, and 4-Tier Failsafe Fallback Ladder (25ms watchdog, 64 MB arena cap).

## API Endpoints
- `GET /` — Consolidated Zero-AI Web UI (`web/index.html`)
- `GET /health` — Live engine health, AIMD permits, L1/L2 cache size, circuit breakers, and EWMA latencies
- `POST /v1/search-and-extract` — Full pipeline (JSON or streaming `application/x-ndjson` when `stream: true`)
- `POST /v1/extract` (alias: `POST /api/crawler`) — Direct extraction of up to 180 URLs (HTML, PDF, JSON, Markdown/Plain)
- `POST /v1/compress` — Direct DB-TLGC Poka-Yoke lossless token compression
- `POST /v1/decompress` — Deterministic inverse decoder with BLAKE3-256 integrity verification

## Run Locally
```bash
cargo run --release
# Server listens on http://0.0.0.0:8080 (override with PORT= and HOST=)
```

## Run Tests
```bash
cargo test
```

## Deploy
- **Docker**: `docker build -t arix-v4 . && docker run -p 8080:8080 arix-v4`
- **Fly.io**: `fly deploy` (uses `fly.toml`)
- **Vercel (optional static UI)**: Deploy `web/index.html` using `vercel.json` and point `Backend Base URL` to your Rust deployment.
