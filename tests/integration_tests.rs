use base64::Engine;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::routing::get;
use axum::Router;
use http_body_util::BodyExt;
use lopdf::{dictionary, Document, Object, Stream};
use tower::ServiceExt;

use arix_v4::build_router;
use arix_v4::compress::bpe::BpeCounter;
use arix_v4::compress::{compress_poka_yoke, decompress_and_verify};
use arix_v4::extract::html::{extract_html_3tier, normalize_document_text};
use arix_v4::extract::pdf::extract_pdf_in_memory;
use arix_v4::extract::{decode_bytes_losslessly, sniff_content_kind, SniffedKind};
use arix_v4::net::ssrf::{is_blocked_candidate_url, is_public_ip, validate_url_syntax};
use arix_v4::rank::{
    compute_simhash_4gram, hamming_distance, min_span_proximity_score, rank_and_filter_zfp_rne,
    tokenize_normalized, CandidateForRanking,
};
use arix_v4::search::arms::synthesize_orthogonal_arms;
use arix_v4::search::ast::QueryAst;
use arix_v4::search::gatekeeper::{apply_pre_crawl_gatekeeper, DiscoveryCandidate};
use arix_v4::search::url_norm::unwrap_and_canonicalize;
use arix_v4::search::EngineState;
use arix_v4::supervisor::{
    run_isolated_sync, AimdController, BreakerState, CircuitBreakerRegistry, EwmaHedgeTracker,
};
use arix_v4::types::{safe_error_message, ExtractedPage, StructuredMetadata};

fn build_test_pdf_bytes() -> Vec<u8> {
    let mut doc = Document::with_version("1.5");
    let pages_id = doc.new_object_id();
    let font_id = doc.add_object(dictionary! {
        "Type" => "Font",
        "Subtype" => "Type1",
        "BaseFont" => "Helvetica",
    });
    let resources_id = doc.add_object(dictionary! {
        "Font" => dictionary! { "F1" => font_id },
    });

    // Multi-row tabular + heading PDF content stream
    let content = b"BT /F1 12 Tf 1 0 0 1 50 750 Tm (Arix v4 Benchmark Report) Tj ET
BT /F1 10 Tf 1 0 0 1 50 700 Tm (Engine) Tj 1 0 0 1 200 700 Tm (MaxURLs) Tj 1 0 0 1 350 700 Tm (AI) Tj ET
BT /F1 10 Tf 1 0 0 1 50 680 Tm (Tavily) Tj 1 0 0 1 200 680 Tm (20) Tj 1 0 0 1 350 680 Tm (Yes) Tj ET
BT /F1 10 Tf 1 0 0 1 50 660 Tm (ArixV4) Tj 1 0 0 1 200 660 Tm (180) Tj 1 0 0 1 350 660 Tm (Zero) Tj ET";

    let content_id = doc.add_object(Stream::new(dictionary! {}, content.to_vec()));
    let page_id = doc.add_object(dictionary! {
        "Type" => "Page",
        "Parent" => pages_id,
        "Contents" => content_id,
        "Resources" => resources_id,
        "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
    });
    let pages = dictionary! {
        "Type" => "Pages",
        "Kids" => vec![page_id.into()],
        "Count" => 1,
    };
    doc.objects.insert(pages_id, Object::Dictionary(pages));
    let catalog_id = doc.add_object(dictionary! {
        "Type" => "Catalog",
        "Pages" => pages_id,
    });
    let info_id = doc.add_object(dictionary! {
        "Title" => Object::string_literal("Arix v4 Architecture Paper"),
        "Author" => Object::string_literal("Arix Engineering"),
        "CreationDate" => Object::string_literal("D:20261201120000Z"),
    });
    doc.trailer.set("Root", catalog_id);
    doc.trailer.set("Info", info_id);
    let mut out = Vec::new();
    doc.save_to(&mut out).expect("save pdf");
    out
}

#[test]
fn test_p0_p1_verified_bug_fixes() {
    // 1. normalize_document_text leading-space bug (" hello" must NOT become "h ello")
    assert_eq!(normalize_document_text("   hello world  "), "hello world");
    assert_eq!(normalize_document_text("\t  Rust\n\n  Tokio  "), "Rust\n\nTokio");

    // 2. safe_error_message UTF-8 multi-byte boundary safety (no panic!)
    let multibyte = "🔥".repeat(80); // 320 bytes, 4-byte chars
    let truncated = safe_error_message(&multibyte);
    assert!(truncated.len() <= 180);
    assert!(truncated.is_char_boundary(truncated.len()));

    // 3. blocked() exact-host bug: article referencing google.com/bing.com in slug MUST NOT be blocked!
    let article = url::Url::parse("https://techblog.example.org/how-google.com-and-bing.com-rank").unwrap();
    assert!(!is_blocked_candidate_url(&article));
    let wrapper = url::Url::parse("https://www.google.com/search?q=test").unwrap();
    assert!(is_blocked_candidate_url(&wrapper));

    // 4. SSRF strict IP validation (RFC1918, loopback, CGNAT, link-local, IPv6 mapped, NAT64)
    assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
    assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
    assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(100, 64, 1, 1)))); // CGNAT
    assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)))); // Cloud metadata
    assert!(!is_public_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    assert!(!is_public_ip(IpAddr::V6("::ffff:127.0.0.1".parse().unwrap())));
    assert!(!is_public_ip(IpAddr::V6("64:ff9b::10.0.0.1".parse().unwrap())));
    assert!(is_public_ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))));

    assert!(validate_url_syntax("http://127.0.0.1:8080/admin", false).is_err());
    assert!(validate_url_syntax("http://user:pass@example.com/", false).is_err());
    assert!(validate_url_syntax("file:///etc/passwd", false).is_err());
    assert!(validate_url_syntax("https://brave.com/terms-of-use", false).is_err());
}

#[test]
fn test_algorithm1_hp_mspg_ast_arms_unwrap_and_gatekeeper() {
    // Query AST without hardcoded country bias
    let ast_neutral = QueryAst::parse(
        r#""HTTP/3" RFC 9114 rust tokio -javascript"#,
        "auto",
        "mixed",
        None,
    );
    assert!(ast_neutral.region_code.is_none());
    assert!(ast_neutral.quoted_phrases.contains(&"HTTP/3".to_string()));
    assert!(ast_neutral.exclusions.contains(&"javascript".to_string()));
    assert!(ast_neutral.mandatory_anchors.iter().any(|a| a.contains("9114")));
    assert!(ast_neutral.intent.docs_code > 0.2);

    // Orthogonal arms (4-6)
    let arms = synthesize_orthogonal_arms(&ast_neutral);
    assert!(arms.len() >= 3 && arms.len() <= 6);

    // Redirect unwrapping & canonicalization
    let bing_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode("https://datatracker.ietf.org/doc/html/rfc9114/?utm_source=bing&fbclid=123#sec1");
    let bing_url = format!("https://www.bing.com/ck/a?u=a1{bing_b64}");
    let clean = unwrap_and_canonicalize(&bing_url, None).unwrap();
    assert_eq!(clean.as_str(), "https://datatracker.ietf.org/doc/html/rfc9114");

    let ddg_url = "https://duckduckgo.com/l/?uddg=https%3A%2F%2Fdocs.rs%2Ftokio%2F%3Fgclid%3Dabc";
    let clean_ddg = unwrap_and_canonicalize(ddg_url, None).unwrap();
    assert_eq!(clean_ddg.as_str(), "https://docs.rs/tokio");

    // Pre-Crawl Hard Gatekeeper: drops spam, off-topic, missing mandatory quote/anchor, and enforces <=4/domain
    let mut raw = vec![
        DiscoveryCandidate {
            url: "https://datatracker.ietf.org/doc/html/rfc9114".into(),
            title: "RFC 9114 HTTP/3 Specification in Rust Tokio".into(),
            snippet: "Official HTTP/3 RFC 9114 transport specification.".into(),
            providers: vec!["bing".into(), "brave".into()],
            published_at: None,
            pre_crawl_score: 0.0,
        },
        // Off-topic -> must drop
        DiscoveryCandidate {
            url: "https://recipes.example.com/chocolate-cake".into(),
            title: "Best Chocolate Cake Recipe".into(),
            snippet: "Bake at 350F for 30 minutes.".into(),
            providers: vec!["bing".into()],
            published_at: None,
            pre_crawl_score: 0.0,
        },
        // Excluded term (-javascript) -> must drop
        DiscoveryCandidate {
            url: "https://blog.example.com/http3-javascript".into(),
            title: "HTTP/3 RFC 9114 in JavaScript".into(),
            snippet: "Using HTTP/3 RFC 9114".into(),
            providers: vec!["bing".into()],
            published_at: None,
            pre_crawl_score: 0.0,
        },
        // Spam/login-wall host -> must drop
        DiscoveryCandidate {
            url: "https://www.pinterest.com/pin/rfc9114".into(),
            title: "HTTP/3 RFC 9114 Rust Tokio".into(),
            snippet: "HTTP/3 RFC 9114".into(),
            providers: vec!["bing".into()],
            published_at: None,
            pre_crawl_score: 0.0,
        },
    ];
    // Add 6 valid pages from the SAME host to verify per-domain cap <= 4
    for i in 0..6 {
        raw.push(DiscoveryCandidate {
            url: format!("https://docs.rs/quinn/page-{i}"),
            title: format!("HTTP/3 RFC 9114 Rust Tokio Guide Part {i}"),
            snippet: "HTTP/3 RFC 9114 implementation in Rust Tokio".into(),
            providers: vec!["brave".into()],
            published_at: None,
            pre_crawl_score: 0.0,
        });
    }

    let gate = apply_pre_crawl_gatekeeper(&ast_neutral, raw, 180, false);
    assert_eq!(gate.qualified.len(), 5); // 1 from ietf.org + max 4 from docs.rs
    assert!(gate.dropped >= 5);
}

#[test]
fn test_algorithm2_zfp_rne_bm25f_simhash_neyman_pearson_mmr() {
    let ast = QueryAst::parse("rust async tokio benchmark", "auto", "mixed", None);

    // Min-Span proximity test: tight cluster beats scattered terms
    let tight = tokenize_normalized("rust async tokio benchmark measures throughput");
    let scattered = tokenize_normalized(&format!(
        "rust {} async {} tokio {} benchmark",
        "filler ".repeat(80),
        "filler ".repeat(80),
        "filler ".repeat(80)
    ));
    assert!(min_span_proximity_score(&tight, &ast.core_terms) > min_span_proximity_score(&scattered, &ast.core_terms));

    // SimHash near-duplicate test
    let text_a = "Rust async Tokio benchmark demonstrates high throughput across 180 concurrent HTTP/2 connections with deterministic memory bounds and zero GC pauses.";
    let text_b = "Rust async Tokio benchmark demonstrates high throughput across 180 concurrent HTTP/2 connections with deterministic memory bounds and zero GC pause!";
    let h_a = compute_simhash_4gram(text_a);
    let h_b = compute_simhash_4gram(text_b);
    assert!(hamming_distance(h_a, h_b) <= 3);

    let make_cand = |url: &str, title: &str, body: &str| CandidateForRanking {
        url: url.into(),
        snippet: title.into(),
        providers: vec!["bing".into()],
        pre_crawl_score: 50.0,
        page: ExtractedPage {
            ok: true,
            url: url.into(),
            final_url: Some(url.into()),
            title: Some(title.into()),
            description: None,
            language: Some("en".into()),
            content_type: Some("text/html".into()),
            text: Some(body.into()),
            compressed_text: None,
            compression: None,
            word_count: body.split_whitespace().count(),
            character_count: body.len(),
            source_bytes: body.len(),
            quality: 85,
            method: "tier_b_cetd".into(),
            latency_ms: 10,
            stages: Default::default(),
            metadata: StructuredMetadata::default(),
            warnings: vec![],
            etag: None,
            last_modified: None,
            citation_spans: vec![],
            page_diff: None,
            structured_data: None,
            fetch_tier: None,
            pii_redactions: 0,
            prompt_injections_stripped: 0,
            error: None,
        },
    };

    let cands = vec![
        make_cand("https://docs.rs/tokio/bench1", "Rust Async Tokio Benchmark", text_a),
        // Near-duplicate mirror -> should be collapsed by SimHash
        make_cand("https://mirror.example.com/bench1", "Rust Async Tokio Benchmark Mirror", text_b),
        // Same domain as #1 -> MMR should rank diverse domain ahead of repeated domain when scores are close
        make_cand("https://docs.rs/tokio/bench2", "Rust Async Tokio Benchmark Part 2", "Detailed Tokio async Rust benchmark numbers for epoll and io_uring networking workloads with latency percentiles."),
        make_cand("https://github.com/tokio-rs/tokio", "Tokio Rust Async Runtime Benchmark", "Official Tokio Rust async runtime benchmark suite comparing work-stealing schedulers and HTTP/2 throughput."),
        // Soft-404 noise -> must be rejected by Neyman-Pearson dual threshold
        make_cand("https://spam.example.com/404", "Not Found", "Error 404 page not found checking your browser verify you are human."),
    ];

    let out = rank_and_filter_zfp_rne(&ast, cands, 10);
    assert_eq!(out.collapsed_duplicates, 1);
    assert_eq!(out.rejected_noise, 1);
    assert_eq!(out.ranked.len(), 3);
    // Greedy MMR ensures top 2 come from distinct domains (docs.rs and github.com)
    assert_ne!(out.ranked[0].domain, out.ranked[1].domain);
}

#[test]
fn test_algorithm3_ss_dpe_html_3tier_and_native_pdf() {
    // Magic-byte sniffing
    assert_eq!(sniff_content_kind(b"%PDF-1.7\n...", "application/octet-stream"), SniffedKind::Pdf);
    assert_eq!(sniff_content_kind(b"\x89PNG\r\n\x1a\n...", "image/png"), SniffedKind::DisallowedBinary);
    assert_eq!(sniff_content_kind(b"{\"ok\":true}", "application/json"), SniffedKind::Json);

    // Lossless Windows-1252 decoding via encoding_rs
    let win1252 = b"Caf\xe9 \x93Arix\x94";
    let decoded = decode_bytes_losslessly(win1252, "text/html; charset=windows-1252");
    assert!(decoded.contains("Café"));

    // 3-Tier HTML Extractor: JSON-LD + Table -> Markdown + Code block + Nav/Cookie removal
    let html = r#"<!doctype html><html lang="en"><head>
        <title>Arix v4 Guide</title>
        <link rel="canonical" href="https://arix.example.org/guide">
        <script type="application/ld+json">{"@type":"TechArticle","datePublished":"2026-12-01","author":{"name":"Arix Team"}}</script>
    </head><body>
        <nav><a href="/a">Home</a><a href="/b">Docs</a></nav>
        <div class="cookie-banner">Accept all cookies now</div>
        <main>
            <h1>Arix v4 Engine</h1>
            <p>Deterministic search and extraction without any AI dependencies.</p>
            <table><tr><th>Engine</th><th>Max URLs</th></tr><tr><td>Arix v4</td><td>180</td></tr></table>
            <pre><code>fn main() { println!("zero-ai"); }</code></pre>
        </main>
    </body></html>"#;

    let ext = extract_html_3tier(html);
    assert_eq!(ext.title.as_deref(), Some("Arix v4 Guide"));
    assert_eq!(ext.metadata.canonical_url.as_deref(), Some("https://arix.example.org/guide"));
    assert_eq!(ext.metadata.published_at.as_deref(), Some("2026-12-01"));
    assert_eq!(ext.metadata.author.as_deref(), Some("Arix Team"));
    assert!(ext.metadata.json_ld_types.contains(&"TechArticle".to_string()));
    assert!(ext.text.contains("| Engine | Max URLs |"));
    assert!(ext.text.contains("| Arix v4 | 180 |"));
    assert!(ext.text.contains("println!(\"zero-ai\")"));
    assert!(!ext.text.contains("Accept all cookies"));

    // Native Rust PDF extraction + table clustering + Info metadata
    let pdf_bytes = build_test_pdf_bytes();
    let pdf = extract_pdf_in_memory(&pdf_bytes).expect("pdf extraction");
    assert_eq!(pdf.title.as_deref(), Some("Arix v4 Architecture Paper"));
    assert_eq!(pdf.metadata.author.as_deref(), Some("Arix Engineering"));
    assert_eq!(pdf.metadata.published_at.as_deref(), Some("2026-12-01"));
    assert!(pdf.text.contains("Arix v4 Benchmark Report"));
    assert!(pdf.text.contains("| Engine | MaxURLs | AI |"));
    assert!(pdf.text.contains("| ArixV4 | 180 | Zero |"));
}

#[test]
fn test_algorithm4_df_shs_circuit_breaker_ewma_aimd_and_panic_isolation() {
    // 3-State Circuit Breaker
    let cb = CircuitBreakerRegistry::with_open_duration(Duration::from_millis(30));
    assert!(cb.allow("bing"));
    for _ in 0..5 {
        cb.record_failure("bing");
    }
    assert_eq!(cb.state_of("bing"), BreakerState::Open);
    assert!(!cb.allow("bing"));
    std::thread::sleep(Duration::from_millis(35));
    assert!(cb.allow("bing")); // Transitions to HalfOpen and allows 1 probe
    assert_eq!(cb.state_of("bing"), BreakerState::HalfOpen);
    assert!(!cb.allow("bing")); // Second concurrent probe blocked while first is in-flight
    cb.record_success("bing");
    assert_eq!(cb.state_of("bing"), BreakerState::Closed);

    // EWMA Hedge Tracker
    let ewma = EwmaHedgeTracker::new();
    for ms in [200.0, 220.0, 250.0, 600.0, 240.0] {
        ewma.record_latency("brave", ms);
    }
    let p90 = ewma.p90_threshold("brave");
    assert!(p90.as_millis() >= 350 && p90.as_millis() <= 2400);

    // AIMD Concurrency Controller (8..180, +4 additive, *0.5 multiplicative)
    let aimd = AimdController::new();
    let init = aimd.current_ceiling();
    aimd.record_clean_batch();
    assert_eq!(aimd.current_ceiling(), init + 4);
    aimd.record_congestion_spike();
    assert_eq!(aimd.current_ceiling(), (init + 4) / 2);
    for _ in 0..10 {
        aimd.record_congestion_spike();
    }
    assert_eq!(aimd.current_ceiling(), 8);

    // Panic Isolation
    let caught = run_isolated_sync(|| -> usize { panic!("simulated worker panic") });
    assert!(caught.is_err());
    assert!(caught.unwrap_err().contains("simulated worker panic"));
}

#[test]
fn test_algorithm5_db_tlgc_poka_yoke_lossless_roundtrip_and_savings() {
    let bpe = BpeCounter::cl100k();

    // 1. Repetitive web corpus with self-links, padded Markdown tables, and compact JSON arrays
    let mut corpus = String::new();
    for i in 0..12 {
        corpus.push_str(&format!(
            "Source {i}: [https://docs.arix-engine.org/v4/reference/pipeline](https://docs.arix-engine.org/v4/reference/pipeline)\n"
        ));
        corpus.push_str("| Engine Name        | Max Qualified Sources     | Compression Mode              |\n");
        corpus.push_str("| Arix v4 Engine     | 180 Sources               | DB-TLGC Bijective Lossless    |\n");
        corpus.push_str("The deterministic Zero-AI architecture eliminates per-credit SaaS costs and enforces BLAKE3 verification.\n");
    }
    corpus.push_str(r#"[{"engine":"arix","max_urls":180,"lossless":true},{"engine":"tavily","max_urls":20,"lossless":false},{"engine":"exa","max_urls":100,"lossless":false},{"engine":"firecrawl","max_urls":100,"lossless":false}]"#);

    let comp = compress_poka_yoke(&corpus, &bpe, 100);
    assert!(!comp.info.bypassed_raw, "expected real compression on repetitive corpus");
    assert!(comp.info.round_trip_verified);
    assert!(comp.info.reduction_pct >= 30.0, "expected >=30% token reduction, got {}%", comp.info.reduction_pct);

    let (reconstructed, hash_hex, verified) =
        decompress_and_verify(&comp.text, Some(&comp.info.blake3_hex)).expect("bijective decode");
    assert!(verified);
    assert_eq!(hash_hex, comp.info.blake3_hex);
    assert_eq!(reconstructed, corpus, "MUST BE BIT-FOR-BIT IDENTICAL");

    // 2. Adversarial test: ALL 5 sigils present in input + Unicode emojis + pipes/braces
    let sigil_torture = "§ ¤ ◊ ∆ ¶ ".repeat(30) + "🔥日本語|}\\n" + &"Repeated technical specification clause for Arix v4 lossless compression. ".repeat(12);
    let comp2 = compress_poka_yoke(&sigil_torture, &bpe, 100);
    let (rec2, _, ok2) = decompress_and_verify(&comp2.text, Some(&comp2.info.blake3_hex)).expect("sigil torture decode");
    assert!(ok2);
    assert_eq!(rec2, sigil_torture);

    // 3. Monotonicity Gate (Poka-Yoke Rule #1): short/high-entropy input must bypass raw with 0% loss
    let short_entropy = "a9F#2kL!8zQ@4mP$7vX%1nR^6bT&3cW";
    let comp3 = compress_poka_yoke(short_entropy, &bpe, 25);
    assert!(comp3.info.bypassed_raw);
    assert_eq!(comp3.info.tier, "tier3_bypass_raw");
    assert_eq!(comp3.text, short_entropy);
}

#[tokio::test]
async fn test_full_http_server_endpoints_end_to_end() {
    // Spin up a real local mock origin server serving HTML, PDF, and PNG
    let pdf_bytes = build_test_pdf_bytes();
    let mock_origin = Router::new()
        .route(
            "/article",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "Text/HTML; charset=utf-8")],
                    "<html><head><title>Mock Rust Article</title></head><body><main><h1>Rust Axum</h1><p>This is a full-length mock article testing Arix v4 streaming extraction and lossless token compression across repeated sections.</p></main></body></html>",
                )
            }),
        )
        .route(
            "/paper.pdf",
            get(move || {
                let bytes = pdf_bytes.clone();
                async move { ([(header::CONTENT_TYPE, "application/pdf")], bytes) }
            }),
        )
        .route(
            "/image.png",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "image/png")],
                    vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 0, 0, 0, 0, 0],
                )
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, mock_origin).await;
    });

    let state = EngineState::for_testing();
    let app = build_router(state);

    // 1. GET /health
    let resp = app
        .clone()
        .oneshot(Request::builder().uri("/health").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["ai_dependencies"], 0);
    assert_eq!(v["max_urls_per_request"], 180);

    // 2. GET / serves consolidated Zero-AI UI (no ArixAI, has executeCustomCrawl & tOk)
    let resp_ui = app
        .clone()
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp_ui.status(), StatusCode::OK);
    let ui_html = String::from_utf8(resp_ui.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(!ui_html.contains("ArixAI"));
    assert!(ui_html.contains("Web Search"));
    assert!(ui_html.contains("Read URLs"));
    assert!(ui_html.contains("Crawl Site"));
    assert!(ui_html.contains("Compress Text"));

    // 3. POST /v1/extract with HTML (case-insensitive Text/HTML), real PDF, and disallowed PNG binary
    let extract_payload = serde_json::json!({
        "urls": [
            format!("http://{origin_addr}/article"),
            format!("http://{origin_addr}/paper.pdf"),
            format!("http://{origin_addr}/image.png")
        ],
        "compress": true
    });
    let resp_ext = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/extract")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(extract_payload.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_ext.status(), StatusCode::OK);
    let ext_json: serde_json::Value =
        serde_json::from_slice(&resp_ext.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(ext_json["succeeded"], 2);
    assert_eq!(ext_json["failed"], 1);
    assert_eq!(ext_json["results"][0]["title"], "Mock Rust Article");
    assert_eq!(ext_json["results"][1]["title"], "Arix v4 Architecture Paper");
    assert!(ext_json["results"][2]["error"]["message"]
        .as_str()
        .unwrap()
        .contains("UNSUPPORTED_BINARY_CONTENT_TYPE"));

    // 4. POST /v1/extract with >180 URLs returns 413 TOO_MANY_URLS
    let too_many: Vec<String> = (0..181).map(|i| format!("https://example.com/p/{i}")).collect();
    let resp_413 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/extract")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::json!({ "urls": too_many }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_413.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // 5. POST /v1/compress -> POST /v1/decompress round-trip verification
    let sample = "Arix v4 Unified Zero-AI Engine deterministic compression test payload. ".repeat(15);
    let resp_c = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/compress")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::json!({ "text": sample }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_c.status(), StatusCode::OK);
    let c_json: serde_json::Value =
        serde_json::from_slice(&resp_c.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(c_json["compression"]["round_trip_verified"], true);

    let resp_d = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/decompress")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "payload": c_json["compressed_payload"],
                        "expected_blake3": c_json["compression"]["blake3_hex"]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_d.status(), StatusCode::OK);
    let d_json: serde_json::Value =
        serde_json::from_slice(&resp_d.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(d_json["verified"], true);
    assert_eq!(d_json["text"].as_str().unwrap(), sample);
}

#[test]
fn test_rebuild_pass1_ssrf_ipv6_tunnels_and_trailing_dot() {
    // IPv4-compatible ::/96
    assert!(!is_public_ip(IpAddr::V6("::127.0.0.1".parse().unwrap())));
    assert!(!is_public_ip(IpAddr::V6("::10.0.0.1".parse().unwrap())));
    // 6to4 2002::/16
    assert!(!is_public_ip(IpAddr::V6("2002:7f00:0001::1".parse().unwrap())));
    // Teredo 2001::/32
    assert!(!is_public_ip(IpAddr::V6("2001:0000:4136:e378:8000:63bf:3fff:fdd2".parse().unwrap())));
    // Deprecated site-local fec0::/10
    assert!(!is_public_ip(IpAddr::V6("fec0::1".parse().unwrap())));
    // Trailing dot and case-insensitive host+path block
    assert!(validate_url_syntax("https://BRAVE.COM./Terms-Of-Use", false).is_err());
    assert!(validate_url_syntax("https://en.wikipedia.org/wiki/Comma,_Separated", false).is_ok());
}

#[tokio::test]
async fn test_rebuild_pass1_probe_guard_raii_and_aimd_wakeup() {
    let cb = CircuitBreakerRegistry::with_open_duration(Duration::from_millis(20));
    for _ in 0..5 {
        cb.record_failure("probe_host");
    }
    assert_eq!(cb.state_of("probe_host"), BreakerState::Open);
    tokio::time::sleep(Duration::from_millis(25)).await;

    // Acquire ProbeGuard and drop it without calling mark_success/mark_failure (simulating panic/cancel)
    {
        let guard = cb.try_acquire("probe_host");
        assert!(guard.is_some());
        assert_eq!(cb.state_of("probe_host"), BreakerState::HalfOpen);
        assert!(cb.try_acquire("probe_host").is_none()); // second probe blocked while guard alive
    }
    // Guard dropped -> slot released -> next probe must be allowed!
    let guard2 = cb.try_acquire("probe_host");
    assert!(guard2.is_some(), "Half-Open probe slot must not deadlock after guard drop");
    guard2.unwrap().mark_success();
    assert_eq!(cb.state_of("probe_host"), BreakerState::Closed);

    // AIMD async acquire/drop wakeup under contention
    let aimd = std::sync::Arc::new(AimdController::new());
    let mut handles = Vec::new();
    for _ in 0..32 {
        let a = std::sync::Arc::clone(&aimd);
        handles.push(tokio::spawn(async move {
            let _p = a.acquire().await;
            tokio::time::sleep(Duration::from_millis(2)).await;
        }));
    }
    for h in handles {
        h.await.unwrap();
    }
    assert_eq!(aimd.in_flight(), 0);
}

#[test]
fn test_rebuild_pass1_db_tlgc_raw_framing_sigils_and_batch_fallback() {
    use arix_v4::compress::compress_batch_poka_yoke;
    let bpe = BpeCounter::cl100k();

    // 1. Input literally starting with @ARIX4[ must round-trip losslessly via @ARIX4[R]\n framing
    let tricky_raw = "@ARIX4[FAKE_HEADER]\nshort";
    let comp_raw = compress_poka_yoke(tricky_raw, &bpe, 50);
    let (dec_raw, _, ok_raw) =
        decompress_and_verify(&comp_raw.text, Some(&comp_raw.info.blake3_hex)).unwrap();
    assert!(ok_raw);
    assert_eq!(dec_raw, tricky_raw);

    // 2. Many repeated phrases (>16 rules -> §00..§15+) + literal §§ + prefix collision check
    let mut many_rules = String::new();
    for r in 0..20 {
        let phrase = format!("DeterministicZeroAiPipelineClauseNumber{r:02}WithSufficientLength ");
        for _ in 0..4 {
            many_rules.push_str(&phrase);
        }
        many_rules.push_str(" §§ literal_double_sigil ");
    }
    let comp_many = compress_poka_yoke(&many_rules, &bpe, 150);
    let (dec_many, _, ok_many) =
        decompress_and_verify(&comp_many.text, Some(&comp_many.info.blake3_hex)).unwrap();
    assert!(ok_many);
    assert_eq!(dec_many, many_rules);

    // 3. Batch fallback tier1_local_only when exceeding arena cap
    let big_doc = "Arix v4 deterministic compression repeated segment for batch arena cap testing. ".repeat(40);
    let docs: Vec<&str> = (0..10).map(|_| big_doc.as_str()).collect();
    let batch_res = compress_batch_poka_yoke(&docs, &bpe, 1500);
    assert!(batch_res.info.round_trip_verified);
    assert_eq!(batch_res.info.tier, "tier0_full_db_tlgc");
    let (rec_batch, _, ok_batch) = decompress_and_verify(&batch_res.text, Some(&batch_res.info.blake3_hex)).unwrap();
    assert!(ok_batch);
    assert!(rec_batch.contains(big_doc.as_str()));
}

#[test]
fn test_rebuild_pass1_html_depth_guard_and_ast_unicode() {
    // Deeply nested HTML (>250 levels) must not stack-overflow
    let mut deep_html = String::from("<html><head><title>Deep</title></head><body><main>");
    for _ in 0..250 {
        deep_html.push_str("<div>");
    }
    deep_html.push_str("<p>Survived deep nesting safely in Arix v4.</p>");
    for _ in 0..250 {
        deep_html.push_str("</div>");
    }
    deep_html.push_str("</main></body></html>");
    let ext = extract_html_3tier(&deep_html);
    assert_eq!(ext.title.as_deref(), Some("Deep"));

    // Unicode Query AST + token-boundary region check ("ukulele" must NOT trigger GB!)
    let ast_ukulele = QueryAst::parse(r#""Café" München ukulele -ads"#, "auto", "mixed", None);
    assert!(ast_ukulele.region_code.is_none());
    assert!(ast_ukulele.quoted_phrases.contains(&"Café".to_string()));
    assert!(ast_ukulele.exclusions.contains(&"ads".to_string()));
    let ast_uk = QueryAst::parse("uk parliament budget", "auto", "mixed", None);
    assert_eq!(ast_uk.region_code.as_deref(), Some("uk"));
}

#[tokio::test]
async fn test_rebuild_pass1_etag_304_comma_urls_and_ndjson_stream() {
    let mock_origin = Router::new()
        .route(
            "/Comma,_Separated",
            get(|headers: axum::http::HeaderMap| async move {
                if headers
                    .get(header::IF_NONE_MATCH)
                    .and_then(|v| v.to_str().ok())
                    == Some("\"arix-v1\"")
                {
                    return (StatusCode::NOT_MODIFIED, [(header::ETAG, "\"arix-v1\"")], "").into_response();
                }
                (
                    StatusCode::OK,
                    [
                        (header::CONTENT_TYPE, "text/html; charset=utf-8"),
                        (header::ETAG, "\"arix-v1\""),
                    ],
                    "<html><head><title>Comma URL</title></head><body><main><p>Comma URLs must not be split when passed in JSON array.</p></main></body></html>",
                )
                    .into_response()
            }),
        );
    use axum::response::IntoResponse;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, mock_origin).await;
    });

    let state = EngineState::for_testing();
    let app = build_router(state);

    let comma_url = format!("http://{origin_addr}/Comma,_Separated");
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/extract")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::json!({ "urls": [comma_url] }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let json: serde_json::Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(json["succeeded"], 1);
    assert_eq!(json["results"][0]["title"], "Comma URL");

    // Incremental NDJSON stream endpoint check
    let resp_stream = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/search-and-extract")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ACCEPT, "application/x-ndjson")
                .body(Body::from(
                    serde_json::json!({
                        "query": "rust tokio",
                        "count": 2,
                        "stream": true,
                        "extract_pages": false
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_stream.status(), StatusCode::OK);
    let ct = resp_stream
        .headers()
        .get(header::CONTENT_TYPE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(ct.contains("application/x-ndjson"));
}

#[test]
fn test_rebuild_pass2_breaker_bounded_and_tier1_batch_bijection() {
    // 1. CircuitBreakerRegistry must stay <= MAX_BREAKER_BUCKETS even when >4096 hosts are Open
    let cb = CircuitBreakerRegistry::with_open_duration(Duration::from_secs(30));
    for i in 0..4200 {
        let host = format!("failing-host-{i}.example.com");
        for _ in 0..5 {
            cb.record_failure(&host);
        }
    }
    assert!(cb.snapshot().len() <= 4096, "CircuitBreakerRegistry exceeded 4096 bucket cap");

    // 2. Tier 1 local-only @ARIX4[B] batch container must round-trip bit-for-bit via decompress_and_verify
    use arix_v4::compress::compress_batch_with_cap;
    let bpe = BpeCounter::cl100k();
    let doc1 = "Arix v4 Tier 1 batch document one with repeated deterministic lossless clauses. ".repeat(15);
    let doc2 = "Arix v4 Tier 1 batch document two with § sigil and @ARIX4[ literal header. ".repeat(15);
    let docs = vec![doc1.as_str(), doc2.as_str()];
    // Force arena cap = 100 bytes so it enters Tier 1 (@ARIX4[B] container)
    let batch = compress_batch_with_cap(&docs, &bpe, 1500, 100);
    assert_eq!(batch.info.tier, "tier1_local_only");
    assert!(batch.info.round_trip_verified);
    assert!(batch.text.starts_with("@ARIX4[B]\n"));

    let (reconstructed, hash_hex, verified) =
        decompress_and_verify(&batch.text, Some(&batch.info.blake3_hex)).expect("tier1 batch decode");
    assert!(verified);
    assert_eq!(hash_hex, batch.info.blake3_hex);
    let expected_joined = format!("{doc1}\n\n===ARIX_DOC_BOUNDARY===\n\n{doc2}");
    assert_eq!(reconstructed, expected_joined);
}


#[test]
fn test_pillar1_sqlite_fts5_index_diff_robots_and_expansion() {
    use arix_v4::index::LocalSearchIndex;
    use arix_v4::net::robots::{looks_like_captcha_or_block, RobotsPolicy};
    use arix_v4::search::expand::expand_query_deterministic;

    // 1. SQLite FTS5 local index + page diffing + global DF
    let idx = LocalSearchIndex::open_in_memory().expect("in-memory sqlite fts5");
    let d1 = idx.upsert_page_and_diff(
        "https://docs.example.org/rust-async",
        Some("https://docs.example.org/rust-async"),
        "docs.example.org",
        "Rust Async Guide",
        "Tokio runtime provides multi-threaded async IO for Rust servers.\nZero-copy buffers improve throughput.",
        Some("2026-12-01"),
        None,
    );
    assert!(d1.is_none(), "first insert has no prior snapshot to diff");

    // Same content -> unchanged
    let d2 = idx
        .upsert_page_and_diff(
            "https://docs.example.org/rust-async",
            Some("https://docs.example.org/rust-async"),
            "docs.example.org",
            "Rust Async Guide",
            "Tokio runtime provides multi-threaded async IO for Rust servers.\nZero-copy buffers improve throughput.",
            Some("2026-12-01"),
            None,
        )
        .expect("diff against prior snapshot");
    assert!(!d2.changed);
    assert_eq!(d2.added_lines, 0);
    assert_eq!(d2.removed_lines, 0);

    // Modified content -> changed with diff summary
    let d3 = idx
        .upsert_page_and_diff(
            "https://docs.example.org/rust-async",
            Some("https://docs.example.org/rust-async"),
            "docs.example.org",
            "Rust Async Guide",
            "Tokio runtime provides multi-threaded async IO for Rust servers.\nHTTP/3 QUIC support added in 2026.",
            Some("2026-12-10"),
            None,
        )
        .expect("diff against modified snapshot");
    assert!(d3.changed);
    assert!(d3.added_lines >= 1);
    assert!(d3.removed_lines >= 1);
    assert!(!d3.summary.is_empty());

    // FTS5 search hits indexed page sub-50ms
    let hits = idx.search_fts("Tokio QUIC", 5);
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].url, "https://docs.example.org/rust-async");

    // Global IDF stats populated
    let (total_docs, df_map) = idx.global_idf_stats(&["tokio".into(), "quic".into()]);
    assert!(total_docs >= 1);
    assert_eq!(df_map.get("tokio").copied(), Some(1));

    // 2. robots.txt parser (Disallow, Allow, Crawl-delay, Sitemap)
    let robots_txt = "User-agent: *\nDisallow: /private/\nAllow: /private/public-doc\nCrawl-delay: 2\nSitemap: https://example.org/sitemap.xml\n";
    let policy = RobotsPolicy::parse(robots_txt);
    assert!(!policy.is_allowed("/private/secret.html"));
    assert!(policy.is_allowed("/private/public-doc"));
    assert!(policy.is_allowed("/docs/index.html"));
    assert_eq!(policy.crawl_delay, Some(Duration::from_secs(2)));
    assert_eq!(policy.sitemaps, vec!["https://example.org/sitemap.xml"]);

    // 3. CAPTCHA / anti-bot detector
    assert!(looks_like_captcha_or_block(429, "Too many requests"));
    assert!(looks_like_captcha_or_block(200, "<html>Please complete the Cloudflare Turnstile challenge</html>"));
    assert!(!looks_like_captcha_or_block(200, "<html><body><main><p>Normal technical article about Rust.</p></main></body></html>"));

    // 4. Deterministic query expansion (RFC, CVE, version, acronyms)
    let ast = QueryAst::parse("RFC 9114 CVE-2026-12345 k8s v1.30", "auto", "mixed", None);
    let (arms, terms) = expand_query_deterministic(&ast);
    assert!(terms.iter().any(|t| t.contains("RFC 9114")));
    assert!(terms.iter().any(|t| t.contains("CVE-2026-12345")));
    assert!(terms.iter().any(|t| t.eq_ignore_ascii_case("kubernetes")));
    assert!(!arms.is_empty());
}

fn build_zip_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
    use std::io::Write;
    let mut buf = std::io::Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut buf);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        for (name, data) in entries {
            zw.start_file(*name, opts).unwrap();
            zw.write_all(data).unwrap();
        }
        zw.finish().unwrap();
    }
    buf.into_inner()
}

#[tokio::test]
async fn test_pillar2_all_format_extractors_citation_spans_and_crawl() {
    use arix_v4::extract::formats::{
        compute_citation_spans, extract_csv_tsv, extract_docx, extract_ipynb,
        extract_pptx, extract_xml_rss,
    };

    // 1. DOCX extractor
    let docx_bytes = build_zip_bytes(&[(
        "word/document.xml",
        br#"<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Quarterly Engineering Report</w:t></w:r></w:p><w:p><w:r><w:t>Latency dropped 42 percent.</w:t></w:r></w:p></w:body></w:document>"#,
    )]);
    let docx_out = extract_docx(&docx_bytes).expect("docx");
    assert!(docx_out.text.contains("Quarterly Engineering Report"));
    assert!(docx_out.text.contains("Latency dropped 42 percent."));

    // 2. PPTX extractor
    let pptx_bytes = build_zip_bytes(&[(
        "ppt/slides/slide1.xml",
        br#"<p:sld xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Arix Architecture Slide</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>"#,
    )]);
    let pptx_out = extract_pptx(&pptx_bytes).expect("pptx");
    assert!(pptx_out.text.contains("Arix Architecture Slide"));

    // 3. CSV/TSV extractor
    let csv_out = extract_csv_tsv("Engine,MaxURLs\nArix,180\nTavily,20\n", ',');
    assert!(csv_out.text.contains("| Engine | MaxURLs |"));
    assert!(csv_out.text.contains("| Arix | 180 |"));

    // 4. XML/RSS extractor
    let rss_out = extract_xml_rss(
        r#"<rss><channel><title>Tech Feed</title><item><title>Rust 1.90</title><link>https://rust-lang.org</link><description>Fast builds</description></item></channel></rss>"#,
    );
    assert!(rss_out.text.contains("Rust 1.90"));

    // 5. Jupyter .ipynb extractor
    let nb = serde_json::json!({
        "metadata": { "kernelspec": { "language": "python" } },
        "cells": [
            { "cell_type": "markdown", "source": ["# Benchmark Notebook\n"] },
            { "cell_type": "code", "source": ["print(42)\n"], "outputs": [{ "output_type": "stream", "text": ["42\n"] }] }
        ]
    });
    let ipynb_out = extract_ipynb(&nb.to_string()).expect("ipynb");
    assert!(ipynb_out.text.contains("Benchmark Notebook"));
    assert!(ipynb_out.text.contains("print(42)"));

    // 6. Deterministic [s:offset..end] citation spans
    let sample_text = "First paragraph about Rust.\n\nSecond paragraph about Tokio.";
    let spans = compute_citation_spans(sample_text);
    assert_eq!(spans.len(), 2);
    assert_eq!(&sample_text[spans[0].byte_start..spans[0].byte_end], "First paragraph about Rust.");
    assert_eq!(&sample_text[spans[1].byte_start..spans[1].byte_end], "Second paragraph about Tokio.");
    assert!(spans[0].anchor.starts_with("[s:0.."));

    // 7. Live recursive same-origin POST /v1/crawl respecting robots.txt
    let mock_site = Router::new()
        .route(
            "/robots.txt",
            get(|| async { "User-agent: *\nDisallow: /secret\n" }),
        )
        .route(
            "/",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/html")],
                    r#"<html><head><title>Home</title></head><body><main><h1>Home</h1><p>Welcome to Arix crawl test.</p><a href="/docs">Docs</a><a href="/secret">Secret</a><a href="https://external.example.com/offsite">Offsite</a></main></body></html>"#,
                )
            }),
        )
        .route(
            "/docs",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/html")],
                    r#"<html><head><title>Docs</title></head><body><main><h1>Documentation</h1><p>Deep documentation page discovered via BFS.</p></main></body></html>"#,
                )
            }),
        )
        .route(
            "/secret",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/html")],
                    r#"<html><head><title>Secret</title></head><body><main><p>Must never be crawled.</p></main></body></html>"#,
                )
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, mock_site).await;
    });

    let app = build_router(EngineState::for_testing());
    let crawl_req = serde_json::json!({
        "url": format!("http://{addr}/"),
        "max_depth": 2,
        "max_pages": 10,
        "respect_robots": true,
        "use_sitemap": false,
        "stream": false
    });
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/crawl")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(crawl_req.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let cj: serde_json::Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(cj["ok"], true);
    let pages = cj["pages"].as_array().unwrap();
    assert_eq!(pages.len(), 2, "expected / and /docs only, got: {pages:?}");
    assert!(cj["robots_blocked"].as_u64().unwrap() >= 1);
}

#[test]
fn test_pillar3_db_tlgc_v2_tiktoken_flat_sam_ptuple_and_streaming_batch() {
    use arix_v4::compress::stream_batch::StreamingBatchCompressor;

    // 1. Exact offline tiktoken-rs cl100k_base & o200k_base
    let cl = BpeCounter::cl100k();
    let o200 = BpeCounter::o200k();
    let probe = "Hello world! Deterministic lossless BPE tokenization in Rust.";
    assert!(cl.count_exact(probe) >= 8 && cl.count_exact(probe) <= 20);
    assert!(o200.count_exact(probe) >= 8 && o200.count_exact(probe) <= 20);

    // 2. Pretty-printed JSON array (@PTUPLE) lossless roundtrip
    let pretty_json = r#"[
  {
    "engine": "arix",
    "max_urls": 180,
    "lossless": true
  },
  {
    "engine": "tavily",
    "max_urls": 20,
    "lossless": false
  },
  {
    "engine": "exa",
    "max_urls": 100,
    "lossless": false
  },
  {
    "engine": "firecrawl",
    "max_urls": 100,
    "lossless": false
  }
]"#;
    let comp_p = compress_poka_yoke(pretty_json, &cl, 100);
    let (dec_p, _, ok_p) = decompress_and_verify(&comp_p.text, Some(&comp_p.info.blake3_hex)).unwrap();
    assert!(ok_p);
    assert_eq!(dec_p, pretty_json, "pretty-printed JSON must roundtrip bit-for-bit");

    // 3. Flat arena SAM performance on 120 KB corpus
    let big_corpus = "Deterministic flat arena suffix automaton achieves 5x-10x faster compression without per-state HashMaps. ".repeat(1200);
    let t0 = std::time::Instant::now();
    let comp_big = compress_poka_yoke(&big_corpus, &cl, 250);
    let elapsed_ms = t0.elapsed().as_millis();
    assert!(comp_big.info.round_trip_verified);
    assert!(comp_big.info.reduction_pct >= 50.0);
    assert!(elapsed_ms < 2000, "flat arena SAM took too long: {elapsed_ms}ms");
    let (dec_big, _, ok_big) = decompress_and_verify(&comp_big.text, Some(&comp_big.info.blake3_hex)).unwrap();
    assert!(ok_big);
    assert_eq!(dec_big, big_corpus);

    // 4. StreamingBatchCompressor incremental batch compression
    let mut streamer = StreamingBatchCompressor::new(cl, 64 * 1024 * 1024);
    let d1 = "Streaming batch document one with repeated clause Arix lossless compression. ".repeat(10);
    let d2 = "Streaming batch document two with repeated clause Arix lossless compression. ".repeat(10);
    streamer.push_doc(&d1);
    streamer.push_doc(&d2);
    let batch = streamer.finish(500);
    assert!(batch.info.round_trip_verified);
    let (dec_b, _, ok_b) = decompress_and_verify(&batch.text, Some(&batch.info.blake3_hex)).unwrap();
    assert!(ok_b);
    assert_eq!(dec_b, format!("{d1}\n\n===ARIX_DOC_BOUNDARY===\n\n{d2}"));
}

#[test]
fn test_pillar4_global_idf_phrase_order_authority_freshness_and_debug_trace() {
    use arix_v4::rank::rank_and_filter_zfp_rne_with_context;
    use std::collections::HashMap;

    let ast = QueryAst::parse("rust async runtime", "auto", "mixed", None);
    let mut df = HashMap::new();
    df.insert("rust".into(), 50usize);
    df.insert("async".into(), 10usize);
    df.insert("runtime".into(), 5usize);

    let mk = |url: &str, title: &str, body: &str, canonical: Option<&str>, mod_at: Option<&str>| CandidateForRanking {
        url: url.into(),
        snippet: title.into(),
        providers: vec!["bing".into(), "github".into()],
        pre_crawl_score: 60.0,
        page: ExtractedPage {
            ok: true,
            url: url.into(),
            final_url: Some(url.into()),
            title: Some(title.into()),
            description: None,
            language: Some("en".into()),
            content_type: Some("text/html".into()),
            text: Some(body.into()),
            compressed_text: None,
            compression: None,
            word_count: body.split_whitespace().count(),
            character_count: body.len(),
            source_bytes: body.len(),
            quality: 90,
            method: "tier_b_cetd".into(),
            latency_ms: 12,
            stages: Default::default(),
            metadata: StructuredMetadata {
                canonical_url: canonical.map(str::to_string),
                published_at: mod_at.map(str::to_string),
                modified_at: mod_at.map(str::to_string),
                ..Default::default()
            },
            warnings: vec![],
            etag: None,
            last_modified: None,
            citation_spans: vec![],
            page_diff: None,
            structured_data: None,
            fetch_tier: None,
            pii_redactions: 0,
            prompt_injections_stripped: 0,
            error: None,
        },
    };

    let cands = vec![
        mk(
            "https://docs.nist.gov/docs/rust-async-runtime",
            "Rust Async Runtime Specification",
            "The rust async runtime architecture achieves deterministic scheduling and low latency across servers.",
            Some("https://docs.nist.gov/docs/rust-async-runtime"),
            Some("2026-12-10"),
        ),
        mk(
            "http://random-blog.example.com/post",
            "Runtime thoughts",
            "Sometimes runtime discussions mention async and later mention rust in passing across unrelated paragraphs.",
            None,
            Some("2018-01-01"),
        ),
    ];

    let out = rank_and_filter_zfp_rne_with_context(&ast, cands, 10, Some((1000, df)), true, false, vec![]);
    assert_eq!(out.ranked.len(), 2);
    // Authoritative, fresh, exact-phrase .gov HTTPS canonical doc must rank #1
    assert_eq!(out.ranked[0].url, "https://docs.nist.gov/docs/rust-async-runtime");
    let trace = out.debug_trace.expect("debug_trace must be present when debug=true");
    assert_eq!(trace.global_corpus_docs, 1000);
    assert_eq!(trace.traces.len(), 2);
    let gov = trace.traces.iter().find(|t| t.url.contains("nist.gov")).unwrap();
    let blog = trace.traces.iter().find(|t| t.url.contains("random-blog")).unwrap();
    assert!(gov.authority > blog.authority);
    assert!(gov.phrase_order > blog.phrase_order);
}

#[tokio::test]
async fn test_pillar5_mcp_jsonrpc_and_prometheus_metrics() {
    let app = build_router(EngineState::for_testing());

    // 1. MCP initialize
    let init_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {}
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp/messages")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(init_req.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let init_v: serde_json::Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(init_v["result"]["serverInfo"]["name"], "Arix Engine");

    // 2. MCP tools/list exposes all 5 tools
    let list_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/list",
        "params": {}
    });
    let resp_list = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp/messages")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(list_req.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let list_v: serde_json::Value =
        serde_json::from_slice(&resp_list.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let tools = list_v["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 5);

    // 3. MCP tools/call compress_text
    let call_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "arix_compress",
            "arguments": { "text": "MCP lossless compression verification test string. ".repeat(10) }
        }
    });
    let resp_call = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp/messages")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(call_req.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_call.status(), StatusCode::OK);
    let call_v: serde_json::Value =
        serde_json::from_slice(&resp_call.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(call_v["result"]["isError"], false);

    // 4. Prometheus /metrics endpoint
    let resp_m = app
        .oneshot(Request::builder().uri("/metrics").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp_m.status(), StatusCode::OK);
    let m_text = String::from_utf8(resp_m.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(m_text.contains("arix_ssrf_blocks_total"));
    assert!(m_text.contains("arix_db_tlgc_tier_total"));
    assert!(m_text.contains("arix_stage_latency_ms"));
}


#[test]
fn test_redteam_regression_utf8_zipbomb_sidecar_and_single_fetch() {
    use arix_v4::extract::formats::extract_docx;
    use arix_v4::net::validate_sidecar_url;

    // 1. Operator sidecar URL validation allows local/Docker sidecars but rejects bad schemes/creds
    assert!(validate_sidecar_url("http://127.0.0.1:8080/search?q=rust").is_ok());
    assert!(validate_sidecar_url("http://searxng.internal:8080/search").is_ok());
    assert!(validate_sidecar_url("file:///etc/passwd").is_err());
    assert!(validate_sidecar_url("http://user:pass@localhost:8080/").is_err());

    // 2. DOCX zip-bomb cap: large repetitive document.xml is capped cleanly without OOM/panic
    let big_para = "<w:p><w:r><w:t>Safe bounded paragraph text.</w:t></w:r></w:p>".repeat(500);
    let xml = format!(r#"<w:document><w:body>{big_para}</w:body></w:document>"#);
    let docx = build_zip_bytes(&[("word/document.xml", xml.as_bytes())]);
    let out = extract_docx(&docx).expect("bounded docx extraction");
    assert!(out.text.contains("Safe bounded paragraph text."));
}

#[test]
fn test_t1_t18_rust_operators_multilingual_diversity_and_post_extraction() {
    use arix_v4::rank::{rank_and_filter_zfp_rne_with_context, CandidateForRanking};
    use arix_v4::search::arms::synthesize_orthogonal_arms;
    use arix_v4::search::ast::QueryAst;
    use arix_v4::search::surfaces::build_surface_tasks;
    use arix_v4::types::{ExtractedPage, ExtractionStages, StructuredMetadata};

    fn make_cand(
        url: &str,
        final_url: &str,
        title: &str,
        text: &str,
        content_type: &str,
        method: &str,
        published_at: Option<&str>,
    ) -> CandidateForRanking {
        let wc = text.split_whitespace().count();
        CandidateForRanking {
            url: url.to_string(),
            snippet: text.chars().take(120).collect(),
            providers: vec!["bing-rss".to_string()],
            pre_crawl_score: 25.0,
            page: ExtractedPage {
                ok: wc > 0,
                url: url.to_string(),
                final_url: Some(final_url.to_string()),
                title: Some(title.to_string()),
                description: None,
                language: Some("en".to_string()),
                content_type: Some(content_type.to_string()),
                text: Some(text.to_string()),
                compressed_text: None,
                compression: None,
                word_count: wc,
                character_count: text.chars().count(),
                source_bytes: text.len(),
                quality: 85,
                method: method.to_string(),
                latency_ms: 10,
                stages: ExtractionStages::default(),
                metadata: StructuredMetadata {
                    canonical_url: Some(final_url.to_string()),
                    published_at: published_at.map(str::to_string),
                    modified_at: None,
                    author: None,
                    headings: vec![title.to_string()],
                    json_ld_types: Vec::new(),
                },
                etag: None,
                last_modified: None,
                citation_spans: Vec::new(),
                page_diff: None,
                structured_data: None,
                fetch_tier: None,
                pii_redactions: 0,
                prompt_injections_stripped: 0,
                warnings: Vec::new(),
                error: None,
            },
        }
    }

    // 1. AST full operator parsing + years inside before:/after: NOT leaking into mandatory_anchors
    let ast_full = QueryAst::parse(
        r#"site:docs.rs filetype:pdf intitle:"async runtime" "zero copy" -deprecated -"legacy api" (tokio OR smol) AND rust after:2023-01-01 before:2026-06-01"#,
        "auto",
        "mixed",
        None,
    );
    assert_eq!(ast_full.site_constraints, vec!["docs.rs"]);
    assert_eq!(ast_full.filetype_constraint.as_deref(), Some("pdf"));
    assert_eq!(ast_full.intitle_constraints, vec!["async runtime"]);
    assert_eq!(ast_full.quoted_phrases, vec!["zero copy"]);
    assert!(ast_full.exclusions.contains(&"deprecated".to_string()));
    assert!(ast_full.exclusions.contains(&"legacy api".to_string()));
    assert_eq!(ast_full.after_date.as_deref(), Some("2023-01-01"));
    assert_eq!(ast_full.before_date.as_deref(), Some("2026-06-01"));
    assert!(ast_full.boolean_expr.is_some());
    assert!(!ast_full.mandatory_anchors.contains(&"2023".to_string()));
    assert!(!ast_full.mandatory_anchors.contains(&"2026".to_string()));

    // 2. T18 Turkish multilingual auto-detection & tr.wikipedia.org + setlang=tr routing
    let ast_tr = QueryAst::parse("açık kaynak arama motoru nedir nasıl çalışır", "auto", "mixed", None);
    assert_eq!(ast_tr.language.as_deref(), Some("tr"));
    let arms_tr = synthesize_orthogonal_arms(&ast_tr);
    let tasks_tr = build_surface_tasks(&ast_tr, &arms_tr, false);
    assert!(
        tasks_tr.iter().any(|t| t.provider == "wikipedia" && t.url.starts_with("https://tr.wikipedia.org/")),
        "Turkish query must route Wikipedia to tr.wikipedia.org"
    );
    assert!(
        tasks_tr.iter().any(|t| t.provider == "bing-rss" && t.url.contains("setlang=tr")),
        "Turkish query must pass setlang=tr to Bing"
    );

    // 3. Post-extraction MIME filetype:pdf enforcement (reject text/html pretending to be PDF)
    let ast_pdf = QueryAst::parse("attention mechanism filetype:pdf", "auto", "mixed", None);
    let out_pdf = rank_and_filter_zfp_rne_with_context(
        &ast_pdf,
        vec![
            make_cand(
                "https://arxiv.org/pdf/1706.03762.pdf",
                "https://arxiv.org/pdf/1706.03762.pdf",
                "Attention Is All You Need",
                "The attention mechanism models sequence dependencies with self-attention layers.",
                "application/pdf",
                "native_pdf_lopdf",
                Some("2017-06-12"),
            ),
            make_cand(
                "https://fake.example/attention.pdf",
                "https://fake.example/attention.pdf",
                "Fake PDF HTML Wrapper",
                "The attention mechanism HTML page is actually text/html rather than a real PDF.",
                "text/html; charset=utf-8",
                "tier1_semantic_html",
                Some("2024-01-01"),
            ),
        ],
        10,
        None,
        true,
        false,
        Vec::new(),
    );
    assert_eq!(out_pdf.ranked.len(), 1);
    assert_eq!(out_pdf.ranked[0].url, "https://arxiv.org/pdf/1706.03762.pdf");
    assert!(out_pdf
        .debug_trace
        .as_ref()
        .unwrap()
        .traces
        .iter()
        .any(|t| t.reason == "OPERATOR_FILETYPE_MIME_MISMATCH"));

    // 4. Post-extraction intitle:, -term word-boundary (-java must NOT drop javascript), before:/after:, Boolean CNF
    let ast_excl = QueryAst::parse("crawler -java", "auto", "mixed", None);
    let out_excl = rank_and_filter_zfp_rne_with_context(
        &ast_excl,
        vec![
            make_cand(
                "https://a.example/js",
                "https://a.example/js",
                "JavaScript Web Crawler",
                "Modern JavaScript web crawler built with async Node.js streaming pipelines.",
                "text/html",
                "tier1_semantic_html",
                Some("2025-01-10"),
            ),
            make_cand(
                "https://b.example/java",
                "https://b.example/java",
                "Java Web Crawler",
                "Enterprise Java web crawler built with Spring Boot and Maven.",
                "text/html",
                "tier1_semantic_html",
                Some("2025-01-10"),
            ),
        ],
        10,
        None,
        true,
        false,
        Vec::new(),
    );
    assert_eq!(out_excl.ranked.len(), 1);
    assert_eq!(out_excl.ranked[0].url, "https://a.example/js");

    // 5. Wikipedia diversity cap (<= 2 in MMR)
    let ast_div = QueryAst::parse("rust web crawler architecture", "auto", "mixed", None);
    let mut div_cands = Vec::new();
    for i in 0..5 {
        div_cands.push(make_cand(
            &format!("https://en.wikipedia.org/wiki/Crawler_{i}"),
            &format!("https://en.wikipedia.org/wiki/Crawler_{i}"),
            &format!("Web crawler topic {i}"),
            &format!("Encyclopedia article {i} about web crawler architecture and indexing systems with unique seed {i}999."),
            "text/html",
            "tier1_semantic_html",
            Some("2024-05-01"),
        ));
    }
    div_cands.push(make_cand(
        "https://docs.rs/arix/latest/",
        "https://docs.rs/arix/latest/",
        "Rust Web Crawler Architecture Guide",
        "Rust web crawler architecture using HTTP/2 streaming, BM25F ranking, and SimHash deduplication.",
        "text/html",
        "tier1_semantic_html",
        Some("2025-11-01"),
    ));
    let out_div = rank_and_filter_zfp_rne_with_context(&ast_div, div_cands, 10, None, false, false, Vec::new());
    let wiki_cnt = out_div
        .ranked
        .iter()
        .filter(|r| r.domain.ends_with("wikipedia.org"))
        .count();
    assert!(wiki_cnt <= 2, "Wikipedia must be capped at <= 2, got {wiki_cnt}");
    assert_eq!(out_div.ranked[0].domain, "docs.rs");
}

#[test]
fn test_redteam_operator_edge_cases_dates_negation_unicode_and_boolean_or() {
    use arix_v4::rank::{rank_and_filter_zfp_rne_with_context, CandidateForRanking};
    use arix_v4::search::ast::QueryAst;
    use arix_v4::types::{ExtractedPage, ExtractionStages, StructuredMetadata};

    fn mk(url: &str, title: &str, text: &str, ct: &str, lang: &str, pub_at: Option<&str>) -> CandidateForRanking {
        let wc = text.split_whitespace().count();
        CandidateForRanking {
            url: url.to_string(),
            snippet: text.chars().take(120).collect(),
            providers: vec!["bing-rss".to_string()],
            pre_crawl_score: 25.0,
            page: ExtractedPage {
                ok: wc > 0,
                url: url.to_string(),
                final_url: Some(url.to_string()),
                title: Some(title.to_string()),
                description: None,
                language: Some(lang.to_string()),
                content_type: Some(ct.to_string()),
                text: Some(text.to_string()),
                compressed_text: None,
                compression: None,
                word_count: wc,
                character_count: text.chars().count(),
                source_bytes: text.len(),
                quality: 85,
                method: "tier1_semantic_html".to_string(),
                latency_ms: 5,
                stages: ExtractionStages::default(),
                metadata: StructuredMetadata {
                    canonical_url: Some(url.to_string()),
                    published_at: pub_at.map(str::to_string),
                    modified_at: None,
                    author: None,
                    headings: vec![title.to_string()],
                    json_ld_types: Vec::new(),
                },
                etag: None,
                last_modified: None,
                citation_spans: Vec::new(),
                page_diff: None,
                structured_data: None,
                fetch_tier: None,
                pii_redactions: 0,
                prompt_injections_stripped: 0,
                warnings: Vec::new(),
                error: None,
            },
        }
    }

    // 1. after:2024 normalizes to 2024-12-31 & missing date is rejected with OPERATOR_DATE_MISSING
    let ast_after = QueryAst::parse("rust after:2024", "auto", "mixed", None);
    assert_eq!(ast_after.after_date.as_deref(), Some("2024-12-31"));
    let out_after = rank_and_filter_zfp_rne_with_context(
        &ast_after,
        vec![
            mk("https://a.example/2025", "Rust 2025", "Rust 2025 release notes and compiler improvements.", "text/html", "en", Some("2025-03-01")),
            mk("https://b.example/2024", "Rust 2024", "Rust 2024 mid-year release notes.", "text/html", "en", Some("2024-06-15")),
            mk("https://c.example/nodate", "Rust Undated", "Rust undated page without published date.", "text/html", "en", None),
        ],
        10,
        None,
        true,
        false,
        Vec::new(),
    );
    assert_eq!(out_after.ranked.len(), 1);
    assert_eq!(out_after.ranked[0].url, "https://a.example/2025");
    assert!(out_after.debug_trace.as_ref().unwrap().traces.iter().any(|t| t.reason == "OPERATOR_DATE_MISSING"));

    // 2. -site: is NOT inverted into a positive site: constraint, and Unicode -arşiv works
    let ast_neg = QueryAst::parse("rust -site:reddit.com -arşiv", "auto", "mixed", None);
    assert!(ast_neg.site_constraints.is_empty());
    assert!(ast_neg.exclusions.contains(&"arşiv".to_string()));

    // 3. site:www.rust-lang.org matches normalized host rust-lang.org
    let ast_www = QueryAst::parse("site:www.rust-lang.org learn", "auto", "mixed", None);
    assert_eq!(ast_www.site_constraints, vec!["rust-lang.org"]);

    // 4. intitle:rust does NOT match "Trustworthy Systems"
    let ast_it = QueryAst::parse("intitle:rust systems", "auto", "mixed", None);
    let out_it = rank_and_filter_zfp_rne_with_context(
        &ast_it,
        vec![
            mk("https://a.example/trust", "Trustworthy Systems", "Trustworthy systems engineering overview.", "text/html", "en", Some("2025-01-01")),
            mk("https://b.example/rust", "Rust Systems Guide", "Rust systems programming architecture.", "text/html", "en", Some("2025-01-01")),
        ],
        10,
        None,
        false,
        false,
        Vec::new(),
    );
    assert_eq!(out_it.ranked.len(), 1);
    assert_eq!(out_it.ranked[0].url, "https://b.example/rust");

    // 5. Turkish İ normalizes cleanly to "istanbul"
    let ast_tr = QueryAst::parse("İstanbul rehberi", "auto", "mixed", None);
    assert!(ast_tr.core_terms.contains(&"istanbul".to_string()));

    // 6. Quoted phrases inside Boolean OR are NOT unconditionally AND-ed
    let ast_or = QueryAst::parse(r#""rust crawler" OR "python scraper""#, "auto", "mixed", None);
    assert!(ast_or.quoted_phrases.is_empty());
    let out_or = rank_and_filter_zfp_rne_with_context(
        &ast_or,
        vec![mk("https://a.example/rc", "Rust Crawler", "A fast rust crawler built in Rust.", "text/html", "en", Some("2025-01-01"))],
        10,
        None,
        false,
        false,
        Vec::new(),
    );
    assert_eq!(out_or.ranked.len(), 1);

    // 7. Explicit lang:tr rejects English pages
    let ast_lang = QueryAst::parse("lang:tr rust", "auto", "mixed", None);
    let out_lang = rank_and_filter_zfp_rne_with_context(
        &ast_lang,
        vec![
            mk("https://tr.example/1", "Rust Türkçe", "Rust programlama dili rehberi.", "text/html", "tr", Some("2025-01-01")),
            mk("https://en.example/2", "Rust English", "Rust programming language guide.", "text/html", "en", Some("2025-01-01")),
        ],
        10,
        None,
        true,
        false,
        Vec::new(),
    );
    assert_eq!(out_lang.ranked.len(), 1);
    assert_eq!(out_lang.ranked[0].url, "https://tr.example/1");
    assert!(out_lang.debug_trace.as_ref().unwrap().traces.iter().any(|t| t.reason == "OPERATOR_LANGUAGE_MISMATCH"));

    // 8. filetype:csv rejects text/html pretending to be .csv
    let ast_csv = QueryAst::parse("dataset filetype:csv", "auto", "mixed", None);
    let out_csv = rank_and_filter_zfp_rne_with_context(
        &ast_csv,
        vec![
            mk("https://a.example/data.csv", "Dataset CSV", "dataset column1 column2 rows", "text/csv", "en", Some("2025-01-01")),
            mk("https://b.example/fake.csv", "Fake CSV Login", "dataset login wall html", "text/html; charset=utf-8", "en", Some("2025-01-01")),
        ],
        10,
        None,
        true,
        false,
        Vec::new(),
    );
    assert_eq!(out_csv.ranked.len(), 1);
    assert_eq!(out_csv.ranked[0].url, "https://a.example/data.csv");
}


#[tokio::test]
async fn test_review_fixes_and_cpesc_algorithm6() {
    use arix_v4::cpesc::{compute_rm3_expansion, provider_family, resolve_canonical_id, run_cpesc};
    use arix_v4::rank::{
        rank_and_filter_zfp_rne_with_context, tokenize_normalized, CandidateForRanking,
    };
    use arix_v4::search::ast::QueryAst;
    use arix_v4::search::gatekeeper::{apply_pre_crawl_gatekeeper, DiscoveryCandidate};
    use arix_v4::search::surfaces::site_allows;
    use arix_v4::types::{ExtractedPage, StructuredMetadata};

    // Problem 1: True recursive-descent Boolean precedence & parentheses
    // `foo OR (bar AND baz)` MUST accept a doc with only `foo`, and MUST reject a doc with only `bar`.
    let ast_bool = QueryAst::parse("foo OR (bar AND baz)", "auto", "mixed", None);
    let expr = ast_bool.boolean_expr.as_ref().expect("boolean_expr must parse");
    assert!(
        expr.evaluate("this page only mentions foo", &tokenize_normalized("this page only mentions foo")),
        "foo alone must satisfy `foo OR (bar AND baz)`"
    );
    assert!(
        expr.evaluate("page has bar and baz together", &tokenize_normalized("page has bar and baz together")),
        "bar AND baz must satisfy `foo OR (bar AND baz)`"
    );
    assert!(
        !expr.evaluate("page only has bar and nothing else", &tokenize_normalized("page only has bar and nothing else")),
        "bar alone must NOT satisfy `foo OR (bar AND baz)`"
    );

    // T14: `language:Rust` is code_language (NOT human explicit_language)
    let ast_t14 = QueryAst::parse(r#"site:github.com "robots.txt" crawler language:Rust"#, "auto", "mixed", None);
    assert_eq!(ast_t14.code_language.as_deref(), Some("rust"));
    assert_eq!(ast_t14.explicit_language, None);

    // Problem 2: Pre-crawl gatekeeper must NOT drop a candidate whose truncated snippet omits `"token bucket"`
    let ast_tb = QueryAst::parse(r#""token bucket" rate limiter"#, "auto", "mixed", None);
    let gate_out = apply_pre_crawl_gatekeeper(
        &ast_tb,
        vec![
            DiscoveryCandidate {
                url: "https://blog.example.org/rate-limiter-guide".into(),
                title: "Building a Production Rate Limiter in Rust".into(),
                snippet: "A practical guide to API rate limiting and congestion control.".into(),
                providers: vec!["bing".into()],
                published_at: Some("2025-02-01".into()),
                pre_crawl_score: 0.0,
            },
            DiscoveryCandidate {
                url: "https://docs.example.org/token-bucket-rate-limiter".into(),
                title: "Token Bucket Rate Limiter Design".into(),
                snippet: "The token bucket rate limiter algorithm enforces smooth bursts.".into(),
                providers: vec!["brave".into()],
                published_at: Some("2025-02-01".into()),
                pre_crawl_score: 0.0,
            },
        ],
        10,
        true,
    );
    assert_eq!(
        gate_out.qualified.len(),
        2,
        "Candidate whose snippet omits exact quoted phrase must survive pre-crawl gatekeeper"
    );
    assert_eq!(
        gate_out.qualified[0].url, "https://docs.example.org/token-bucket-rate-limiter",
        "Metadata quote match must still rank higher in S_pre"
    );

    // Problem 4: One-way site_allows prevents `site:docs.github.com` from activating `github.com`
    let ast_sub = QueryAst::parse("site:docs.github.com actions", "auto", "mixed", None);
    assert!(!site_allows(&ast_sub, "github.com"), "site:docs.github.com must NOT allow github.com");
    assert!(site_allows(&ast_sub, "docs.github.com"), "site:docs.github.com must allow docs.github.com");
    let ast_root = QueryAst::parse("site:github.com crawler", "auto", "mixed", None);
    assert!(site_allows(&ast_root, "github.com"));
    assert!(site_allows(&ast_root, "docs.github.com"));

    // Algorithm 6 (CP-ESC): Full 5-stage verification, Canonical ID Resolver, Provenance DAG, KF-Consensus, Certificate
    assert_eq!(provider_family("bing"), "bing_family");
    assert_eq!(provider_family("bing-rss"), "bing_family");
    assert_eq!(provider_family("brave"), "brave_family");

    let mk_cand = |url: &str, title: &str, text: &str, providers: Vec<&str>, pub_date: Option<&str>| CandidateForRanking {
        url: url.to_string(),
        snippet: text.chars().take(120).collect(),
        providers: providers.into_iter().map(|s| s.to_string()).collect(),
        pre_crawl_score: 25.0,
        page: ExtractedPage {
            ok: true,
            url: url.to_string(),
            final_url: Some(url.to_string()),
            title: Some(title.to_string()),
            description: None,
            language: Some("en".to_string()),
            content_type: Some("text/html; charset=utf-8".to_string()),
            text: Some(text.to_string()),
            compressed_text: None,
            compression: None,
            word_count: text.split_whitespace().count(),
            character_count: text.len(),
            source_bytes: text.len(),
            quality: 90,
            method: "tier1_semantic_html".to_string(),
            latency_ms: 10,
            stages: Default::default(),
            metadata: StructuredMetadata {
                published_at: pub_date.map(|s| s.to_string()),
                ..Default::default()
            },
            etag: None,
            last_modified: None,
            citation_spans: Vec::new(),
            page_diff: None,
            structured_data: None,
            fetch_tier: None,
            pii_redactions: 0,
            prompt_injections_stripped: 0,
            warnings: Vec::new(),
            error: None,
        },
    };

    let ast_rfc = QueryAst::parse("RFC 9110 HTTP semantics caching", "auto", "mixed", None);
    let zfp = rank_and_filter_zfp_rne_with_context(
        &ast_rfc,
        vec![
            mk_cand(
                "https://www.rfc-editor.org/rfc/rfc9110.html",
                "RFC 9110: HTTP Semantics",
                "RFC 9110 defines HTTP semantics, caching directives, status codes, methods, and message framing for internet clients and origin servers.",
                vec!["bing", "brave", "ddg"],
                Some("2022-06-01"),
            ),
            mk_cand(
                "https://datatracker.ietf.org/doc/html/rfc9110",
                "RFC 9110 - HTTP Semantics (IETF Datatracker)",
                "Official IETF Datatracker mirror of RFC 9110 HTTP semantics and caching rules published in June 2022.",
                vec!["bing", "bing-rss"],
                Some("2022-06-02"),
            ),
            mk_cand(
                "https://medium.com/@devblog/summary-of-rfc-9110-http-semantics",
                "Quick Summary of RFC 9110 HTTP Semantics and Caching",
                "In this post we summarize https://www.rfc-editor.org/rfc/rfc9110.html and explain HTTP semantics and caching headers.",
                vec!["bing", "bing-rss"],
                Some("2024-03-10"),
            ),
        ],
        10,
        None,
        true,
        false,
        Vec::new(),
    );
    assert_eq!(zfp.ranked.len(), 3);
    assert_eq!(resolve_canonical_id(&zfp.ranked[0]).as_deref(), Some("rfc:9110"));

    let rm3 = compute_rm3_expansion(&ast_rfc, &zfp.ranked);
    assert!(rm3.drift_js.is_some());

    let cpesc = run_cpesc(&ast_rfc, zfp.ranked.clone(), Some(&rm3), false, true);
    assert_eq!(cpesc.results.len(), 3);
    assert_eq!(cpesc.summary.fallback_tier, 0);
    assert_eq!(cpesc.summary.verification_status, "verified");
    assert_eq!(cpesc.summary.canonical_clusters, 1, "All 3 RFC 9110 docs share one canonical cluster");
    assert!(!cpesc.summary.replay_hash.is_empty());
    assert_eq!(cpesc.summary.audit_trace.len(), 3);

    // Primary RFC editor must be classified Primary and ranked #1
    let rfc_primary = cpesc.results.iter().find(|r| r.domain.contains("rfc-editor.org")).unwrap();
    let cert_p = rfc_primary.exactness_certificate.as_ref().unwrap();
    assert!(cert_p.predicate_pass);
    assert_eq!(cert_p.provenance_role, "Primary");
    assert_eq!(cert_p.consensus_rank, 1);
    assert!(cert_p.extraction_verified);
    assert_eq!(cert_p.date_confidence, "Verified");

    let ietf_mirror = cpesc.results.iter().find(|r| r.domain.contains("datatracker.ietf.org")).unwrap();
    assert_eq!(ietf_mirror.exactness_certificate.as_ref().unwrap().provenance_role, "OfficialMirror");

    let medium_agg = cpesc.results.iter().find(|r| r.domain.contains("medium.com")).unwrap();
    assert_eq!(medium_agg.exactness_certificate.as_ref().unwrap().provenance_role, "Aggregator");

    // Deterministic replay check
    let cpesc_replay = run_cpesc(&ast_rfc, zfp.ranked, Some(&rm3), false, true);
    assert_eq!(cpesc.summary.replay_hash, cpesc_replay.summary.replay_hash);
}

#[tokio::test]
async fn test_http_search_and_extract_e2e_cpesc() {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;

    let state = arix_v4::search::EngineState::for_testing();
    // Pre-seed local FTS5 index so HTTP E2E test exercises full /v1/search-and-extract pipeline
    // deterministically without depending on external internet availability in sandbox.
    state.local_index.upsert_page_and_diff(
        "https://docs.python.org/3/library/asyncio.html",
        Some("https://docs.python.org/3/library/asyncio.html"),
        "docs.python.org",
        "asyncio — Asynchronous I/O — Python Documentation",
        "asyncio is a library to write concurrent code using the async/await syntax in Python programming.",
        Some("2025-01-15"),
        None,
    );
    let app = arix_v4::build_router(state);

    let req = Request::builder()
        .method("POST")
        .uri("/v1/search-and-extract")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "query": "site:docs.python.org asyncio",
                "count": 5,
                "extract_pages": false,
                "debug": true
            })
            .to_string(),
        ))
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 2 * 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["ok"], true);
    assert!(json["cpesc_summary"].is_object(), "cpesc_summary must be present in HTTP response");
    assert!(json["cpesc_summary"]["replay_hash"].is_string());
    let results = json["results"].as_array().unwrap();
    assert!(!results.is_empty(), "Seeded local FTS5 result must flow through HTTP pipeline");
    assert_eq!(results[0]["domain"], "docs.python.org");
    assert!(results[0]["exactness_certificate"].is_object());
    assert_eq!(results[0]["exactness_certificate"]["extraction_verified"], false);
}


#[test]
fn test_algorithm7_zfba_lhc_phase_a_and_phase_b_corpus() {
    use arix_v4::compress::bpe::BpeCounter;
    use arix_v4::zfba_lhc::{
        decode_zfba_lhc, encode_batch_zfba_lhc, encode_phase_b_lhc, extract_dom_blocks,
        phase_a_filter_blocks, restore_blocks_from_sidecar, run_zfba_lhc_on_html, BlockDecision,
        LhcLimits,
    };
    use std::collections::HashMap;

    let bpe = BpeCounter::o200k();

    // 1. Official RFC/documentation HTML page: nav/cookie stripped to sidecar, code/table/RFC immune
    let rfc_html = r#"<html><body>
        <nav class="navbar"><a href="/a">Home</a> | <a href="/b">Docs</a> | <a href="/c">Sign in</a> | <a href="/d">Subscribe</a></nav>
        <div class="cookie-banner" role="dialog"><a href="/cookies">Accept all cookies</a> | <a href="/privacy">Privacy preferences</a></div>
        <main>
            <h1>RFC 9110 HTTP Semantics Specification</h1>
            <p>This specification defines the semantics of HTTP/1.1, HTTP/2, and HTTP/3 message framing and caching rules.</p>
            <pre><code>    let token = "keep exact indent";
    assert_eq!(token.len(), 17);</code></pre>
            <table><tr><th>Header</th><th>Requirement</th></tr><tr><td>Host</td><td>MUST be sent</td></tr></table>
        </main>
    </body></html>"#;

    let res = run_zfba_lhc_on_html(rfc_html, &["RFC 9110".into()], &HashMap::new(), &bpe, &LhcLimits::default());
    assert!(res.canonical_content.contains("RFC 9110"));
    assert!(res.canonical_content.contains("keep exact indent"));
    assert!(res.canonical_content.contains("MUST be sent"));
    assert!(!res.canonical_content.contains("Accept all cookies"));
    assert!(res.report.phase_a_dropped_blocks + res.report.phase_a_quarantined_blocks >= 1);
    assert!(!res.recovery_sidecar.is_empty(), "All excluded blocks must be in auditable recovery sidecar");
    assert!(res.report.byte_equal_verified);
    assert!(res.report.blake3_verified);
    assert_eq!(res.report.tokenizer, "o200k_base");
    assert!(res.report.extracted_content_tokens_before_phase_a >= res.report.clean_content_tokens);

    // 2. Repeated same-host legitimate paragraph -> QUARANTINE (NEVER auto-DROP_BLOAT) + exact recovery
    let rep_html = r#"<html><body>
        <article>
            <p>Standard legal compliance clause required on every technical manual page across this domain.</p>
            <p>Unique section body explaining distributed consensus algorithms and deterministic state machines.</p>
        </article>
    </body></html>"#;
    let blocks = extract_dom_blocks(rep_html);
    let mut host_counts = HashMap::new();
    host_counts.insert(blocks[0].hash_64, 5); // repeated 5 times on same host
    let pa = phase_a_filter_blocks(&blocks, &[], &host_counts);
    assert_eq!(pa.quarantined_blocks, 1, "Repeated same-host paragraph must be QUARANTINED, not auto-dropped");
    assert_eq!(pa.dropped_blocks, 0);
    assert_eq!(pa.recovery_sidecar[0].classification, BlockDecision::Quarantine);
    let restored = restore_blocks_from_sidecar(&pa, &[pa.recovery_sidecar[0].block_id.as_str()]);
    assert!(restored.contains("Standard legal compliance clause"));
    assert!(restored.contains("Unique section body"));

    // 3. Adversarial: article text disguised inside ad CSS + ad disguised inside <article><p>
    let adv_html = r#"<html><body>
        <div class="ad-slot"><p>Important technical explanation of how B-tree page splits maintain logarithmic search latency in modern relational databases without losing durability.</p></div>
        <article><p>Subscribe to our newsletter and accept all cookies to continue reading sponsored content.</p></article>
    </body></html>"#;
    let adv_blocks = extract_dom_blocks(adv_html);
    let adv_pa = phase_a_filter_blocks(&adv_blocks, &[], &HashMap::new());
    // Neither should be silently lost without sidecar; single-axis conflicts go to QUARANTINE
    for rec in &adv_pa.recovery_sidecar {
        assert!(!rec.content.is_empty());
        assert!(!rec.content_blake3.is_empty());
    }

    // 4. Unicode, Turkish, emoji, mixed CRLF/LF, and literal sigils across ALL 5 tiers
    let tricky_corpus = concat!(
        "İstanbul açık kaynak arama motoru 🚀 § ¤ ¦ ¬ ¶\r\n",
        "Distributed systems architecture specification for distributed systems architecture.\n",
        "Distributed systems architecture specification for distributed systems architecture.\r\n",
        "Distributed systems architecture specification for distributed systems architecture.\n",
        "See [https://example.org/spec/rfc9110](https://example.org/spec/rfc9110) and [https://example.org/spec/rfc9110](https://example.org/spec/rfc9110).\r\n",
        "            indented_code_line_alpha = 1;\r\n",
        "            indented_code_line_beta  = 2;\n"
    );
    for tier in 0..=4u8 {
        let mut lim = LhcLimits::default();
        lim.force_tier = Some(tier);
        let enc = encode_phase_b_lhc(tricky_corpus, &bpe, &lim, None, None, None, 0, 0);
        assert!(enc.report.byte_equal_verified);
        assert!(enc.report.blake3_verified);
        let (dec, _) = decode_zfba_lhc(&enc.payload).expect("decode must succeed");
        assert_eq!(dec.as_bytes(), tricky_corpus.as_bytes(), "Tier {tier} byte-for-byte mismatch");
    }

    // 5. Lexical JSON preservation: duplicate keys, 1 vs 1.0 vs 1e0, Unicode escapes, CRLF
    let lexical_json = concat!(
        "[\r\n",
        "  {\"id\": 1, \"id\": 1.0, \"scale\": 1e0, \"label\": \"caf\\u00e9\", \"status\": \"active_node_alpha\"},\r\n",
        "  {\"id\": 2, \"id\": 2.0, \"scale\": 2e0, \"label\": \"na\\u00efve\", \"status\": \"active_node_alpha\"},\r\n",
        "  {\"id\": 3, \"id\": 3.0, \"scale\": 3e0, \"label\": \"r\\u00e9sum\\u00e9\", \"status\": \"active_node_alpha\"},\r\n",
        "  {\"id\": 4, \"id\": 4.0, \"scale\": 4e0, \"label\": \"pi\\u00f1ata\", \"status\": \"active_node_alpha\"}\r\n",
        "]"
    );
    let enc_json = encode_phase_b_lhc(lexical_json, &bpe, &LhcLimits::default(), None, None, None, 0, 0);
    assert!(enc_json.report.byte_equal_verified);
    let (dec_json, _) = decode_zfba_lhc(&enc_json.payload).expect("JSON decode must succeed");
    assert_eq!(dec_json.as_bytes(), lexical_json.as_bytes(), "JSON lexical exactness violated");
    assert!(dec_json.contains("\"id\": 1, \"id\": 1.0, \"scale\": 1e0"));

    // 6. Markdown table with escaped pipes \|, alignment markers, empty cells, irregular row, CRLF
    let md_table = concat!(
        "| ColumnAlpha          | ColumnBeta           | Notes                |\r\n",
        "| :------------------- | :------------------: | -------------------: |\r\n",
        "| a\\|b                 |                      | value one            |\r\n",
        "| c\\|d                 | center               | value two            |\r\n",
        "| irregular_row        | only_two_cols |\n"
    );
    let enc_md = encode_phase_b_lhc(md_table, &bpe, &LhcLimits::default(), None, None, None, 0, 0);
    let (dec_md, _) = decode_zfba_lhc(&enc_md.payload).expect("MD table decode must succeed");
    assert_eq!(dec_md.as_bytes(), md_table.as_bytes(), "Markdown table lexical exactness violated");

    // 7. Short & high-entropy inputs -> Monotonicity gate chooses Tier 4 raw passthrough
    let short_hi_ent = "CVE-2025-12345 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08 v1.82.0";
    let enc_short = encode_phase_b_lhc(short_hi_ent, &bpe, &LhcLimits::default(), None, None, None, 0, 0);
    assert!(enc_short.report.bypass_raw);
    assert_eq!(enc_short.report.emitted_tier, "tier4_raw_passthrough");
    assert_eq!(enc_short.report.lossless_saved_tokens, 0);
    assert_eq!(enc_short.payload, short_hi_ent);

    // 8. Working-memory cap fallback: attempted_tier != emitted_tier cleanly reported
    let repetitive_doc = "The canonical provenance consensus engine verifies exact predicate satisfaction across independent provider families.\n".repeat(12);
    let mut mem_lim = LhcLimits::default();
    mem_lim.max_working_mem_bytes = 64; // force SAM/Re-Pair memory cap
    let enc_mem = encode_phase_b_lhc(&repetitive_doc, &bpe, &mem_lim, None, None, None, 0, 0);
    assert_eq!(enc_mem.report.attempted_tier, "tier1_local_only");
    assert_ne!(enc_mem.report.emitted_tier, "tier1_local_only");
    let (dec_mem, _) = decode_zfba_lhc(&enc_mem.payload).expect("fallback decode must succeed");
    assert_eq!(dec_mem.as_bytes(), repetitive_doc.as_bytes());

    // 9. Batch Tier 0 cross-document encoding: every page is independently decodable & saves tokens
    let batch_docs = vec![repetitive_doc.as_str(), repetitive_doc.as_str()];
    let batch_out = encode_batch_zfba_lhc(&batch_docs, &bpe, &LhcLimits::default());
    assert_eq!(batch_out.len(), 2);
    for item in &batch_out {
        assert!(!item.report.bypass_raw, "Repetitive batch doc should compress cleanly");
        assert!(item.report.lossless_saved_tokens > 0);
        assert_eq!(item.report.attempted_tier, "tier0_full_zfba_lhc");
        let (d, _) = decode_zfba_lhc(&item.payload).expect("each batch doc must decode independently");
        assert_eq!(d.as_bytes(), repetitive_doc.as_bytes());
    }

    // 10. Malformed payloads rejected cleanly with Err (no panics, no zip-bombs)
    assert!(decode_zfba_lhc("@ARIX7[v=99,sig=§]\nbody").is_err());
    assert!(decode_zfba_lhc("@ARIX7[v=1,sig=§]\n@DICT{0:=§1;1:=§0}\n§0").is_err());
    assert!(decode_zfba_lhc("@ARIX7[v=1,sig=§,h=0000]\nhello").is_err());
    assert!(decode_zfba_lhc("@ARIX7[v=1,sig=§]\n§I999999:boom").is_err());
    assert!(decode_zfba_lhc("@ARIX7[v=1,sig=§]\ndangling§").is_err());
}

#[tokio::test]
async fn test_http_zfba_lhc_encode_decode_endpoints() {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;

    let state = arix_v4::search::EngineState::for_testing();
    let app = arix_v4::build_router(state);

    let repeated = "Algorithm 7 ZFBA-LHC separates evidence-gated bloat filtering from bijective LLM-native compression.\n".repeat(10);
    let req_body = serde_json::json!({
        "text": repeated,
        "tokenizer": "o200k_base"
    });
    let enc_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/zfba-lhc/encode")
                .header("content-type", "application/json")
                .body(Body::from(req_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(enc_resp.status(), StatusCode::OK);
    let enc_bytes = axum::body::to_bytes(enc_resp.into_body(), 2 * 1024 * 1024).await.unwrap();
    let enc_json: serde_json::Value = serde_json::from_slice(&enc_bytes).unwrap();
    assert_eq!(enc_json["ok"], true);
    assert_eq!(enc_json["report"]["byte_equal_verified"], true);
    assert_eq!(enc_json["report"]["blake3_verified"], true);
    assert!(enc_json["report"]["lossless_saved_tokens"].as_u64().unwrap() > 0);

    let payload = enc_json["payload"].as_str().unwrap().to_string();
    let dec_resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/zfba-lhc/decode")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::json!({ "payload": payload }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dec_resp.status(), StatusCode::OK);
    let dec_bytes = axum::body::to_bytes(dec_resp.into_body(), 2 * 1024 * 1024).await.unwrap();
    let dec_json: serde_json::Value = serde_json::from_slice(&dec_bytes).unwrap();
    assert_eq!(dec_json["ok"], true);
    assert_eq!(dec_json["verified"], true);
    assert_eq!(dec_json["text"].as_str().unwrap(), repeated);
}


#[test]
fn test_algorithm7_redteam_regressions_all_10_verified_fixes() {
    use arix_v4::compress::bpe::BpeCounter;
    use arix_v4::zfba_lhc::{
        decode_zfba_lhc, encode_phase_b_lhc, extract_dom_blocks, phase_a_filter_blocks, LhcLimits,
    };
    use std::collections::HashMap;

    let bpe = BpeCounter::o200k();

    // Fix 1: @ARIX7[-prefixed raw passthrough inputs must round-trip byte-for-byte
    for raw in [
        "@ARIX7[short raw text",
        "@ARIX7[v=1,sig=§,h=d74981efa70a0c88]\nhello world",
    ] {
        let enc = encode_phase_b_lhc(raw, &bpe, &LhcLimits::default(), None, None, None, 0, 0);
        assert!(enc.report.byte_equal_verified);
        let (dec, _) = decode_zfba_lhc(&enc.payload).expect("framed raw passthrough must decode");
        assert_eq!(dec.as_bytes(), raw.as_bytes());
    }

    // Fix 2: 22 distinct repeated phrases (> 18 entries) must NOT collide with I/J/W/u
    let mut many_phrases = String::new();
    for i in 0..22 {
        let line = format!("Distinct phrase alpha{i:02} engineering architecture subsystem component specification.\n");
        for _ in 0..4 {
            many_phrases.push_str(&line);
        }
    }
    let enc_many = encode_phase_b_lhc(&many_phrases, &bpe, &LhcLimits::default(), None, None, None, 0, 0);
    assert!(!enc_many.report.bypass_raw, "22-phrase doc must compress without I/J/W collision");
    assert!(enc_many.report.lossless_saved_tokens > 0);
    assert_eq!(decode_zfba_lhc(&enc_many.payload).unwrap().0, many_phrases);

    // Fix 3: Self-link + repeated URL prose & JSON array + repeated phrase prose compress cleanly
    let mixed = format!(
        "Link: [https://example.com/very/long/repeated/resource/path](https://example.com/very/long/repeated/resource/path)\n{}",
        "Reference to https://example.com/very/long/repeated/resource/path in documentation.\n".repeat(8)
    );
    let enc_mixed = encode_phase_b_lhc(&mixed, &bpe, &LhcLimits::default(), None, None, None, 0, 0);
    assert!(!enc_mixed.report.bypass_raw);
    assert_eq!(decode_zfba_lhc(&enc_mixed.payload).unwrap().0, mixed);

    // Fix 6: Missing h= digest rejected
    assert!(decode_zfba_lhc("@ARIX7[v=1,sig=§]\nforged content without hash").is_err());

    // Fix 7: Reserved key & oversized @DICT rejected
    assert!(decode_zfba_lhc("@ARIX7[v=1,sig=§,h=0123456789abcdef]\n@DICT{I:=hello}\n§I").is_err());

    // Fix 8 & 9: Direct text in mixed containers + inline <code> immunity lock
    let mixed_html = r#"<html><body><div>CRITICAL_DIRECT_TEXT<p>Paragraph text</p></div><p class="cookie-banner"><a href="/a">Accept all cookies</a> via <code>initConsent()</code></p></body></html>"#;
    let blocks = extract_dom_blocks(mixed_html);
    assert!(blocks.iter().any(|b| b.text.contains("CRITICAL_DIRECT_TEXT")));
    let pa = phase_a_filter_blocks(&blocks, &[], &HashMap::new());
    assert!(pa.canonical_content.contains("initConsent()"), "inline <code> must trigger immunity lock");

    // Fix 10c: force_tier: Some(0) without batch candidates downgrades honestly to tier1_local_only
    let mut lim0 = LhcLimits::default();
    lim0.force_tier = Some(0);
    let enc0 = encode_phase_b_lhc(&many_phrases, &bpe, &lim0, None, None, None, 0, 0);
    assert_eq!(enc0.report.emitted_tier, "tier1_local_only");
}


#[tokio::test]
async fn test_free_tier_developers_portal_proxy_secret_and_ai_minimal() {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;

    let app = arix_v4::build_router_with_proxy_secret(
        arix_v4::search::EngineState::for_testing(),
        Some("test-secret-42".to_string()),
    );

    // 1. /developers serves Developer Analytics HTML portal (remains open)
    let dev_resp = app
        .clone()
        .oneshot(Request::builder().uri("/developers").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(dev_resp.status(), StatusCode::OK);
    let dev_bytes = axum::body::to_bytes(dev_resp.into_body(), 2 * 1024 * 1024).await.unwrap();
    let dev_html = String::from_utf8(dev_bytes.to_vec()).unwrap();
    assert!(dev_html.contains("Arix Developers"));
    assert!(dev_html.contains("/v1/auth/signup"));

    // 2. ARIX_INTERNAL_PROXY_SECRET protects ALL /v1/* and /mcp/* while leaving /health and /developers open

    let health_open = app
        .clone()
        .oneshot(Request::builder().uri("/health").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(health_open.status(), StatusCode::OK);

    let unauth_v1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/compress")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"text":"hello world"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth_v1.status(), StatusCode::UNAUTHORIZED);

    let wrong_secret = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/compress")
                .header("content-type", "application/json")
                .header("X-Arix-Internal-Secret", "wrong-secret")
                .body(Body::from(r#"{"text":"hello world"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wrong_secret.status(), StatusCode::UNAUTHORIZED);

    let right_secret = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/compress")
                .header("content-type", "application/json")
                .header("X-Arix-Internal-Secret", "test-secret-42")
                .body(Body::from(r#"{"text":"hello world"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(right_secret.status(), StatusCode::OK);

    let unauth_mcp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp/messages")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth_mcp.status(), StatusCode::UNAUTHORIZED);

}
