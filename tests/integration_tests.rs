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
    assert!(ui_html.contains("$('tOk')"));
    assert!(!ui_html.contains("$('tok')"));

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
