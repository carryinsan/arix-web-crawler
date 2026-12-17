use once_cell::sync::Lazy;
use regex::Regex;

use crate::search::ast::QueryAst;

static RFC_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)\brfc[\s-]?(\d{3,5})\b").unwrap());
static CVE_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)\bcve-(\d{4}-\d{4,7})\b").unwrap());
static VER_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"\bv?(\d+\.\d+(?:\.\d+)?)\b").unwrap());

/// Static bundled zero-AI technical acronym & synonym expansion dictionary.
const STATIC_EXPANSIONS: &[(&str, &[&str])] = &[
    ("k8s", &["kubernetes", "container orchestration"]),
    ("kubernetes", &["k8s", "kubectl"]),
    ("js", &["javascript", "ecmascript"]),
    ("ts", &["typescript"]),
    ("py", &["python"]),
    ("rs", &["rust", "cargo"]),
    ("rust", &["cargo", "rustc"]),
    ("ml", &["machine learning"]),
    ("ai", &["artificial intelligence"]),
    ("llm", &["large language model"]),
    ("db", &["database"]),
    ("sql", &["relational database", "sqlite", "postgres"]),
    ("pg", &["postgresql"]),
    ("postgres", &["postgresql"]),
    ("http3", &["http/3", "quic", "rfc 9114"]),
    ("http/3", &["quic", "rfc 9114"]),
    ("quic", &["http/3", "rfc 9000"]),
    ("tls", &["transport layer security", "ssl"]),
    ("jwt", &["json web token", "rfc 7519"]),
    ("oauth", &["oauth2", "rfc 6749"]),
    ("ssrf", &["server-side request forgery"]),
    ("xss", &["cross-site scripting"]),
    ("csrf", &["cross-site request forgery"]),
    ("bpe", &["byte pair encoding", "tokenizer"]),
    ("bm25", &["okapi bm25", "information retrieval"]),
    ("wasm", &["webassembly"]),
    ("simd", &["vectorization", "avx2"]),
    ("grpc", &["protobuf", "http/2"]),
    ("rest", &["restful api", "http api"]),
    ("mcp", &["model context protocol"]),
    ("pdf", &["portable document format"]),
    ("ocr", &["optical character recognition", "tesseract"]),
    ("ci/cd", &["continuous integration", "github actions"]),
    ("docker", &["container", "oci image"]),
    ("linux", &["kernel", "posix"]),
    ("react", &["reactjs", "jsx"]),
    ("nextjs", &["next.js", "vercel"]),
    ("tokio", &["rust async runtime"]),
    ("axum", &["rust web framework"]),
];

/// Zero-key deterministic query expansion triggered when primary arms yield `< 20` qualified URLs.
/// Expands acronyms, version tags, RFC/CVE patterns, and synonyms with zero LLM calls.
pub fn expand_query_deterministic(ast: &QueryAst) -> (Vec<String>, Vec<String>) {
    let mut expanded_terms: Vec<String> = Vec::new();
    let mut extra_arms: Vec<String> = Vec::new();
    let base = ast.core_terms.join(" ");

    // 1. RFC / CVE pattern expansions
    for cap in RFC_RE.captures_iter(&ast.raw_query) {
        if let Some(num) = cap.get(1) {
            let n = num.as_str();
            expanded_terms.push(format!("RFC {n}"));
            expanded_terms.push("ietf datatracker".to_string());
            extra_arms.push(format!("RFC {n} ietf datatracker specification"));
        }
    }
    for cap in CVE_RE.captures_iter(&ast.raw_query) {
        if let Some(id) = cap.get(1) {
            let cve = format!("CVE-{}", id.as_str());
            expanded_terms.push(cve.clone());
            expanded_terms.push("nvd advisory".to_string());
            extra_arms.push(format!("{cve} nvd mitre security advisory"));
        }
    }

    // 2. Version-tag expansion (e.g. "1.83" -> release notes / changelog)
    if let Some(cap) = VER_RE.captures(&ast.raw_query) {
        if let Some(ver) = cap.get(1) {
            expanded_terms.push(format!("v{}", ver.as_str()));
            extra_arms.push(format!("{base} release notes changelog"));
        }
    }

    // 3. Static acronym & synonym expansion
    let mut syn_additions = Vec::new();
    for term in &ast.core_terms {
        let lower = term.to_lowercase();
        for (key, syns) in STATIC_EXPANSIONS {
            if lower == *key {
                for s in *syns {
                    if !expanded_terms.iter().any(|e| e.eq_ignore_ascii_case(s)) {
                        expanded_terms.push((*s).to_string());
                        syn_additions.push((*s).to_string());
                    }
                }
            }
        }
    }

    if !syn_additions.is_empty() {
        let joined = syn_additions.iter().take(3).cloned().collect::<Vec<_>>().join(" ");
        extra_arms.push(format!("{base} {joined}"));
    }

    // 4. Broad fallback documentation / overview arm if still empty
    if extra_arms.is_empty() && !base.is_empty() {
        extra_arms.push(format!("{base} documentation specification guide"));
        expanded_terms.push("documentation".to_string());
    }

    extra_arms.truncate(3);
    (extra_arms, expanded_terms)
}
