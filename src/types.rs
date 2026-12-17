use std::collections::HashMap;
use serde::{Deserialize, Serialize};

/// Structured browser sidecar render options (Pillar 1).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RenderOptions {
    #[serde(default)]
    pub wait_until: Option<String>,
    #[serde(default)]
    pub wait_for_selector: Option<String>,
    #[serde(default)]
    pub scroll_steps: Option<usize>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub cookies: Vec<serde_json::Value>,
    #[serde(skip_deserializing, default)]
    pub proxy_url: Option<String>,
    #[serde(default)]
    pub block_assets: Option<bool>,
}

/// Extraction mode (Pillar 7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtractMode {
    #[default]
    Markdown,
    CssSchema,
    AutoStructured,
    LlmSchema,
}

/// Structured extraction payload returned when `extract_mode` != `markdown` (Pillar 7).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StructuredExtractionResult {
    pub mode: String,
    pub data: serde_json::Value,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub provenance: HashMap<String, String>,
    pub confidence: f64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub validation_errors: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub auto_json_ld: Vec<serde_json::Value>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub auto_opengraph: HashMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub auto_tables: Vec<serde_json::Value>,
}

/// Per-extraction options threaded through `extract_one_url_with_options`.
#[derive(Debug, Clone, Default)]
pub struct ExtractionOptions {
    pub extract_mode: ExtractMode,
    pub fields: Option<HashMap<String, String>>,
    pub schema: Option<serde_json::Value>,
    pub render_options: Option<RenderOptions>,
    pub redact_pii: bool,
    pub domain_allowlist: Vec<String>,
    pub domain_denylist: Vec<String>,
    pub session_id: Option<String>,
    pub if_modified_since: Option<String>,
    pub if_none_match: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SearchAndExtractRequest {
    pub query: String,
    #[serde(default = "default_count")]
    pub count: usize,
    #[serde(default = "default_mode")]
    pub mode: String,
    #[serde(default = "default_content_type")]
    pub content_type: String,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub compress: bool,
    #[serde(default)]
    pub stream: bool,
    #[serde(default)]
    pub max_text: Option<usize>,
    #[serde(default)]
    pub include_common_crawl: bool,
    #[serde(default)]
    pub extract_pages: Option<bool>,
    #[serde(default)]
    pub debug: bool,
    #[serde(default = "default_true")]
    pub use_local_index: bool,
    #[serde(default)]
    pub seed_feeds: Vec<String>,
    #[serde(default)]
    pub deep: bool,
    #[serde(default)]
    pub ai_minimal: bool,
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub verbose: bool,
    #[serde(default)]
    pub redact_pii: bool,
    #[serde(default)]
    pub domain_allowlist: Vec<String>,
    #[serde(default)]
    pub domain_denylist: Vec<String>,
    #[serde(default)]
    pub rerank: Option<bool>,
}

fn default_count() -> usize {
    crate::config::DEFAULT_SEARCH_COUNT
}
fn default_mode() -> String {
    "auto".to_string()
}
fn default_content_type() -> String {
    "mixed".to_string()
}
fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize)]
pub struct ExtractRequest {
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub urls: Option<Vec<String>>,
    #[serde(default)]
    pub max_text: Option<usize>,
    #[serde(default)]
    pub compress: bool,
    #[serde(default)]
    pub ai_minimal: bool,
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub verbose: bool,
    #[serde(default)]
    pub debug: bool,
    #[serde(default)]
    pub extract_mode: ExtractMode,
    #[serde(default)]
    pub fields: Option<HashMap<String, String>>,
    #[serde(default)]
    pub schema: Option<serde_json::Value>,
    #[serde(default)]
    pub render_options: Option<RenderOptions>,
    #[serde(default)]
    pub redact_pii: bool,
    #[serde(default)]
    pub domain_allowlist: Vec<String>,
    #[serde(default)]
    pub domain_denylist: Vec<String>,
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CrawlRequest {
    #[serde(alias = "seed_url")]
    pub url: String,
    #[serde(default = "default_crawl_depth")]
    pub max_depth: usize,
    #[serde(default = "default_crawl_pages")]
    pub max_pages: usize,
    #[serde(default = "default_true")]
    pub respect_robots: bool,
    #[serde(default = "default_true")]
    pub use_sitemap: bool,
    #[serde(default)]
    pub compress: bool,
    #[serde(default)]
    pub stream: bool,
    #[serde(default)]
    pub max_text: Option<usize>,
    #[serde(default)]
    pub ai_minimal: bool,
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub verbose: bool,
    #[serde(default)]
    pub debug: bool,
    #[serde(rename = "async", default)]
    pub async_mode: bool,
    #[serde(default)]
    pub include_patterns: Vec<String>,
    #[serde(default)]
    pub exclude_patterns: Vec<String>,
    #[serde(default)]
    pub webhook_url: Option<String>,
    #[serde(default)]
    pub webhook_secret: Option<String>,
    #[serde(default)]
    pub max_bytes: Option<usize>,
    #[serde(default)]
    pub max_wall_time_secs: Option<u64>,
    #[serde(default)]
    pub redact_pii: bool,
    #[serde(default)]
    pub delta_mode: bool,
}

fn default_crawl_depth() -> usize {
    2
}
fn default_crawl_pages() -> usize {
    crate::config::MAX_CRAWL_PAGES
}

/// Pillar 4: Fast Site Discovery (`POST /v1/map`).
#[derive(Debug, Clone, Deserialize)]
pub struct MapRequest {
    pub url: String,
    #[serde(default)]
    pub include_patterns: Vec<String>,
    #[serde(default)]
    pub exclude_patterns: Vec<String>,
    #[serde(default = "default_map_max_urls")]
    pub max_urls: usize,
    #[serde(default)]
    pub include_subdomains: bool,
    #[serde(default)]
    pub shallow_bfs: bool,
    #[serde(default = "default_true")]
    pub respect_robots: bool,
}

fn default_map_max_urls() -> usize {
    500
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MapResponse {
    pub ok: bool,
    pub seed_url: String,
    pub urls: Vec<String>,
    pub total_discovered: usize,
    pub sitemaps_used: Vec<String>,
    pub duration_ms: u128,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrawlAsyncAccepted {
    pub ok: bool,
    pub job_id: String,
    pub status: String,
    pub status_url: String,
    pub cancel_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrawlJobStatus {
    pub ok: bool,
    pub job_id: String,
    pub status: String,
    pub seed_url: String,
    pub origin: String,
    pub max_depth: usize,
    pub max_pages: usize,
    pub discovered_urls: usize,
    pub crawled: usize,
    pub succeeded: usize,
    pub failed: usize,
    pub robots_blocked: usize,
    pub bytes_downloaded: usize,
    pub pages_added: usize,
    pub pages_changed: usize,
    pub pages_removed: usize,
    pub created_at: String,
    pub updated_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pages: Vec<CrawlPageEntry>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CompressRequest {
    pub text: String,
    #[serde(default)]
    pub budget_ms: Option<u64>,
    #[serde(default)]
    pub tokenizer: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DecompressRequest {
    pub payload: String,
    #[serde(default)]
    pub expected_blake3: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ZfbaLhcEncodeRequest {
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub html: Option<String>,
    #[serde(default)]
    pub query_anchors: Vec<String>,
    #[serde(default)]
    pub tokenizer: Option<String>,
    #[serde(default)]
    pub budget_ms: Option<u64>,
    #[serde(default)]
    pub force_tier: Option<u8>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ZfbaLhcDecodeRequest {
    pub payload: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Failure {
    pub code: String,
    pub message: String,
    pub retryable: bool,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct ExtractionStages {
    pub validation_ms: u128,
    pub dns_ms: u128,
    pub fetch_ms: u128,
    pub redirect_ms: u128,
    pub read_ms: u128,
    pub parse_ms: u128,
    pub extraction_ms: u128,
    pub audit_ms: u128,
    pub compress_ms: u128,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompressionInfo {
    pub tier: String,
    pub sigil: String,
    pub raw_tokens: usize,
    pub compressed_tokens: usize,
    pub saved_tokens: usize,
    pub reduction_pct: f64,
    pub blake3_hex: String,
    pub round_trip_verified: bool,
    pub bypassed_raw: bool,
    pub rules_count: usize,
    pub tuples_count: usize,
    pub elapsed_ms: u128,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CitationSpan {
    pub anchor: String,
    pub byte_start: usize,
    pub byte_end: usize,
    pub line_start: usize,
    pub line_end: usize,
    pub preview: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PageDiff {
    pub changed: bool,
    pub previous_hash: String,
    pub current_hash: String,
    pub added_lines: usize,
    pub removed_lines: usize,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StructuredMetadata {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub canonical_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub published_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub modified_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub headings: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub json_ld_types: Vec<String>,
}

impl Default for StructuredMetadata {
    fn default() -> Self {
        Self {
            canonical_url: None,
            published_at: None,
            modified_at: None,
            author: None,
            headings: Vec::new(),
            json_ld_types: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtractedPage {
    pub ok: bool,
    pub url: String,
    pub final_url: Option<String>,
    pub title: Option<String>,
    pub description: Option<String>,
    pub language: Option<String>,
    pub content_type: Option<String>,
    pub text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compressed_text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compression: Option<CompressionInfo>,
    pub word_count: usize,
    pub character_count: usize,
    pub source_bytes: usize,
    pub quality: u8,
    pub method: String,
    pub latency_ms: u128,
    pub stages: ExtractionStages,
    pub metadata: StructuredMetadata,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_modified: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fetch_tier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub structured_data: Option<StructuredExtractionResult>,
    #[serde(default)]
    pub prompt_injections_stripped: usize,
    #[serde(default)]
    pub pii_redactions: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub citation_spans: Vec<CitationSpan>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page_diff: Option<PageDiff>,
    pub warnings: Vec<String>,
    pub error: Option<Failure>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RankedSource {
    pub rank: usize,
    pub url: String,
    pub final_url: String,
    pub domain: String,
    pub title: String,
    pub snippet: String,
    pub providers: Vec<String>,
    pub pre_crawl_score: f64,
    pub bm25f_score: f64,
    pub min_span_score: f64,
    pub lexical_proximity: f64,
    pub structural_integrity: f64,
    #[serde(default)]
    pub phrase_order_score: f64,
    #[serde(default)]
    pub authority_score: f64,
    #[serde(default)]
    pub freshness_score: f64,
    pub final_score: f64,
    pub simhash: String,
    pub published_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    pub content_type: Option<String>,
    pub method: String,
    pub word_count: usize,
    pub quality: u8,
    pub text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compressed_text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compression: Option<CompressionInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub citation_spans: Vec<CitationSpan>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page_diff: Option<PageDiff>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exactness_certificate: Option<ExactnessCertificate>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zfba_lhc_report: Option<crate::zfba_lhc::ZfbaLhcReport>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExactnessCertificate {
    pub predicate_pass: bool,
    pub anchor_coverage: f64,
    pub provenance_role: String,
    pub origin_confidence: f64,
    pub consensus_rank: usize,
    pub consensus_margin: f64,
    pub pass2_used: bool,
    pub pass2_drift_ok: bool,
    pub extraction_verified: bool,
    pub date_confidence: String,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct CpescStageTimings {
    pub stage1_dfa_ms: u128,
    pub stage2_rm3_ms: u128,
    pub stage3_provenance_ms: u128,
    pub stage4_consensus_ms: u128,
    pub stage5_certificate_ms: u128,
    pub total_cpesc_ms: u128,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CpescAuditEntry {
    pub url: String,
    pub predicate_status: String,
    pub canonical_id: Option<String>,
    pub provenance_role: String,
    pub origin_ppr: f64,
    pub consensus_prob: f64,
    pub provider_families: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CpescSummary {
    pub enabled: bool,
    pub fallback_tier: u8,
    pub verification_status: String,
    pub pass2_triggered: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pass2_drift_js: Option<f64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pass2_expansion_terms: Vec<String>,
    pub canonical_clusters: usize,
    pub provider_families_count: usize,
    pub stage_timings_ms: CpescStageTimings,
    pub replay_hash: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub audit_trace: Vec<CpescAuditEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Bm25fFieldScores {
    pub title: f64,
    pub h1_h3: f64,
    pub lead500: f64,
    pub body: f64,
    pub url: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UrlDebugTrace {
    pub url: String,
    pub decision: String,
    pub reason: String,
    pub s_pre: f64,
    pub bm25f_fields: Option<Bm25fFieldScores>,
    pub w_min: f64,
    pub phrase_order: f64,
    pub authority: f64,
    pub freshness: f64,
    pub final_score: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub simhash_cluster_leader: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RankDebugTrace {
    pub global_corpus_docs: usize,
    pub query_expanded: bool,
    pub expanded_terms: Vec<String>,
    pub traces: Vec<UrlDebugTrace>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchExtractResponse {
    pub ok: bool,
    pub engine: String,
    pub count: usize,
    pub succeeded: usize,
    pub failed: usize,
    pub latency_ms: u128,
    pub scheduler: SchedulerTelemetry,
    pub results: Vec<ExtractedPage>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrawlPageEntry {
    pub depth: usize,
    pub page: ExtractedPage,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrawlResponse {
    pub ok: bool,
    pub engine: String,
    pub seed_url: String,
    pub origin: String,
    pub max_depth: usize,
    pub max_pages: usize,
    pub discovered_urls: usize,
    pub crawled: usize,
    pub succeeded: usize,
    pub failed: usize,
    pub robots_blocked: usize,
    pub latency_ms: u128,
    pub pages: Vec<CrawlPageEntry>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum CrawlStreamEvent {
    Start {
        seed_url: String,
        origin: String,
        max_depth: usize,
        max_pages: usize,
        sitemap_seeded: usize,
    },
    Page {
        depth: usize,
        page: ExtractedPage,
    },
    Complete {
        ok: bool,
        discovered_urls: usize,
        crawled: usize,
        succeeded: usize,
        failed: usize,
        robots_blocked: usize,
        latency_ms: u128,
    },
    Error {
        code: String,
        message: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SchedulerTelemetry {
    pub requested: usize,
    pub max_urls_per_request: usize,
    pub aimd_permits: usize,
    pub strategy: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchPipelineResponse {
    pub ok: bool,
    pub engine: String,
    pub query: String,
    pub intent: IntentVector,
    pub query_arms: Vec<String>,
    pub telemetry: PipelineTelemetry,
    pub results: Vec<RankedSource>,
    pub rejected_noise: usize,
    pub collapsed_duplicates: usize,
    pub failed_extractions: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub batch_compression: Option<CompressionInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub batch_compressed_payload: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub debug_trace: Option<RankDebugTrace>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpesc_summary: Option<CpescSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zfba_lhc_summary: Option<crate::zfba_lhc::ZfbaLhcReport>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct IntentVector {
    pub general: f64,
    pub news: f64,
    pub docs_code: f64,
    pub academic: f64,
    pub gov: f64,
    pub pdf: f64,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct PipelineTelemetry {
    pub search_ms: u128,
    pub gatekeeper_ms: u128,
    pub extract_ms: u128,
    pub rank_ms: u128,
    pub compress_ms: u128,
    pub total_ms: u128,
    pub raw_candidates: usize,
    pub pre_crawl_dropped: usize,
    pub qualified_urls: usize,
    pub extracted_ok: usize,
    pub extracted_failed: usize,
    pub aimd_permits: usize,
    pub cache_hit: bool,
    #[serde(default)]
    pub local_index_hits: usize,
    #[serde(default)]
    pub snippet_fallbacks: usize,
    #[serde(default)]
    pub runtime: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum StreamEvent {
    Plan {
        query: String,
        intent: IntentVector,
        query_arms: Vec<String>,
    },
    Discovery {
        raw_candidates: usize,
        pre_crawl_dropped: usize,
        qualified_urls: usize,
        search_ms: u128,
    },
    Source {
        source: RankedSource,
    },
    Complete {
        ok: bool,
        telemetry: PipelineTelemetry,
        rejected_noise: usize,
        collapsed_duplicates: usize,
        failed_extractions: usize,
        batch_compression: Option<CompressionInfo>,
        batch_compressed_payload: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        debug_trace: Option<RankDebugTrace>,
        #[serde(skip_serializing_if = "Option::is_none")]
        cpesc_summary: Option<CpescSummary>,
        #[serde(skip_serializing_if = "Option::is_none")]
        zfba_lhc_summary: Option<crate::zfba_lhc::ZfbaLhcReport>,
        warnings: Vec<String>,
    },
    Error {
        code: String,
        message: String,
    },
}

/// Safe UTF-8 truncation that never panics on multi-byte character boundaries.
pub fn truncate_utf8_safely(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

pub fn safe_error_message(msg: &str) -> String {
    truncate_utf8_safely(msg, 180)
}
