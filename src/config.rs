use std::time::Duration;

pub const ENGINE_VERSION: &str = "4.0.0";
pub const ENGINE_NAME: &str = "Arix Engine";
pub const USER_AGENT: &str =
    "Mozilla/5.0 (compatible; Arix-Engine/4.0; +https://arix-engine.local/bot)";

// Unified 180-URL hard ceiling (9x Tavily's 20-URL cap)
pub const MAX_URLS_PER_REQUEST: usize = 180;
pub const DEFAULT_MAX_URLS_CAP: usize = 40;
pub const MAX_CRAWL_PAGES: usize = 180;
pub const DEFAULT_SEARCH_COUNT: usize = 20;
pub const MAX_PER_DOMAIN_DISCOVERY: usize = 4;

/// Returns the effective per-crawl page cap, configurable via `ARIX_MAX_CRAWL_PAGES`
/// and bounded safely within `1..=MAX_CRAWL_PAGES` (default: 180).
pub fn effective_max_crawl_pages() -> usize {
    std::env::var("ARIX_MAX_CRAWL_PAGES")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .map(|n| n.clamp(1, MAX_CRAWL_PAGES))
        .unwrap_or(MAX_CRAWL_PAGES)
}

// Size & length safety bounds (never silent text-truncation limits)
pub const MAX_URL_LEN: usize = 4096;
pub const MAX_QUERY_LEN: usize = 1600;
pub const MAX_INPUT_BYTES: usize = 2 * 1024 * 1024; // 2 MB request body
pub const MAX_HTML_BYTES: usize = 32 * 1024 * 1024; // 32 MB HTML cap
pub const MAX_PDF_BYTES: usize = 24 * 1024 * 1024;  // 24 MB PDF cap
pub const MAX_SEARCH_BODY_BYTES: usize = 750_000;   // 750 KB per search surface response
pub const MAX_REDIRECTS: usize = 8;

// Timeouts & Watchdogs (DF-SHS + SS-DPE + DB-TLGC)
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(4);
pub const PAGE_FETCH_TIMEOUT: Duration = Duration::from_secs(8);
pub const SEARCH_REQUEST_TIMEOUT: Duration = Duration::from_millis(3200);
pub const BATCH_DEADLINE_SECS: u64 = 45;
pub const PDF_CPU_WATCHDOG_MS: u64 = 4_000;
pub const COMPRESS_BUDGET_MS: u64 = 25;
pub const COMPRESS_SOFT_CAP_MS: u64 = 15;
pub const COMPRESS_ARENA_CAP_BYTES: usize = 64 * 1024 * 1024; // 64 MB

// DF-SHS Supervisor Constants
pub const CB_WINDOW_SECS: u64 = 60;
pub const CB_OPEN_SECS: u64 = 30;
pub const CB_MIN_SAMPLES: usize = 5;
pub const CB_FAILURE_THRESHOLD: f64 = 0.50;
pub const EWMA_ALPHA: f64 = 0.20;
pub const AIMD_MIN_PERMITS: usize = 8;
pub const AIMD_MAX_PERMITS: usize = 180;
pub const AIMD_INITIAL_PERMITS: usize = 48;
pub const AIMD_ADDITIVE_STEP: usize = 4;

// L1/L2 Cache TTLs (reduces redundant internet & battery usage)
pub const SEARCH_CACHE_TTL_SECS: u64 = 60;
pub const LIVE_SEARCH_CACHE_TTL_SECS: u64 = 15;
pub const PAGE_CACHE_TTL_SECS: u64 = 300;
pub const COMMON_CRAWL_COLLINFO_TTL_SECS: u64 = 86_400; // 24 hours
pub const SEARCH_CACHE_MAX_ENTRIES: usize = 256;
pub const PAGE_CACHE_MAX_ENTRIES: usize = 512;
