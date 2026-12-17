use std::collections::{HashSet, VecDeque};
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use regex::Regex;
use rusqlite::{params, Connection};
use tokio::sync::mpsc;
use url::Url;

use crate::config::{ENGINE_NAME, ENGINE_VERSION, MAX_HTML_BYTES};
use crate::extract::{extract_one_url_with_links_and_options, extract_same_origin_links_from_html};
use crate::net::fetch_with_safe_redirects;
use crate::net::ssrf::validate_url_syntax;
use crate::search::feeds::poll_sitemap_or_feed;
use crate::search::url_norm::unwrap_and_canonicalize;
use crate::search::EngineState;
use crate::security::{hmac_sha256_hex, sha256_hex};
use crate::types::{
    CrawlAsyncAccepted, CrawlJobStatus, CrawlPageEntry, CrawlRequest, CrawlResponse,
    CrawlStreamEvent, ExtractionOptions, MapRequest, MapResponse,
};

// =============================================================================
// Pillar 4: Persistent SQLite Crawl Job Queue + Atomic Lease Locking + Deltas
// =============================================================================

#[derive(Clone)]
pub struct CrawlJobStore {
    conn: Arc<Mutex<Connection>>,
}

#[derive(Debug, Clone)]
pub struct ClaimedCrawlUrl {
    pub id: i64,
    pub url: String,
    pub depth: usize,
    pub attempts: usize,
}

#[derive(Debug, Clone)]
pub struct StoredSnapshot {
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub content_hash: String,
}

impl CrawlJobStore {
    pub fn open(db_path: Option<&Path>) -> Result<Self, String> {
        let conn = match db_path {
            Some(p) => Connection::open(p).map_err(|e| format!("CRAWL_DB_OPEN_FAILED: {e}"))?,
            None => {
                Connection::open_in_memory().map_err(|e| format!("CRAWL_DB_MEM_FAILED: {e}"))?
            }
        };
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;
             CREATE TABLE IF NOT EXISTS crawl_jobs (
                 job_id TEXT PRIMARY KEY,
                 status TEXT NOT NULL,
                 seed_url TEXT NOT NULL,
                 origin TEXT NOT NULL,
                 config_json TEXT NOT NULL,
                 max_depth INTEGER NOT NULL,
                 max_pages INTEGER NOT NULL,
                 max_bytes INTEGER NOT NULL,
                 max_wall_time_secs INTEGER NOT NULL,
                 discovered_urls INTEGER NOT NULL DEFAULT 0,
                 crawled INTEGER NOT NULL DEFAULT 0,
                 succeeded INTEGER NOT NULL DEFAULT 0,
                 failed INTEGER NOT NULL DEFAULT 0,
                 robots_blocked INTEGER NOT NULL DEFAULT 0,
                 bytes_downloaded INTEGER NOT NULL DEFAULT 0,
                 pages_added INTEGER NOT NULL DEFAULT 0,
                 pages_changed INTEGER NOT NULL DEFAULT 0,
                 pages_removed INTEGER NOT NULL DEFAULT 0,
                 webhook_url TEXT,
                 webhook_secret TEXT,
                 owner_key_hash TEXT NOT NULL DEFAULT '',
                 error TEXT,
                 created_at TEXT NOT NULL,
                 updated_at TEXT NOT NULL,
                 finished_at TEXT
             );
             CREATE TABLE IF NOT EXISTS crawl_urls (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 job_id TEXT NOT NULL,
                 url TEXT NOT NULL,
                 depth INTEGER NOT NULL,
                 status TEXT NOT NULL DEFAULT 'pending',
                 claimed_at INTEGER,
                 lease_until INTEGER,
                 attempts INTEGER NOT NULL DEFAULT 0,
                 page_json TEXT,
                 UNIQUE(job_id, url)
             );
             CREATE INDEX IF NOT EXISTS idx_crawl_urls_job_status
                 ON crawl_urls(job_id, status, lease_until);
             CREATE TABLE IF NOT EXISTS crawl_page_snapshots (
                 origin TEXT NOT NULL,
                 url TEXT NOT NULL,
                 etag TEXT,
                 last_modified TEXT,
                 content_hash TEXT NOT NULL,
                 last_seen_job TEXT NOT NULL,
                 updated_at TEXT NOT NULL,
                 PRIMARY KEY(origin, url)
             );",
        )
        .map_err(|e| format!("CRAWL_DB_SCHEMA_FAILED: {e}"))?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn create_job(
        &self,
        job_id: &str,
        seed_url: &str,
        origin: &str,
        req: &CrawlRequest,
        max_depth: usize,
        max_pages: usize,
        max_bytes: usize,
        max_wall_time_secs: u64,
    ) -> Result<(), String> {
        let now = chrono::Utc::now().to_rfc3339();
        let cfg = serde_json::json!({
            "url": seed_url,
            "max_depth": max_depth,
            "max_pages": max_pages,
            "respect_robots": req.respect_robots,
            "use_sitemap": req.use_sitemap,
            "compress": req.compress,
            "max_text": req.max_text,
            "include_patterns": req.include_patterns,
            "exclude_patterns": req.exclude_patterns,
            "redact_pii": req.redact_pii,
            "delta_mode": req.delta_mode,
        })
        .to_string();

        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO crawl_jobs
             (job_id, status, seed_url, origin, config_json, max_depth, max_pages, max_bytes,
              max_wall_time_secs, webhook_url, webhook_secret, created_at, updated_at)
             VALUES (?1, 'queued', ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?11)",
            params![
                job_id,
                seed_url,
                origin,
                cfg,
                max_depth as i64,
                max_pages as i64,
                max_bytes as i64,
                max_wall_time_secs as i64,
                req.webhook_url.as_deref(),
                req.webhook_secret.as_deref(),
                now,
            ],
        )
        .map_err(|e| format!("CREATE_JOB_FAILED: {e}"))?;

        conn.execute(
            "INSERT OR IGNORE INTO crawl_urls (job_id, url, depth, status) VALUES (?1, ?2, 0, 'pending')",
            params![job_id, seed_url],
        )
        .map_err(|e| format!("ENQUEUE_SEED_FAILED: {e}"))?;
        Ok(())
    }

    pub fn enqueue_urls(&self, job_id: &str, urls: &[(String, usize)]) -> usize {
        if urls.is_empty() {
            return 0;
        }
        let conn = self.conn.lock();
        let mut added = 0usize;
        if let Ok(tx) = conn.unchecked_transaction() {
            if let Ok(mut stmt) = tx.prepare_cached(
                "INSERT OR IGNORE INTO crawl_urls (job_id, url, depth, status) VALUES (?1, ?2, ?3, 'pending')",
            ) {
                for (u, d) in urls {
                    if let Ok(rows) = stmt.execute(params![job_id, u, *d as i64]) {
                        added += rows;
                    }
                }
            }
            let total: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM crawl_urls WHERE job_id = ?1",
                    params![job_id],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            let _ = tx.execute(
                "UPDATE crawl_jobs SET discovered_urls = ?1, updated_at = ?2 WHERE job_id = ?3",
                params![total, chrono::Utc::now().to_rfc3339(), job_id],
            );
            let _ = tx.commit();
        }
        added
    }

    /// Atomically claims the next pending (or expired-lease) URL for `job_id`.
    pub fn claim_next_url(&self, job_id: &str, lease_secs: i64) -> Option<ClaimedCrawlUrl> {
        let now_ts = chrono::Utc::now().timestamp();
        let lease_until = now_ts + lease_secs.max(5);
        let mut conn = self.conn.lock();
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .ok()?;
        let _ = tx.execute(
            "UPDATE crawl_urls SET status = 'failed', lease_until = NULL
             WHERE job_id = ?1 AND status = 'leased' AND lease_until < ?2 AND attempts >= 3",
            params![job_id, now_ts],
        );
        let row: Option<(i64, String, i64, i64)> = tx
            .query_row(
                "SELECT id, url, depth, attempts FROM crawl_urls
                 WHERE job_id = ?1
                   AND (status = 'pending' OR (status = 'leased' AND lease_until < ?2))
                   AND attempts < 3
                 ORDER BY depth ASC, id ASC
                 LIMIT 1",
                params![job_id, now_ts],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .ok();
        let (id, url, depth, attempts) = row?;
        tx.execute(
            "UPDATE crawl_urls
             SET status = 'leased', claimed_at = ?1, lease_until = ?2, attempts = attempts + 1
             WHERE id = ?3",
            params![now_ts, lease_until, id],
        )
        .ok()?;
        tx.commit().ok()?;
        Some(ClaimedCrawlUrl {
            id,
            url,
            depth: depth.max(0) as usize,
            attempts: (attempts + 1).max(1) as usize,
        })
    }

    pub fn complete_url(&self, url_row_id: i64, status: &str, page_json: Option<&str>) {
        let conn = self.conn.lock();
        let _ = conn.execute(
            "UPDATE crawl_urls SET status = ?1, page_json = ?2, lease_until = NULL WHERE id = ?3",
            params![status, page_json, url_row_id],
        );
    }

    pub fn set_job_status(&self, job_id: &str, status: &str, error: Option<&str>) {
        let now = chrono::Utc::now().to_rfc3339();
        let finished = matches!(status, "completed" | "failed" | "cancelled").then_some(now.clone());
        let conn = self.conn.lock();
        let _ = conn.execute(
            "UPDATE crawl_jobs SET status = ?1, error = COALESCE(?2, error), updated_at = ?3,
             finished_at = COALESCE(?4, finished_at) WHERE job_id = ?5",
            params![status, error, now, finished, job_id],
        );
    }

    /// Atomically transitions a job from 'queued' -> 'running' only if not already cancelled.
    pub fn try_start_job(&self, job_id: &str) -> bool {
        let now = chrono::Utc::now().to_rfc3339();
        let conn = self.conn.lock();
        conn.execute(
            "UPDATE crawl_jobs SET status = 'running', updated_at = ?1
             WHERE job_id = ?2 AND status = 'queued'",
            params![now, job_id],
        )
        .map(|n| n > 0)
        .unwrap_or(false)
    }

    pub fn count_active_jobs(&self, owner_key_hash: Option<&str>) -> usize {
        let conn = self.conn.lock();
        match owner_key_hash {
            Some(owner) if !owner.is_empty() => conn
                .query_row(
                    "SELECT COUNT(*) FROM crawl_jobs WHERE status IN ('queued', 'running') AND owner_key_hash = ?1",
                    params![owner],
                    |r| r.get::<_, i64>(0),
                )
                .unwrap_or(0)
                .max(0) as usize,
            _ => conn
                .query_row(
                    "SELECT COUNT(*) FROM crawl_jobs WHERE status IN ('queued', 'running')",
                    [],
                    |r| r.get::<_, i64>(0),
                )
                .unwrap_or(0)
                .max(0) as usize,
        }
    }

    pub fn check_job_owner(&self, job_id: &str, caller_key_hash: &str) -> bool {
        let conn = self.conn.lock();
        let owner: Option<String> = conn
            .query_row(
                "SELECT owner_key_hash FROM crawl_jobs WHERE job_id = ?1",
                params![job_id],
                |r| r.get(0),
            )
            .ok();
        match owner {
            Some(o) if o.is_empty() => true,
            Some(o) => !caller_key_hash.is_empty() && o == caller_key_hash,
            None => true,
        }
    }

    pub fn set_job_owner(&self, job_id: &str, owner_key_hash: &str) {
        if owner_key_hash.is_empty() {
            return;
        }
        let conn = self.conn.lock();
        let _ = conn.execute(
            "UPDATE crawl_jobs SET owner_key_hash = ?1 WHERE job_id = ?2",
            params![owner_key_hash, job_id],
        );
    }

    pub fn update_job_counters(
        &self,
        job_id: &str,
        crawled: usize,
        succeeded: usize,
        failed: usize,
        robots_blocked: usize,
        bytes_downloaded: usize,
        pages_added: usize,
        pages_changed: usize,
        pages_removed: usize,
    ) {
        let conn = self.conn.lock();
        let _ = conn.execute(
            "UPDATE crawl_jobs SET
                crawled = ?1, succeeded = ?2, failed = ?3, robots_blocked = ?4,
                bytes_downloaded = ?5, pages_added = ?6, pages_changed = ?7,
                pages_removed = ?8, updated_at = ?9
             WHERE job_id = ?10",
            params![
                crawled as i64,
                succeeded as i64,
                failed as i64,
                robots_blocked as i64,
                bytes_downloaded as i64,
                pages_added as i64,
                pages_changed as i64,
                pages_removed as i64,
                chrono::Utc::now().to_rfc3339(),
                job_id,
            ],
        );
    }

    pub fn is_cancelled(&self, job_id: &str) -> bool {
        let conn = self.conn.lock();
        conn.query_row(
            "SELECT status FROM crawl_jobs WHERE job_id = ?1",
            params![job_id],
            |r| r.get::<_, String>(0),
        )
        .map(|s| s == "cancelled")
        .unwrap_or(false)
    }

    pub fn cancel_job(&self, job_id: &str) -> bool {
        let now = chrono::Utc::now().to_rfc3339();
        let conn = self.conn.lock();
        let changed = conn
            .execute(
                "UPDATE crawl_jobs SET status = 'cancelled', updated_at = ?1, finished_at = ?1
                 WHERE job_id = ?2 AND status IN ('queued', 'running')",
                params![now, job_id],
            )
            .unwrap_or(0);
        changed > 0
    }

    pub fn get_job_status(&self, job_id: &str, include_pages: bool) -> Option<CrawlJobStatus> {
        let conn = self.conn.lock();
        let mut st = conn
            .query_row(
                "SELECT job_id, status, seed_url, origin, max_depth, max_pages, discovered_urls,
                        crawled, succeeded, failed, robots_blocked, bytes_downloaded,
                        pages_added, pages_changed, pages_removed, created_at, updated_at,
                        finished_at, error
                 FROM crawl_jobs WHERE job_id = ?1",
                params![job_id],
                |r| {
                    Ok(CrawlJobStatus {
                        ok: true,
                        job_id: r.get(0)?,
                        status: r.get(1)?,
                        seed_url: r.get(2)?,
                        origin: r.get(3)?,
                        max_depth: r.get::<_, i64>(4)?.max(0) as usize,
                        max_pages: r.get::<_, i64>(5)?.max(0) as usize,
                        discovered_urls: r.get::<_, i64>(6)?.max(0) as usize,
                        crawled: r.get::<_, i64>(7)?.max(0) as usize,
                        succeeded: r.get::<_, i64>(8)?.max(0) as usize,
                        failed: r.get::<_, i64>(9)?.max(0) as usize,
                        robots_blocked: r.get::<_, i64>(10)?.max(0) as usize,
                        bytes_downloaded: r.get::<_, i64>(11)?.max(0) as usize,
                        pages_added: r.get::<_, i64>(12)?.max(0) as usize,
                        pages_changed: r.get::<_, i64>(13)?.max(0) as usize,
                        pages_removed: r.get::<_, i64>(14)?.max(0) as usize,
                        created_at: r.get(15)?,
                        updated_at: r.get(16)?,
                        finished_at: r.get(17)?,
                        error: r.get(18)?,
                        pages: Vec::new(),
                    })
                },
            )
            .ok()?;

        if include_pages {
            if let Ok(mut stmt) = conn.prepare(
                "SELECT depth, page_json FROM crawl_urls
                 WHERE job_id = ?1 AND page_json IS NOT NULL
                 ORDER BY id ASC LIMIT 200",
            ) {
                if let Ok(rows) = stmt.query_map(params![job_id], |r| {
                    Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
                }) {
                    for row in rows.flatten() {
                        if let Ok(page) = serde_json::from_str(&row.1) {
                            st.pages.push(CrawlPageEntry {
                                depth: row.0.max(0) as usize,
                                page,
                            });
                        }
                    }
                }
            }
        }

        Some(st)
    }

    pub fn get_snapshot(&self, origin: &str, url: &str) -> Option<StoredSnapshot> {
        let conn = self.conn.lock();
        conn.query_row(
            "SELECT etag, last_modified, content_hash FROM crawl_page_snapshots
             WHERE origin = ?1 AND url = ?2",
            params![origin, url],
            |r| {
                Ok(StoredSnapshot {
                    etag: r.get(0)?,
                    last_modified: r.get(1)?,
                    content_hash: r.get(2)?,
                })
            },
        )
        .ok()
    }

    /// Upserts a page snapshot and returns `"page_added"`, `"page_changed"`, or `"unchanged"`.
    pub fn upsert_snapshot(
        &self,
        origin: &str,
        url: &str,
        etag: Option<&str>,
        last_modified: Option<&str>,
        content_hash: &str,
        job_id: &str,
    ) -> &'static str {
        let prev = self.get_snapshot(origin, url);
        let outcome = match prev {
            None => "page_added",
            Some(ref p) if p.content_hash != content_hash => "page_changed",
            Some(_) => "unchanged",
        };
        let conn = self.conn.lock();
        let _ = conn.execute(
            "INSERT INTO crawl_page_snapshots (origin, url, etag, last_modified, content_hash, last_seen_job, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(origin, url) DO UPDATE SET
               etag = excluded.etag,
               last_modified = excluded.last_modified,
               content_hash = excluded.content_hash,
               last_seen_job = excluded.last_seen_job,
               updated_at = excluded.updated_at",
            params![
                origin,
                url,
                etag,
                last_modified,
                content_hash,
                job_id,
                chrono::Utc::now().to_rfc3339(),
            ],
        );
        outcome
    }

    /// Counts previously seen URLs for `origin` that were NOT seen in `job_id`.
    pub fn count_removed_pages(&self, origin: &str, job_id: &str) -> usize {
        let conn = self.conn.lock();
        conn.query_row(
            "SELECT COUNT(*) FROM crawl_page_snapshots WHERE origin = ?1 AND last_seen_job != ?2",
            params![origin, job_id],
            |r| r.get::<_, i64>(0),
        )
        .map(|c| c.max(0) as usize)
        .unwrap_or(0)
    }

    /// Reclaims expired leases on startup/crash-recovery.
    pub fn reclaim_expired_leases(&self) -> usize {
        let now_ts = chrono::Utc::now().timestamp();
        let conn = self.conn.lock();
        conn.execute(
            "UPDATE crawl_urls SET status = 'pending', lease_until = NULL
             WHERE status = 'leased' AND lease_until < ?1",
            params![now_ts],
        )
        .unwrap_or(0)
    }
}

// =============================================================================
// Regex include/exclude URL filtering helper
// =============================================================================

fn compile_patterns(patterns: &[String]) -> Result<Vec<Regex>, String> {
    if patterns.len() > 32 {
        return Err("TOO_MANY_REGEX_PATTERNS: max 32".into());
    }
    let mut out = Vec::with_capacity(patterns.len());
    for p in patterns {
        let trimmed = p.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.len() > 256 {
            return Err("REGEX_PATTERN_TOO_LONG: max 256 chars".into());
        }
        let re = regex::RegexBuilder::new(trimmed)
            .size_limit(256 * 1024)
            .dfa_size_limit(256 * 1024)
            .build()
            .map_err(|e| format!("INVALID_REGEX_PATTERN '{trimmed}': {e}"))?;
        out.push(re);
    }
    Ok(out)
}

fn url_matches_filters(url: &str, includes: &[Regex], excludes: &[Regex]) -> bool {
    if !includes.is_empty() && !includes.iter().any(|r| r.is_match(url)) {
        return false;
    }
    if excludes.iter().any(|r| r.is_match(url)) {
        return false;
    }
    true
}

// =============================================================================
// Pillar 4: Fast Site Discovery (`POST /v1/map`)
// =============================================================================

pub async fn run_site_map(
    state: &Arc<EngineState>,
    req: &MapRequest,
) -> Result<MapResponse, String> {
    let started = Instant::now();
    state.metrics.map_requests.fetch_add(1, Ordering::Relaxed);

    let seed = validate_url_syntax(req.url.trim(), state.allow_loopback_for_test)
        .map_err(|e| format!("SSRF_BLOCKED: {e}"))?;
    let includes = compile_patterns(&req.include_patterns)?;
    let excludes = compile_patterns(&req.exclude_patterns)?;

    let origin = format!(
        "{}://{}{}",
        seed.scheme(),
        seed.host_str().unwrap_or(""),
        seed.port().map(|p| format!(":{p}")).unwrap_or_default()
    );
    let seed_host = seed.host_str().unwrap_or("").to_ascii_lowercase();
    let seed_port = seed.port_or_known_default();
    let max_urls = req.max_urls.clamp(1, 5000);

    let robots = if req.respect_robots {
        state
            .host_policy
            .get_or_fetch_robots(&state.client, &seed, state.allow_loopback_for_test)
            .await
    } else {
        crate::net::robots::RobotsPolicy::allow_all()
    };

    let mut seen: HashSet<String> = HashSet::new();
    let mut discovered: Vec<String> = Vec::new();
    let mut sitemaps_used: Vec<String> = Vec::new();

    let host_allowed = |u: &Url| -> bool {
        let Some(h) = u.host_str() else {
            return false;
        };
        let hl = h.to_ascii_lowercase();
        if req.include_subdomains {
            hl == seed_host || hl.ends_with(&format!(".{seed_host}"))
        } else {
            hl == seed_host && u.port_or_known_default() == seed_port
        }
    };

    let try_add = |raw: &str, seen: &mut HashSet<String>, discovered: &mut Vec<String>| {
        if discovered.len() >= max_urls {
            return;
        }
        let canon = unwrap_and_canonicalize(raw, None).map(|u| u.to_string()).unwrap_or_else(|| raw.to_string());
        let Ok(u) = Url::parse(&canon) else {
            return;
        };
        if !host_allowed(&u) {
            return;
        }
        if req.respect_robots {
            let pq = match u.query() {
                Some(q) => format!("{}?{q}", u.path()),
                None => u.path().to_string(),
            };
            if !robots.is_allowed(&pq) {
                return;
            }
        }
        if !url_matches_filters(&canon, &includes, &excludes) {
            return;
        }
        if seen.insert(canon.clone()) {
            discovered.push(canon);
        }
    };

    try_add(seed.as_str(), &mut seen, &mut discovered);

    // Recursive sitemap discovery (robots.txt Sitemap: entries + /sitemap.xml)
    let mut sitemap_queue: VecDeque<String> = VecDeque::new();
    let mut visited_sitemaps: HashSet<String> = HashSet::new();
    for sm in &robots.sitemaps {
        if visited_sitemaps.insert(sm.clone()) {
            sitemap_queue.push_back(sm.clone());
        }
    }
    let default_sm = format!("{origin}/sitemap.xml");
    if visited_sitemaps.insert(default_sm.clone()) {
        sitemap_queue.push_back(default_sm);
    }

    static LOC_RE: once_cell::sync::Lazy<Regex> =
        once_cell::sync::Lazy::new(|| Regex::new(r"(?is)<loc>\s*([^<\s]+)\s*</loc>").unwrap());

    let mut sitemaps_fetched = 0usize;
    while let Some(sm_url) = sitemap_queue.pop_front() {
        if sitemaps_fetched >= 10 || discovered.len() >= max_urls {
            break;
        }
        let Ok(sm_parsed) = validate_url_syntax(&sm_url, state.allow_loopback_for_test) else {
            continue;
        };
        if !host_allowed(&sm_parsed) {
            continue;
        }
        sitemaps_fetched += 1;
        let Ok(outcome) = fetch_with_safe_redirects(
            &state.client,
            &sm_url,
            Duration::from_secs(6),
            Some("application/xml,text/xml,*/*"),
            None,
            state.allow_loopback_for_test,
        )
        .await
        else {
            continue;
        };
        if !outcome.response.status().is_success() {
            continue;
        }
        let Ok(bytes) = crate::net::read_body_capped(outcome.response, MAX_HTML_BYTES).await else {
            continue;
        };
        let body = String::from_utf8_lossy(&bytes);
        if body.contains("<sitemapindex") || body.contains("<urlset") {
            sitemaps_used.push(sm_url.clone());
        }
        let is_index = body.contains("<sitemapindex");
        for cap in LOC_RE.captures_iter(&body) {
            let loc = cap[1].trim().replace("&amp;", "&");
            if is_index {
                if visited_sitemaps.insert(loc.clone()) && sitemap_queue.len() < 20 {
                    sitemap_queue.push_back(loc);
                }
            } else {
                try_add(&loc, &mut seen, &mut discovered);
                if discovered.len() >= max_urls {
                    break;
                }
            }
        }
    }

    // Optional shallow link-only BFS on seed page when sitemaps are absent or shallow_bfs=true
    if (req.shallow_bfs || discovered.len() <= 1) && discovered.len() < max_urls {
        if let Ok(outcome) = fetch_with_safe_redirects(
            &state.client,
            seed.as_str(),
            Duration::from_secs(6),
            Some("text/html,application/xhtml+xml"),
            None,
            state.allow_loopback_for_test,
        )
        .await
        {
            if outcome.response.status().is_success() {
                if let Ok(bytes) = crate::net::read_body_capped(outcome.response, MAX_HTML_BYTES).await {
                    let html = String::from_utf8_lossy(&bytes);
                    let links = extract_same_origin_links_from_html(
                        &html,
                        &outcome.final_url,
                        &seed_host,
                        seed_port,
                    );
                    for link in links {
                        try_add(&link, &mut seen, &mut discovered);
                    }
                }
            }
        }
    }

    Ok(MapResponse {
        ok: true,
        seed_url: seed.to_string(),
        total_discovered: discovered.len(),
        urls: discovered,
        sitemaps_used,
        duration_ms: started.elapsed().as_millis(),
    })
}

// =============================================================================
// Pillar 4: HMAC-SHA256 Signed Webhooks with 30s Timeout & Exponential Backoff
// =============================================================================

pub async fn deliver_webhook(
    state: &Arc<EngineState>,
    webhook_url: &str,
    webhook_secret: Option<&str>,
    event: &str,
    payload: serde_json::Value,
) -> bool {
    let Ok(parsed_url) = validate_url_syntax(webhook_url, state.allow_loopback_for_test) else {
        state
            .metrics
            .webhooks_delivered_failed
            .fetch_add(1, Ordering::Relaxed);
        return false;
    };

    let body_json = serde_json::json!({
        "event": event,
        "timestamp": chrono::Utc::now().to_rfc3339(),
        "data": payload,
    });
    let body_bytes = serde_json::to_vec(&body_json).unwrap_or_default();
    let secret = webhook_secret.unwrap_or("");
    let sig = format!("sha256={}", hmac_sha256_hex(secret.as_bytes(), &body_bytes));

    let backoffs = [0u64, 1, 3];
    for delay_secs in backoffs {
        if delay_secs > 0 {
            tokio::time::sleep(Duration::from_secs(delay_secs)).await;
        }
        let resp = state
            .client
            .post(parsed_url.clone())
            .timeout(Duration::from_secs(30))
            .header("Content-Type", "application/json")
            .header("X-Arix-Event", event)
            .header("X-Arix-Signature", &sig)
            .body(body_bytes.clone())
            .send()
            .await;

        if let Ok(r) = resp {
            let code = r.status().as_u16();
            if r.status().is_success() {
                state
                    .metrics
                    .webhooks_delivered_ok
                    .fetch_add(1, Ordering::Relaxed);
                return true;
            }
            if (400..500).contains(&code) && code != 408 && code != 429 {
                break;
            }
        }
    }

    state
        .metrics
        .webhooks_delivered_failed
        .fetch_add(1, Ordering::Relaxed);
    false
}

// =============================================================================
// Pillar 4: Async Persistent Crawl Job Submission + Background Worker
// =============================================================================

pub async fn submit_async_crawl(
    state: &Arc<EngineState>,
    req: &CrawlRequest,
) -> Result<CrawlAsyncAccepted, String> {
    let seed = validate_url_syntax(req.url.trim(), state.allow_loopback_for_test)
        .map_err(|e| format!("SSRF_BLOCKED: {e}"))?;
    let _ = compile_patterns(&req.include_patterns)?;
    let _ = compile_patterns(&req.exclude_patterns)?;
    if let Some(ref wh) = req.webhook_url {
        if !wh.trim().is_empty() {
            validate_url_syntax(wh.trim(), state.allow_loopback_for_test)
                .map_err(|e| format!("INVALID_WEBHOOK_URL: {e}"))?;
        }
    }

    let origin = format!(
        "{}://{}{}",
        seed.scheme(),
        seed.host_str().unwrap_or(""),
        seed.port().map(|p| format!(":{p}")).unwrap_or_default()
    );
    let max_depth = req.max_depth.clamp(0, 5);
    let max_pages = req.max_pages.clamp(1, crate::config::effective_max_crawl_pages());
    let max_bytes = req
        .max_bytes
        .unwrap_or(50 * 1024 * 1024)
        .clamp(64 * 1024, 100 * 1024 * 1024);
    let max_wall_time_secs = req.max_wall_time_secs.unwrap_or(300).clamp(5, 600);

    let job_id = crate::security::random_token_hex("crawl_", 12);
    state.crawl_jobs.create_job(
        &job_id,
        seed.as_str(),
        &origin,
        req,
        max_depth,
        max_pages,
        max_bytes,
        max_wall_time_secs,
    )?;

    let state_bg = Arc::clone(state);
    let req_bg = req.clone();
    let job_id_bg = job_id.clone();
    let origin_bg = origin.clone();
    tokio::spawn(async move {
        run_async_crawl_worker(
            state_bg,
            job_id_bg,
            origin_bg,
            req_bg,
            max_depth,
            max_pages,
            max_bytes,
            max_wall_time_secs,
        )
        .await;
    });

    Ok(CrawlAsyncAccepted {
        ok: true,
        status: "queued".to_string(),
        status_url: format!("/v1/crawl/{job_id}"),
        cancel_url: format!("/v1/crawl/{job_id}"),
        job_id,
    })
}

#[allow(clippy::too_many_arguments)]
async fn run_async_crawl_worker(
    state: Arc<EngineState>,
    job_id: String,
    origin: String,
    req: CrawlRequest,
    max_depth: usize,
    max_pages: usize,
    max_bytes: usize,
    max_wall_time_secs: u64,
) {
    struct ActiveCrawlGuard(Arc<EngineState>);
    impl Drop for ActiveCrawlGuard {
        fn drop(&mut self) {
            self.0.metrics.crawl_jobs_active.fetch_sub(1, Ordering::Relaxed);
        }
    }
    state.metrics.crawl_jobs_active.fetch_add(1, Ordering::Relaxed);
    let _active_guard = ActiveCrawlGuard(state.clone());
    if !state.crawl_jobs.try_start_job(&job_id) {
        return;
    }

    let started = Instant::now();
    let Ok(seed) = Url::parse(req.url.trim()) else {
        state
            .crawl_jobs
            .set_job_status(&job_id, "failed", Some("INVALID_SEED_URL"));
        return;
    };
    let seed_host = seed.host_str().unwrap_or("").to_ascii_lowercase();
    let seed_port = seed.port_or_known_default();
    let includes = compile_patterns(&req.include_patterns).unwrap_or_default();
    let excludes = compile_patterns(&req.exclude_patterns).unwrap_or_default();

    let robots = if req.respect_robots {
        state
            .host_policy
            .get_or_fetch_robots(&state.client, &seed, state.allow_loopback_for_test)
            .await
    } else {
        crate::net::robots::RobotsPolicy::allow_all()
    };

    if req.use_sitemap && max_pages > 1 {
        let sitemap_url = robots
            .sitemaps
            .first()
            .cloned()
            .unwrap_or_else(|| format!("{origin}/sitemap.xml"));
        let poll = poll_sitemap_or_feed(
            &state.client,
            &sitemap_url,
            None,
            None,
            max_pages.saturating_sub(1),
            state.allow_loopback_for_test,
        )
        .await;
        let mut to_add = Vec::new();
        for cand in poll.urls {
            if let Ok(u) = Url::parse(&cand.url) {
                if u.host_str().unwrap_or("").eq_ignore_ascii_case(&seed_host)
                    && u.port_or_known_default() == seed_port
                    && url_matches_filters(u.as_str(), &includes, &excludes)
                {
                    to_add.push((u.to_string(), 1.min(max_depth)));
                }
            }
        }
        state.crawl_jobs.enqueue_urls(&job_id, &to_add);
    }

    let mut crawled = 0usize;
    let mut succeeded = 0usize;
    let mut failed = 0usize;
    let mut robots_blocked = 0usize;
    let mut bytes_downloaded = 0usize;
    let mut pages_added = 0usize;
    let mut pages_changed = 0usize;

    while crawled < max_pages
        && bytes_downloaded < max_bytes
        && started.elapsed() < Duration::from_secs(max_wall_time_secs)
    {
        if state.crawl_jobs.is_cancelled(&job_id) {
                return;
        }
        let Some(item) = state.crawl_jobs.claim_next_url(&job_id, 45) else {
            break;
        };

        let Ok(parsed_cur) = Url::parse(&item.url) else {
            state.crawl_jobs.complete_url(item.id, "failed", None);
            continue;
        };

        if req.respect_robots {
            let pq = match parsed_cur.query() {
                Some(q) => format!("{}?{q}", parsed_cur.path()),
                None => parsed_cur.path().to_string(),
            };
            if !robots.is_allowed(&pq) {
                robots_blocked += 1;
                state.metrics.robots_blocks.fetch_add(1, Ordering::Relaxed);
                state.crawl_jobs.complete_url(item.id, "robots_blocked", None);
                state.crawl_jobs.update_job_counters(
                    &job_id,
                    crawled,
                    succeeded,
                    failed,
                    robots_blocked,
                    bytes_downloaded,
                    pages_added,
                    pages_changed,
                    0,
                );
                continue;
            }
            state
                .host_policy
                .wait_if_throttled(&seed_host, robots.crawl_delay)
                .await;
        }

        let prior_snap = if req.delta_mode {
            state.crawl_jobs.get_snapshot(&origin, &item.url)
        } else {
            None
        };

        let opts = ExtractionOptions {
            redact_pii: req.redact_pii,
            session_id: Some(job_id.clone()),
            if_modified_since: prior_snap.as_ref().and_then(|s| s.last_modified.clone()),
            if_none_match: prior_snap.as_ref().and_then(|s| s.etag.clone()),
            ..Default::default()
        };

        let _permit = state.supervisor.aimd.acquire().await;
        let (page, discovered_links) = extract_one_url_with_links_and_options(
            &state.client,
            &state.supervisor,
            &state.page_cache,
            Some(&state.local_index),
            Some(&state.host_policy),
            Some(&state.metrics),
            &item.url,
            req.max_text,
            req.compress,
            state.allow_loopback_for_test,
            &seed_host,
            seed_port,
            &opts,
        )
        .await;

        crawled += 1;
        bytes_downloaded = bytes_downloaded.saturating_add(page.source_bytes);
        if page.ok {
            succeeded += 1;
            if req.delta_mode {
                let text_ref = page.text.as_deref().unwrap_or("");
                let hash = sha256_hex(text_ref.as_bytes());
                let delta = state.crawl_jobs.upsert_snapshot(
                    &origin,
                    &item.url,
                    page.etag.as_deref(),
                    page.last_modified.as_deref(),
                    &hash,
                    &job_id,
                );
                match delta {
                    "page_added" => pages_added += 1,
                    "page_changed" => {
                        pages_changed += 1;
                        if let Some(ref wh) = req.webhook_url {
                            if !wh.trim().is_empty() {
                                let _ = deliver_webhook(
                                    &state,
                                    wh.trim(),
                                    req.webhook_secret.as_deref(),
                                    "page.changed",
                                    serde_json::json!({
                                        "job_id": job_id,
                                        "url": item.url,
                                        "content_hash": hash,
                                    }),
                                )
                                .await;
                            }
                        }
                    }
                    _ => {}
                }
            }
            if item.depth < max_depth {
                let next: Vec<(String, usize)> = discovered_links
                    .into_iter()
                    .filter(|l| url_matches_filters(l, &includes, &excludes))
                    .map(|l| (l, item.depth + 1))
                    .collect();
                state.crawl_jobs.enqueue_urls(&job_id, &next);
            }
        } else {
            failed += 1;
        }

        let page_json = serde_json::to_string(&page).ok();
        state.crawl_jobs.complete_url(
            item.id,
            if page.ok { "done" } else { "failed" },
            page_json.as_deref(),
        );
        state.crawl_jobs.update_job_counters(
            &job_id,
            crawled,
            succeeded,
            failed,
            robots_blocked,
            bytes_downloaded,
            pages_added,
            pages_changed,
            0,
        );
    }

    let pages_removed = if req.delta_mode {
        state.crawl_jobs.count_removed_pages(&origin, &job_id)
    } else {
        0
    };
    state.crawl_jobs.update_job_counters(
        &job_id,
        crawled,
        succeeded,
        failed,
        robots_blocked,
        bytes_downloaded,
        pages_added,
        pages_changed,
        pages_removed,
    );

    let final_status = if state.crawl_jobs.is_cancelled(&job_id) {
        "cancelled"
    } else if succeeded > 0 || crawled == 0 {
        "completed"
    } else {
        "failed"
    };
    if final_status != "cancelled" {
        state.crawl_jobs.set_job_status(&job_id, final_status, None);
    }

    if let Some(ref wh) = req.webhook_url {
        if !wh.trim().is_empty() && final_status != "cancelled" {
            let ev = if final_status == "completed" {
                "crawl.completed"
            } else {
                "crawl.failed"
            };
            let _ = deliver_webhook(
                &state,
                wh.trim(),
                req.webhook_secret.as_deref(),
                ev,
                serde_json::json!({
                    "job_id": job_id,
                    "status": final_status,
                    "crawled": crawled,
                    "succeeded": succeeded,
                    "failed": failed,
                    "pages_added": pages_added,
                    "pages_changed": pages_changed,
                    "pages_removed": pages_removed,
                }),
            )
            .await;
        }
    }

}

// =============================================================================
// Sync & NDJSON Streaming Site Crawl (`/v1/crawl` with async=false)
// =============================================================================

pub async fn run_site_crawl(
    state: &Arc<EngineState>,
    req: &CrawlRequest,
    stream_tx: Option<mpsc::Sender<CrawlStreamEvent>>,
) -> Result<CrawlResponse, String> {
    let started = Instant::now();
    let seed = validate_url_syntax(req.url.trim(), state.allow_loopback_for_test)
        .map_err(|e| format!("INVALID_SEED_URL: {e}"))?;
    let includes = compile_patterns(&req.include_patterns)?;
    let excludes = compile_patterns(&req.exclude_patterns)?;

    let origin = format!(
        "{}://{}{}",
        seed.scheme(),
        seed.host_str().unwrap_or(""),
        seed.port().map(|p| format!(":{p}")).unwrap_or_default()
    );
    let seed_host = seed.host_str().unwrap_or("").to_ascii_lowercase();
    let seed_port = seed.port_or_known_default();

    let max_depth = req.max_depth.clamp(0, 5);
    let max_pages = req.max_pages.clamp(1, crate::config::effective_max_crawl_pages());
    let max_bytes = req
        .max_bytes
        .unwrap_or(50 * 1024 * 1024)
        .clamp(64 * 1024, 100 * 1024 * 1024);
    let default_sync_deadline = if max_pages > 40 {
        90
    } else {
        crate::config::BATCH_DEADLINE_SECS
    };
    let deadline_secs = req
        .max_wall_time_secs
        .unwrap_or(default_sync_deadline)
        .clamp(5, 300);

    let robots = if req.respect_robots {
        state
            .host_policy
            .get_or_fetch_robots(&state.client, &seed, state.allow_loopback_for_test)
            .await
    } else {
        crate::net::robots::RobotsPolicy::allow_all()
    };

    let mut queue: VecDeque<(String, usize)> = VecDeque::new();
    let mut visited: HashSet<String> = HashSet::new();

    let seed_str = seed.to_string();
    visited.insert(seed_str.clone());
    queue.push_back((seed_str.clone(), 0));

    let mut sitemap_seeded = 0usize;
    if req.use_sitemap && max_pages > 1 {
        let sitemap_url = robots
            .sitemaps
            .first()
            .cloned()
            .unwrap_or_else(|| format!("{origin}/sitemap.xml"));
        let poll = poll_sitemap_or_feed(
            &state.client,
            &sitemap_url,
            None,
            None,
            max_pages.saturating_sub(1),
            state.allow_loopback_for_test,
        )
        .await;
        for cand in poll.urls {
            if let Ok(u) = Url::parse(&cand.url) {
                if u.host_str().unwrap_or("").eq_ignore_ascii_case(&seed_host)
                    && u.port_or_known_default() == seed_port
                    && url_matches_filters(u.as_str(), &includes, &excludes)
                {
                    let canonical = u.to_string();
                    if visited.insert(canonical.clone()) {
                        queue.push_back((canonical, 1.min(max_depth)));
                        sitemap_seeded += 1;
                    }
                }
            }
        }
    }

    if let Some(ref tx) = stream_tx {
        let _ = tx
            .send(CrawlStreamEvent::Start {
                seed_url: seed_str.clone(),
                origin: origin.clone(),
                max_depth,
                max_pages,
                sitemap_seeded,
            })
            .await;
    }

    let mut pages: Vec<CrawlPageEntry> = Vec::new();
    let mut robots_blocked = 0usize;
    let mut succeeded = 0usize;
    let mut failed = 0usize;
    let mut bytes_downloaded = 0usize;

    let session_id = format!("sync_crawl_{}", &crate::security::next_request_id()[..8]);

    while let Some((current_url, depth)) = queue.pop_front() {
        if pages.len() >= max_pages
            || bytes_downloaded >= max_bytes
            || started.elapsed() > Duration::from_secs(deadline_secs)
        {
            break;
        }

        let parsed_cur = match Url::parse(&current_url) {
            Ok(u) => u,
            Err(_) => continue,
        };

        if req.respect_robots {
            let pq = match parsed_cur.query() {
                Some(q) => format!("{}?{q}", parsed_cur.path()),
                None => parsed_cur.path().to_string(),
            };
            if !robots.is_allowed(&pq) {
                robots_blocked += 1;
                state.metrics.robots_blocks.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            state
                .host_policy
                .wait_if_throttled(&seed_host, robots.crawl_delay)
                .await;
        }

        let opts = ExtractionOptions {
            redact_pii: req.redact_pii,
            session_id: Some(session_id.clone()),
            ..Default::default()
        };

        let _permit = state.supervisor.aimd.acquire().await;
        let (page, discovered_links) = extract_one_url_with_links_and_options(
            &state.client,
            &state.supervisor,
            &state.page_cache,
            Some(&state.local_index),
            Some(&state.host_policy),
            Some(&state.metrics),
            &current_url,
            req.max_text,
            req.compress,
            state.allow_loopback_for_test,
            &seed_host,
            seed_port,
            &opts,
        )
        .await;

        bytes_downloaded = bytes_downloaded.saturating_add(page.source_bytes);
        if page.ok {
            succeeded += 1;
        } else {
            failed += 1;
        }

        if let Some(ref fu) = page.final_url {
            visited.insert(fu.clone());
        }
        if page.ok && depth < max_depth && visited.len() < max_pages * 2 {
            for link in discovered_links {
                if visited.len() >= max_pages * 3 {
                    break;
                }
                if !url_matches_filters(&link, &includes, &excludes) {
                    continue;
                }
                if visited.insert(link.clone()) {
                    queue.push_back((link, depth + 1));
                }
            }
        }

        if let Some(ref tx) = stream_tx {
            let _ = tx
                .send(CrawlStreamEvent::Page {
                    depth,
                    page: page.clone(),
                })
                .await;
        }
        pages.push(CrawlPageEntry { depth, page });
    }

    let latency_ms = started.elapsed().as_millis();
    state.metrics.record_crawl_ms(latency_ms);

    let crawled = pages.len();
    let discovered_urls = visited.len();

    if let Some(ref tx) = stream_tx {
        let _ = tx
            .send(CrawlStreamEvent::Complete {
                ok: succeeded > 0 || crawled == 0,
                discovered_urls,
                crawled,
                succeeded,
                failed,
                robots_blocked,
                latency_ms,
            })
            .await;
    }

    Ok(CrawlResponse {
        ok: succeeded > 0 || crawled == 0,
        engine: format!("{ENGINE_NAME} v{ENGINE_VERSION} (Zero-AI)"),
        seed_url: seed_str,
        origin,
        max_depth,
        max_pages,
        discovered_urls,
        crawled,
        succeeded,
        failed,
        robots_blocked,
        latency_ms,
        pages,
    })
}
