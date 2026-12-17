use std::sync::Arc;
use std::collections::{HashMap, HashSet};
use std::path::Path;

use anyhow::Result;
use chrono::Utc;
use parking_lot::Mutex;
use rusqlite::{params, Connection, OptionalExtension};

use crate::types::PageDiff;

#[derive(Debug, Clone)]
pub struct LocalSearchHit {
    pub url: String,
    pub title: String,
    pub snippet: String,
    pub domain: String,
    pub published_at: Option<String>,
    pub bm25_rank: f64,
}

/// Persistent SQLite FTS5 local search index, historical snapshot store (for page diffing),
/// and rolling global document-frequency (IDF) table.
#[derive(Clone)]
pub struct LocalSearchIndex {
    conn: Arc<Mutex<Connection>>,
}

impl LocalSearchIndex {
    pub fn open_file(path: impl AsRef<Path>) -> Result<Self> {
        let conn = Connection::open(path)?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA temp_store = MEMORY;

            CREATE TABLE IF NOT EXISTS pages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL UNIQUE,
                canonical_url TEXT,
                domain TEXT NOT NULL,
                title TEXT NOT NULL,
                body TEXT NOT NULL,
                content_hash TEXT NOT NULL,
                published_at TEXT,
                etag TEXT,
                word_count INTEGER NOT NULL DEFAULT 0,
                fetched_at TEXT NOT NULL
            );

            CREATE VIRTUAL TABLE IF NOT EXISTS pages_fts USING fts5(
                url UNINDEXED,
                title,
                body,
                domain,
                content='pages',
                content_rowid='id',
                tokenize='porter unicode61'
            );

            CREATE TRIGGER IF NOT EXISTS pages_ai AFTER INSERT ON pages BEGIN
                INSERT INTO pages_fts(rowid, url, title, body, domain)
                VALUES (new.id, new.url, new.title, new.body, new.domain);
            END;

            CREATE TRIGGER IF NOT EXISTS pages_ad AFTER DELETE ON pages BEGIN
                INSERT INTO pages_fts(pages_fts, rowid, url, title, body, domain)
                VALUES ('delete', old.id, old.url, old.title, old.body, old.domain);
            END;

            CREATE TRIGGER IF NOT EXISTS pages_au AFTER UPDATE ON pages BEGIN
                INSERT INTO pages_fts(pages_fts, rowid, url, title, body, domain)
                VALUES ('delete', old.id, old.url, old.title, old.body, old.domain);
                INSERT INTO pages_fts(rowid, url, title, body, domain)
                VALUES (new.id, new.url, new.title, new.body, new.domain);
            END;

            CREATE TABLE IF NOT EXISTS page_snapshots (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                content_hash TEXT NOT NULL,
                body TEXT NOT NULL,
                fetched_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_snapshots_url ON page_snapshots(url, id DESC);

            CREATE TABLE IF NOT EXISTS global_df (
                term TEXT PRIMARY KEY,
                df INTEGER NOT NULL DEFAULT 1
            );

            CREATE TABLE IF NOT EXISTS corpus_meta (
                key TEXT PRIMARY KEY,
                val INTEGER NOT NULL
            );
            INSERT OR IGNORE INTO corpus_meta(key, val) VALUES ('total_docs', 0);
            ",
        )?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Indexes a crawled page, stores a historical snapshot if content changed,
    /// updates global DF/IDF statistics, and returns a deterministic `PageDiff`
    /// against the prior cached snapshot (if one existed).
    pub fn upsert_page_and_diff(
        &self,
        url: &str,
        canonical_url: Option<&str>,
        domain: &str,
        title: &str,
        body: &str,
        published_at: Option<&str>,
        etag: Option<&str>,
    ) -> Option<PageDiff> {
        let now = Utc::now().to_rfc3339();
        let new_hash = blake3::hash(body.as_bytes()).to_hex().to_string();
        let word_count = body.split_whitespace().count() as i64;

        let conn = self.conn.lock();

        // Check prior version for content-hash diffing
        let prev: Option<(String, String)> = conn
            .query_row(
                "SELECT content_hash, body FROM pages WHERE url = ?1",
                params![url],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .ok()
            .flatten();

        let is_new_doc = prev.is_none();
        let diff = prev.as_ref().map(|(prev_hash, prev_body)| {
            if prev_hash == &new_hash {
                PageDiff {
                    changed: false,
                    previous_hash: prev_hash.clone(),
                    current_hash: new_hash.clone(),
                    added_lines: 0,
                    removed_lines: 0,
                    summary: "Unchanged since previous snapshot".to_string(),
                }
            } else {
                compute_line_diff(prev_hash, &new_hash, prev_body, body)
            }
        });

        let should_snapshot = match &prev {
            None => true,
            Some((prev_hash, _)) => prev_hash != &new_hash,
        };

        let _ = conn.execute(
            "INSERT INTO pages(url, canonical_url, domain, title, body, content_hash, published_at, etag, word_count, fetched_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(url) DO UPDATE SET
               canonical_url = excluded.canonical_url,
               domain = excluded.domain,
               title = excluded.title,
               body = excluded.body,
               content_hash = excluded.content_hash,
               published_at = COALESCE(excluded.published_at, pages.published_at),
               etag = COALESCE(excluded.etag, pages.etag),
               word_count = excluded.word_count,
               fetched_at = excluded.fetched_at",
            params![
                url,
                canonical_url,
                domain,
                title,
                body,
                new_hash,
                published_at,
                etag,
                word_count,
                now
            ],
        );

        if should_snapshot {
            let _ = conn.execute(
                "INSERT INTO page_snapshots(url, content_hash, body, fetched_at) VALUES (?1, ?2, ?3, ?4)",
                params![url, new_hash, body, now],
            );
            // Retain at most 5 recent snapshots per URL to keep disk usage compact
            let _ = conn.execute(
                "DELETE FROM page_snapshots WHERE url = ?1 AND id NOT IN (
                    SELECT id FROM page_snapshots WHERE url = ?1 ORDER BY id DESC LIMIT 5
                )",
                params![url],
            );
        }

        if is_new_doc {
            let _ = conn.execute(
                "UPDATE corpus_meta SET val = val + 1 WHERE key = 'total_docs'",
                [],
            );
            let mut uniq_terms: HashSet<String> = HashSet::new();
            for tok in body
                .split(|c: char| !c.is_alphanumeric())
                .chain(title.split(|c: char| !c.is_alphanumeric()))
            {
                let t = tok.to_lowercase();
                if t.len() >= 2 && t.len() <= 40 {
                    uniq_terms.insert(t);
                    if uniq_terms.len() >= 256 {
                        break;
                    }
                }
            }
            if let Ok(mut stmt) = conn.prepare_cached(
                "INSERT INTO global_df(term, df) VALUES (?1, 1)
                 ON CONFLICT(term) DO UPDATE SET df = df + 1",
            ) {
                for term in uniq_terms {
                    let _ = stmt.execute(params![term]);
                }
            }
        }

        diff
    }

    /// Sub-50ms local FTS5 full-text search across previously crawled pages.
    pub fn search_fts(&self, raw_query: &str, limit: usize) -> Vec<LocalSearchHit> {
        let terms: Vec<String> = raw_query
            .split(|c: char| !c.is_alphanumeric())
            .filter(|t| t.len() >= 2)
            .map(|t| format!("\"{}\"", t.replace('"', "")))
            .take(10)
            .collect();
        if terms.is_empty() {
            return Vec::new();
        }
        let fts_query = terms.join(" OR ");
        let conn = self.conn.lock();
        let Ok(mut stmt) = conn.prepare(
            "SELECT p.url, p.title, snippet(pages_fts, 2, '', '', ' ... ', 28), p.domain, p.published_at, bm25(pages_fts)
             FROM pages_fts
             JOIN pages p ON p.id = pages_fts.rowid
             WHERE pages_fts MATCH ?1
             ORDER BY bm25(pages_fts)
             LIMIT ?2",
        ) else {
            return Vec::new();
        };

        let Ok(rows) = stmt.query_map(params![fts_query, limit as i64], |row| {
            Ok(LocalSearchHit {
                url: row.get(0)?,
                title: row.get(1)?,
                snippet: row.get(2)?,
                domain: row.get(3)?,
                published_at: row.get(4)?,
                bm25_rank: row.get(5)?,
            })
        }) else {
            return Vec::new();
        };

        rows.filter_map(|r| r.ok()).collect()
    }

    /// Returns `(total_docs, term -> df)` for persistent global IDF blending in ZFP-RNE.
    pub fn global_idf_stats(&self, terms: &[String]) -> (usize, HashMap<String, usize>) {
        let conn = self.conn.lock();
        let total_docs: i64 = conn
            .query_row(
                "SELECT val FROM corpus_meta WHERE key = 'total_docs'",
                [],
                |row| row.get(0),
            )
            .unwrap_or(0);

        let mut dfs = HashMap::new();
        if let Ok(mut stmt) = conn.prepare_cached("SELECT df FROM global_df WHERE term = ?1") {
            for t in terms {
                if let Ok(Some(df)) = stmt
                    .query_row(params![t.to_lowercase()], |row| row.get::<_, i64>(0))
                    .optional()
                {
                    dfs.insert(t.to_lowercase(), df.max(0) as usize);
                }
            }
        }
        (total_docs.max(0) as usize, dfs)
    }

    pub fn doc_count(&self) -> usize {
        let conn = self.conn.lock();
        conn.query_row("SELECT COUNT(*) FROM pages", [], |row| row.get::<_, i64>(0))
            .unwrap_or(0)
            .max(0) as usize
    }
}

fn compute_line_diff(
    prev_hash: &str,
    curr_hash: &str,
    prev_body: &str,
    curr_body: &str,
) -> PageDiff {
    let prev_lines: HashSet<&str> = prev_body.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    let curr_lines: HashSet<&str> = curr_body.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    let added = curr_lines.difference(&prev_lines).count();
    let removed = prev_lines.difference(&curr_lines).count();
    PageDiff {
        changed: true,
        previous_hash: prev_hash.to_string(),
        current_hash: curr_hash.to_string(),
        added_lines: added,
        removed_lines: removed,
        summary: format!("Updated: +{added} lines, -{removed} lines"),
    }
}
