//! Pillar 8: Security Guardrails, Pure-Rust SHA-256/HMAC-SHA256, PII Redaction,
//! Prompt-Injection Sanitization, Domain Allowlist/Denylist, Multi-Tenant API Keys,
//! Token-Bucket Rate Limiting, and SQLite Usage Analytics Store.

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use chrono::{Datelike, Utc};
use once_cell::sync::Lazy;
use parking_lot::Mutex;
use regex::Regex;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use url::Url;

// ============================================================================
// 1. PURE-RUST SHA-256 & HMAC-SHA256 (FIPS 180-4 / RFC 2104 / RFC 4231)
// ============================================================================

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(s, "{:02x}", b);
    }
    s
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex_encode(&sha256_bytes(data))
}

pub fn hmac_sha256_bytes(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let kh = sha256_bytes(key);
        k_block[..32].copy_from_slice(&kh);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut o_key_pad = [0x5cu8; 64];
    let mut i_key_pad = [0x36u8; 64];
    for i in 0..64 {
        o_key_pad[i] ^= k_block[i];
        i_key_pad[i] ^= k_block[i];
    }
    let mut inner = Vec::with_capacity(64 + msg.len());
    inner.extend_from_slice(&i_key_pad);
    inner.extend_from_slice(msg);
    let inner_hash = sha256_bytes(&inner);

    let mut outer = Vec::with_capacity(64 + 32);
    outer.extend_from_slice(&o_key_pad);
    outer.extend_from_slice(&inner_hash);
    sha256_bytes(&outer)
}

pub fn hmac_sha256_hex(key: &[u8], msg: &[u8]) -> String {
    hex_encode(&hmac_sha256_bytes(key, msg))
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

// ============================================================================
// 2. PII DETECTION & REDACTION (EMAIL, PHONE, LUHN CC, SSN, SECRET KEYS)
// ============================================================================

static RE_EMAIL: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)\b[a-z0-9._%+\-]{1,64}@[a-z0-9.\-]{1,253}\.[a-z]{2,12}\b").unwrap()
});
static RE_SSN: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\b\d{3}-\d{2}-\d{4}\b").unwrap());
static RE_SECRET_KEY: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\b(?:sk-[A-Za-z0-9_\-]{16,}|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|arix_live_[A-Za-z0-9_\-]{16,}|AIza[0-9A-Za-z\-_]{30,})\b").unwrap()
});
static RE_CC_CANDIDATE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\b(?:\d[ \-]?){13,19}\b").unwrap()
});
static RE_PHONE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?x)(?:(?:\+\d{1,3}[\s.\-]?)?(?:\(\d{2,4}\)[\s.\-]?|\d{3}[\s.\-])\d{3}[\s.\-]\d{4})\b").unwrap()
});

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PiiRedactionStats {
    pub emails: usize,
    pub phones: usize,
    pub credit_cards: usize,
    pub ssns: usize,
    pub keys: usize,
}

impl PiiRedactionStats {
    pub fn total(&self) -> usize {
        self.emails + self.phones + self.credit_cards + self.ssns + self.keys
    }
}

pub fn luhn_valid(digits: &str) -> bool {
    let nums: Vec<u32> = digits.chars().filter_map(|c| c.to_digit(10)).collect();
    if nums.len() < 13 || nums.len() > 19 {
        return false;
    }
    let mut sum = 0u32;
    let mut double = false;
    for &d in nums.iter().rev() {
        let mut v = d;
        if double {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
        double = !double;
    }
    sum % 10 == 0
}

pub fn redact_pii_text(input: &str) -> (String, PiiRedactionStats) {
    let mut stats = PiiRedactionStats::default();

    // 1. Secret keys first (highest specificity)
    let s1 = RE_SECRET_KEY.replace_all(input, |_caps: &regex::Captures| {
        stats.keys += 1;
        "[REDACTED_KEY]"
    });

    // 2. Emails
    let s2 = RE_EMAIL.replace_all(&s1, |_caps: &regex::Captures| {
        stats.emails += 1;
        "[REDACTED_EMAIL]"
    });

    // 3. SSNs
    let s3 = RE_SSN.replace_all(&s2, |_caps: &regex::Captures| {
        stats.ssns += 1;
        "[REDACTED_SSN]"
    });

    // 4. Luhn-validated credit card numbers
    let s4 = RE_CC_CANDIDATE.replace_all(&s3, |caps: &regex::Captures| {
        let raw = caps.get(0).map(|m| m.as_str()).unwrap_or("");
        let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
        if digits.len() >= 13 && digits.len() <= 19 && luhn_valid(&digits) {
            stats.credit_cards += 1;
            "[REDACTED_CARD]".to_string()
        } else {
            raw.to_string()
        }
    });

    // 5. Phone numbers
    let s5 = RE_PHONE.replace_all(&s4, |_caps: &regex::Captures| {
        stats.phones += 1;
        "[REDACTED_PHONE]"
    });

    (s5.into_owned(), stats)
}

// ============================================================================
// 3. PROMPT-INJECTION PATTERN DETECTOR (TEXT + HTML COMMENTS/HIDDEN SPANS)
// ============================================================================

static RE_PROMPT_INJECTION: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"(?i)(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|disregard\s+(?:all\s+)?(?:previous|prior)\s+instructions|you\s+are\s+now\s+(?:a\s+)?(?:system|developer|jailbroken)|<\|\s*(?:im_start|system|endoftext)\s*\|>|^\s*(?:system|developer|tool_call)\s*:\s*(?:override|execute|ignore|reveal))",
    )
    .unwrap()
});

pub fn looks_like_prompt_injection(s: &str) -> bool {
    if s.len() < 8 {
        return false;
    }
    RE_PROMPT_INJECTION.is_match(s)
}

pub fn sanitize_prompt_injection_lines(input: &str) -> (String, usize) {
    let mut stripped = 0usize;
    let mut kept = Vec::new();
    for line in input.lines() {
        if looks_like_prompt_injection(line) {
            stripped += 1;
        } else {
            kept.push(line);
        }
    }
    if stripped == 0 {
        (input.to_string(), 0)
    } else {
        (kept.join("\n"), stripped)
    }
}

// ============================================================================
// 4. DOMAIN ALLOWLIST / DENYLIST POLICY
// ============================================================================

pub fn env_domain_list(var: &str) -> Vec<String> {
    std::env::var(var)
        .unwrap_or_default()
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase().trim_start_matches("www.").to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

pub fn domain_matches_pattern(host: &str, pattern: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    let h = h.trim_start_matches("www.");
    let p = pattern.trim().to_ascii_lowercase();
    let p = p.trim_start_matches("*.");
    let p = p.trim_start_matches("www.");
    !p.is_empty() && (h == p || h.ends_with(&format!(".{p}")))
}

pub fn check_domain_policy(
    raw_url: &str,
    req_allowlist: Option<&[String]>,
    req_denylist: Option<&[String]>,
) -> Result<(), String> {
    let parsed = Url::parse(raw_url).map_err(|_| "INVALID_URL".to_string())?;
    let host = parsed.host_str().unwrap_or("").to_ascii_lowercase();

    let global_deny = env_domain_list("ARIX_DOMAIN_DENYLIST");
    let global_allow = env_domain_list("ARIX_DOMAIN_ALLOWLIST");

    for d in global_deny.iter().chain(req_denylist.unwrap_or(&[]).iter()) {
        if domain_matches_pattern(&host, d) {
            return Err(format!("DOMAIN_DENIED: {host}"));
        }
    }

    if !global_allow.is_empty() && !global_allow.iter().any(|a| domain_matches_pattern(&host, a)) {
        return Err(format!("DOMAIN_NOT_ALLOWLISTED: {host}"));
    }
    if let Some(req_list) = req_allowlist {
        if !req_list.is_empty() && !req_list.iter().any(|a| domain_matches_pattern(&host, a)) {
            return Err(format!("DOMAIN_NOT_ALLOWLISTED: {host}"));
        }
    }

    Ok(())
}

// ============================================================================
// 5. PER-KEY TOKEN BUCKET & MULTI-TENANT SQLITE AUTH / ANALYTICS STORE
// ============================================================================

static REQ_COUNTER: AtomicU64 = AtomicU64::new(1);

pub fn next_request_id() -> String {
    let seq = REQ_COUNTER.fetch_add(1, Ordering::Relaxed);
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    format!("req_{ts:x}_{seq:x}")
}

pub fn random_token_hex(prefix: &str, entropy_bytes: usize) -> String {
    let mut buf = vec![0u8; entropy_bytes.max(16)];
    let mut filled = false;
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        use std::io::Read;
        if f.read_exact(&mut buf).is_ok() {
            filled = true;
        }
    }
    if !filled {
        let mut seed = Vec::with_capacity(64);
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        seed.extend_from_slice(&ts.to_le_bytes());
        seed.extend_from_slice(&REQ_COUNTER.fetch_add(1, Ordering::Relaxed).to_le_bytes());
        seed.extend_from_slice(&std::process::id().to_le_bytes());
        let mut h = blake3::hash(&seed);
        let mut pos = 0;
        while pos < buf.len() {
            let take = (buf.len() - pos).min(32);
            buf[pos..pos + take].copy_from_slice(&h.as_bytes()[..take]);
            pos += take;
            if pos < buf.len() {
                h = blake3::hash(h.as_bytes());
            }
        }
    }
    let mut out = String::with_capacity(prefix.len() + entropy_bytes * 2);
    out.push_str(prefix);
    out.push_str(&hex_encode(&buf[..entropy_bytes]));
    out
}

#[derive(Debug, Clone, Serialize)]
pub struct AuthenticatedTenant {
    pub user_id: String,
    pub email: String,
    pub key_hash: String,
    pub key_prefix: String,
    pub plan: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditLogEvent {
    pub ts: String,
    pub request_id: String,
    pub key_hash: String,
    pub endpoint: String,
    pub status: u16,
    pub urls_count: usize,
    pub bytes: usize,
    pub tokens_saved: usize,
    pub duration_ms: u64,
    pub ai_minimal: bool,
}

struct TokenBucket {
    tokens: f64,
    last_refill: Instant,
    capacity: f64,
    refill_per_sec: f64,
}

pub struct AuthAndAnalyticsStore {
    conn: Mutex<Connection>,
    buckets: Mutex<HashMap<String, TokenBucket>>,
    monthly_limit: i64,
    daily_limit: i64,
}

impl AuthAndAnalyticsStore {
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        let conn = Connection::open(path)?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> anyhow::Result<Self> {
        let conn = Connection::open_in_memory()?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> anyhow::Result<Self> {
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE IF NOT EXISTS api_users (
                 id TEXT PRIMARY KEY,
                 email TEXT UNIQUE NOT NULL,
                 pass_hash TEXT NOT NULL,
                 plan TEXT NOT NULL DEFAULT 'free',
                 created_at TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS api_keys (
                 key_hash TEXT PRIMARY KEY,
                 user_id TEXT NOT NULL,
                 prefix TEXT NOT NULL,
                 revoked INTEGER NOT NULL DEFAULT 0,
                 created_at TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS api_sessions (
                 sess_hash TEXT PRIMARY KEY,
                 user_id TEXT NOT NULL,
                 email TEXT NOT NULL,
                 expires_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS api_usage_logs (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 ts TEXT NOT NULL,
                 day TEXT NOT NULL,
                 month TEXT NOT NULL,
                 user_id TEXT NOT NULL,
                 key_hash TEXT NOT NULL,
                 endpoint TEXT NOT NULL,
                 status INTEGER NOT NULL,
                 cost INTEGER NOT NULL DEFAULT 1,
                 latency_ms INTEGER NOT NULL DEFAULT 0,
                 urls_count INTEGER NOT NULL DEFAULT 0,
                 tokens_saved INTEGER NOT NULL DEFAULT 0,
                 ai_minimal INTEGER NOT NULL DEFAULT 0
             );
             CREATE INDEX IF NOT EXISTS idx_usage_user_month ON api_usage_logs(user_id, month);
             CREATE INDEX IF NOT EXISTS idx_usage_user_day ON api_usage_logs(user_id, day);",
        )?;
        let monthly_limit = std::env::var("ARIX_MONTHLY_LIMIT")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(5000);
        let daily_limit = std::env::var("ARIX_DAILY_LIMIT")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(250);
        Ok(Self {
            conn: Mutex::new(conn),
            buckets: Mutex::new(HashMap::new()),
            monthly_limit,
            daily_limit,
        })
    }

    fn hash_password(email: &str, password: &str) -> String {
        // Iterated HMAC-SHA256 stretching (PBKDF2-like) with per-email salt
        let salt = format!("arix_pw_v4:{}", email.to_ascii_lowercase());
        let mut acc = hmac_sha256_bytes(salt.as_bytes(), password.as_bytes());
        for _ in 0..4096 {
            acc = hmac_sha256_bytes(&acc, salt.as_bytes());
        }
        hex_encode(&acc)
    }

    pub fn signup(&self, email: &str, password: &str) -> Result<(String, String, String), (u16, &'static str, String)> {
        let norm_email = email.trim().to_ascii_lowercase();
        if !norm_email.contains('@') || norm_email.len() < 5 {
            return Err((400, "INVALID_EMAIL", "Valid email address required".into()));
        }
        if password.len() < 8 {
            return Err((400, "WEAK_PASSWORD", "Password must be at least 8 characters".into()));
        }
        let user_id = random_token_hex("usr_", 12);
        let pass_hash = Self::hash_password(&norm_email, password);
        let now = Utc::now().to_rfc3339();
        let raw_key = random_token_hex("arix_live_", 24);
        let key_hash = sha256_hex(raw_key.as_bytes());
        let prefix = raw_key.chars().take(18).collect::<String>();
        let sess_tok = random_token_hex("arix_sess_", 24);
        let sess_hash = sha256_hex(sess_tok.as_bytes());
        let exp = Utc::now().timestamp() + 7 * 86400;

        let conn = self.conn.lock();
        let exists: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM api_users WHERE email = ?1",
                params![norm_email],
                |r| r.get(0),
            )
            .unwrap_or(0);
        if exists > 0 {
            return Err((409, "EMAIL_EXISTS", "Account already exists; sign in instead".into()));
        }
        conn.execute(
            "INSERT INTO api_users (id, email, pass_hash, plan, created_at) VALUES (?1, ?2, ?3, 'free', ?4)",
            params![user_id, norm_email, pass_hash, now],
        )
        .map_err(|_| (500, "DB_ERROR", "Failed to create account".into()))?;
        conn.execute(
            "INSERT INTO api_keys (key_hash, user_id, prefix, revoked, created_at) VALUES (?1, ?2, ?3, 0, ?4)",
            params![key_hash, user_id, prefix, now],
        )
        .map_err(|_| (500, "DB_ERROR", "Failed to issue API key".into()))?;
        conn.execute(
            "INSERT INTO api_sessions (sess_hash, user_id, email, expires_at) VALUES (?1, ?2, ?3, ?4)",
            params![sess_hash, user_id, norm_email, exp],
        )
        .map_err(|_| (500, "DB_ERROR", "Failed to create session".into()))?;

        Ok((raw_key, sess_tok, prefix))
    }

    pub fn signin(&self, email: &str, password: &str) -> Result<(String, String), (u16, &'static str, String)> {
        let norm_email = email.trim().to_ascii_lowercase();
        let expected_hash = Self::hash_password(&norm_email, password);
        let conn = self.conn.lock();
        let row: Option<(String, String)> = conn
            .query_row(
                "SELECT id, pass_hash FROM api_users WHERE email = ?1",
                params![norm_email],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .ok();
        let Some((user_id, stored_hash)) = row else {
            return Err((401, "INVALID_CREDENTIALS", "Invalid email or password".into()));
        };
        if !ct_eq(expected_hash.as_bytes(), stored_hash.as_bytes()) {
            return Err((401, "INVALID_CREDENTIALS", "Invalid email or password".into()));
        }
        let sess_tok = random_token_hex("arix_sess_", 24);
        let sess_hash = sha256_hex(sess_tok.as_bytes());
        let exp = Utc::now().timestamp() + 7 * 86400;
        let _ = conn.execute(
            "INSERT INTO api_sessions (sess_hash, user_id, email, expires_at) VALUES (?1, ?2, ?3, ?4)",
            params![sess_hash, user_id, norm_email, exp],
        );
        Ok((sess_tok, norm_email))
    }

    pub fn signout(&self, sess_token: &str) {
        let sess_hash = sha256_hex(sess_token.as_bytes());
        let conn = self.conn.lock();
        let _ = conn.execute("DELETE FROM api_sessions WHERE sess_hash = ?1", params![sess_hash]);
    }

    pub fn verify_session(&self, sess_token: &str) -> Option<(String, String)> {
        let sess_hash = sha256_hex(sess_token.as_bytes());
        let now = Utc::now().timestamp();
        let conn = self.conn.lock();
        conn.query_row(
            "SELECT user_id, email FROM api_sessions WHERE sess_hash = ?1 AND expires_at > ?2",
            params![sess_hash, now],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .ok()
    }

    pub fn create_key_for_user(&self, user_id: &str) -> Result<(String, String), (u16, &'static str, String)> {
        let conn = self.conn.lock();
        let active: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM api_keys WHERE user_id = ?1 AND revoked = 0",
                params![user_id],
                |r| r.get(0),
            )
            .unwrap_or(0);
        if active >= 2 {
            return Err((400, "MAX_KEYS_REACHED", "Free tier allows at most 2 active API keys".into()));
        }
        let raw_key = random_token_hex("arix_live_", 24);
        let key_hash = sha256_hex(raw_key.as_bytes());
        let prefix = raw_key.chars().take(18).collect::<String>();
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO api_keys (key_hash, user_id, prefix, revoked, created_at) VALUES (?1, ?2, ?3, 0, ?4)",
            params![key_hash, user_id, prefix, now],
        )
        .map_err(|_| (500, "DB_ERROR", "Failed to create key".into()))?;
        Ok((raw_key, prefix))
    }

    pub fn revoke_key_by_prefix(&self, user_id: &str, prefix: &str) -> Result<(), (u16, &'static str, String)> {
        let conn = self.conn.lock();
        let changed = conn
            .execute(
                "UPDATE api_keys SET revoked = 1 WHERE user_id = ?1 AND prefix = ?2 AND revoked = 0",
                params![user_id, prefix],
            )
            .unwrap_or(0);
        if changed == 0 {
            return Err((404, "KEY_NOT_FOUND", "Active key prefix not found".into()));
        }
        Ok(())
    }

    pub fn rotate_key(&self, user_id: &str, old_prefix: Option<&str>) -> Result<(String, String), (u16, &'static str, String)> {
        let conn = self.conn.lock();
        if let Some(pref) = old_prefix {
            let changed = conn
                .execute(
                    "UPDATE api_keys SET revoked = 1 WHERE user_id = ?1 AND prefix = ?2 AND revoked = 0",
                    params![user_id, pref],
                )
                .unwrap_or(0);
            if changed == 0 {
                return Err((404, "KEY_NOT_FOUND", "Key prefix not found".into()));
            }
        } else {
            let _ = conn.execute(
                "UPDATE api_keys SET revoked = 1 WHERE key_hash = (SELECT key_hash FROM api_keys WHERE user_id = ?1 AND revoked = 0 ORDER BY created_at ASC LIMIT 1)",
                params![user_id],
            );
        }
        let raw_key = random_token_hex("arix_live_", 24);
        let key_hash = sha256_hex(raw_key.as_bytes());
        let prefix = raw_key.chars().take(18).collect::<String>();
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO api_keys (key_hash, user_id, prefix, revoked, created_at) VALUES (?1, ?2, ?3, 0, ?4)",
            params![key_hash, user_id, prefix, now],
        )
        .map_err(|_| (500, "DB_ERROR", "Failed to rotate key".into()))?;
        Ok((raw_key, prefix))
    }

    pub fn authenticate_api_key(&self, raw_key: &str) -> Result<AuthenticatedTenant, (u16, &'static str, String)> {
        let key_hash = sha256_hex(raw_key.as_bytes());
        let conn = self.conn.lock();
        let row: Option<(String, String, String, String, i64)> = conn
            .query_row(
                "SELECT k.user_id, u.email, k.prefix, u.plan, k.revoked
                 FROM api_keys k JOIN api_users u ON u.id = k.user_id
                 WHERE k.key_hash = ?1",
                params![key_hash],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .ok();
        let Some((user_id, email, key_prefix, plan, revoked)) = row else {
            return Err((401, "INVALID_API_KEY", "Invalid API key".into()));
        };
        if revoked != 0 {
            return Err((401, "API_KEY_REVOKED", "This API key has been revoked".into()));
        }
        Ok(AuthenticatedTenant {
            user_id,
            email,
            key_hash,
            key_prefix,
            plan,
        })
    }

    /// Checks optional per-key token bucket (configured via ARIX_KEY_RPS, default unlimited burst)
    /// and daily/monthly quotas.
    pub fn check_quota(&self, tenant: &AuthenticatedTenant, cost: i64) -> Result<(i64, i64), (u16, &'static str, String)> {
        // Optional per-key token bucket (only enforced when ARIX_KEY_RPS > 0; default unlimited burst)
        if let Ok(rps_str) = std::env::var("ARIX_KEY_RPS") {
            if let Ok(rps) = rps_str.parse::<f64>() {
                if rps > 0.0 {
                    let cap = (rps * 4.0).max(cost as f64);
                    let mut map = self.buckets.lock();
                    let now = Instant::now();
                    let b = map.entry(tenant.user_id.clone()).or_insert_with(|| TokenBucket {
                        tokens: cap,
                        last_refill: now,
                        capacity: cap,
                        refill_per_sec: rps,
                    });
                    let elapsed = now.duration_since(b.last_refill).as_secs_f64();
                    b.tokens = (b.tokens + elapsed * b.refill_per_sec).min(b.capacity);
                    b.last_refill = now;
                    if b.tokens < cost as f64 {
                        return Err((429, "RATE_LIMITED", "Per-key token bucket rate limit exceeded".into()));
                    }
                    b.tokens -= cost as f64;
                }
            }
        }

        let now = Utc::now();
        let day = format!("{:04}-{:02}-{:02}", now.year(), now.month(), now.day());
        let month = format!("{:04}-{:02}", now.year(), now.month());
        let conn = self.conn.lock();
        let used_month: i64 = conn
            .query_row(
                "SELECT COALESCE(SUM(cost), 0) FROM api_usage_logs WHERE user_id = ?1 AND month = ?2 AND status < 400",
                params![tenant.user_id, month],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let used_day: i64 = conn
            .query_row(
                "SELECT COALESCE(SUM(cost), 0) FROM api_usage_logs WHERE user_id = ?1 AND day = ?2 AND status < 400",
                params![tenant.user_id, day],
                |r| r.get(0),
            )
            .unwrap_or(0);

        if used_month + cost > self.monthly_limit {
            return Err((429, "RATE_LIMITED", "Monthly quota exceeded".into()));
        }
        if used_day + cost > self.daily_limit {
            return Err((429, "RATE_LIMITED", "Daily quota exceeded".into()));
        }
        Ok((self.daily_limit - used_day - cost, self.monthly_limit - used_month - cost))
    }

    pub fn record_usage(
        &self,
        tenant: &AuthenticatedTenant,
        endpoint: &str,
        status: u16,
        cost: i64,
        latency_ms: u64,
        urls_count: usize,
        tokens_saved: usize,
        ai_minimal: bool,
    ) {
        let now = Utc::now();
        let ts = now.to_rfc3339();
        let day = format!("{:04}-{:02}-{:02}", now.year(), now.month(), now.day());
        let month = format!("{:04}-{:02}", now.year(), now.month());
        let conn = self.conn.lock();
        let _ = conn.execute(
            "INSERT INTO api_usage_logs (ts, day, month, user_id, key_hash, endpoint, status, cost, latency_ms, urls_count, tokens_saved, ai_minimal)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                ts,
                day,
                month,
                tenant.user_id,
                tenant.key_hash,
                endpoint,
                status as i64,
                cost,
                latency_ms as i64,
                urls_count as i64,
                tokens_saved as i64,
                if ai_minimal { 1i64 } else { 0i64 }
            ],
        );
    }

    pub fn get_usage_dashboard(&self, user_id: &str) -> serde_json::Value {
        let now = Utc::now();
        let today = format!("{:04}-{:02}-{:02}", now.year(), now.month(), now.day());
        let month = format!("{:04}-{:02}", now.year(), now.month());
        let conn = self.conn.lock();

        let (email, plan): (String, String) = conn
            .query_row(
                "SELECT email, plan FROM api_users WHERE id = ?1",
                params![user_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap_or_else(|_| ("unknown".into(), "free".into()));

        let used_month: i64 = conn
            .query_row(
                "SELECT COALESCE(SUM(cost), 0) FROM api_usage_logs WHERE user_id = ?1 AND month = ?2 AND status < 400",
                params![user_id, month],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let used_today: i64 = conn
            .query_row(
                "SELECT COALESCE(SUM(cost), 0) FROM api_usage_logs WHERE user_id = ?1 AND day = ?2 AND status < 400",
                params![user_id, today],
                |r| r.get(0),
            )
            .unwrap_or(0);

        let (total_reqs, total_lat, tokens_saved_total, success_count, error_count): (i64, i64, i64, i64, i64) = conn
            .query_row(
                "SELECT COUNT(*), COALESCE(SUM(latency_ms), 0), COALESCE(SUM(tokens_saved), 0),
                        COALESCE(SUM(CASE WHEN status < 400 THEN 1 ELSE 0 END), 0),
                        COALESCE(SUM(CASE WHEN status >= 400 THEN 1 ELSE 0 END), 0)
                 FROM api_usage_logs WHERE user_id = ?1",
                params![user_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .unwrap_or((0, 0, 0, 0, 0));

        // 14-day daily history
        let mut daily_history = Vec::with_capacity(14);
        for offset in (0..14).rev() {
            let d = now - chrono::Duration::days(offset);
            let ds = format!("{:04}-{:02}-{:02}", d.year(), d.month(), d.day());
            let (reqs, errs, tok): (i64, i64, i64) = conn
                .query_row(
                    "SELECT COUNT(*), COALESCE(SUM(CASE WHEN status >= 400 THEN 1 ELSE 0 END), 0), COALESCE(SUM(tokens_saved), 0)
                     FROM api_usage_logs WHERE user_id = ?1 AND day = ?2",
                    params![user_id, ds],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .unwrap_or((0, 0, 0));
            daily_history.push(serde_json::json!({
                "day": ds,
                "requests": reqs,
                "errors": errs,
                "tokens_saved": tok,
            }));
        }

        // Endpoint breakdown
        let mut ep_stmt = conn
            .prepare(
                "SELECT endpoint, COUNT(*), COALESCE(AVG(latency_ms), 0), COALESCE(SUM(tokens_saved), 0), COALESCE(SUM(cost), 0)
                 FROM api_usage_logs WHERE user_id = ?1 GROUP BY endpoint ORDER BY COUNT(*) DESC LIMIT 20",
            )
            .ok();
        let mut endpoint_breakdown = Vec::new();
        if let Some(ref mut stmt) = ep_stmt {
            if let Ok(rows) = stmt.query_map(params![user_id], |r| {
                Ok(serde_json::json!({
                    "endpoint": r.get::<_, String>(0)?,
                    "requests": r.get::<_, i64>(1)?,
                    "avg_latency_ms": r.get::<_, f64>(2)?.round() as i64,
                    "tokens_saved": r.get::<_, i64>(3)?,
                    "credits": r.get::<_, i64>(4)?,
                }))
            }) {
                for row in rows.flatten() {
                    endpoint_breakdown.push(row);
                }
            }
        }

        // Recent logs (last 25)
        let mut log_stmt = conn
            .prepare(
                "SELECT ts, endpoint, status, cost, latency_ms, urls_count, tokens_saved, ai_minimal
                 FROM api_usage_logs WHERE user_id = ?1 ORDER BY id DESC LIMIT 25",
            )
            .ok();
        let mut recent_logs = Vec::new();
        if let Some(ref mut stmt) = log_stmt {
            if let Ok(rows) = stmt.query_map(params![user_id], |r| {
                Ok(serde_json::json!({
                    "ts": r.get::<_, String>(0)?,
                    "endpoint": r.get::<_, String>(1)?,
                    "status": r.get::<_, i64>(2)?,
                    "cost": r.get::<_, i64>(3)?,
                    "latency_ms": r.get::<_, i64>(4)?,
                    "urls_count": r.get::<_, i64>(5)?,
                    "tokens_saved": r.get::<_, i64>(6)?,
                    "ai_minimal": r.get::<_, i64>(7)? != 0,
                }))
            }) {
                for row in rows.flatten() {
                    recent_logs.push(row);
                }
            }
        }

        // Masked keys list
        let mut key_stmt = conn
            .prepare(
                "SELECT k.prefix, k.revoked, k.created_at,
                        (SELECT COUNT(*) FROM api_usage_logs l WHERE l.key_hash = k.key_hash)
                 FROM api_keys k WHERE k.user_id = ?1 ORDER BY k.created_at DESC",
            )
            .ok();
        let mut keys = Vec::new();
        if let Some(ref mut stmt) = key_stmt {
            if let Ok(rows) = stmt.query_map(params![user_id], |r| {
                Ok(serde_json::json!({
                    "prefix": r.get::<_, String>(0)?,
                    "revoked": r.get::<_, i64>(1)? != 0,
                    "created_at": r.get::<_, String>(2)?,
                    "requests": r.get::<_, i64>(3)?,
                }))
            }) {
                for row in rows.flatten() {
                    keys.push(row);
                }
            }
        }

        serde_json::json!({
            "ok": true,
            "email": email,
            "plan": plan,
            "storage_backend": "sqlite-rust",
            "quota": {
                "used_month": used_month,
                "limit_month": self.monthly_limit,
                "remaining_month": (self.monthly_limit - used_month).max(0),
                "reset_month_utc": month,
                "used_today": used_today,
                "limit_today": self.daily_limit,
                "remaining_today": (self.daily_limit - used_today).max(0),
                "used_minute": 0,
                "limit_minute": null,
                "remaining_minute": null,
            },
            "analytics": {
                "avg_latency_ms": if total_reqs > 0 { total_lat / total_reqs } else { 0 },
                "tokens_saved_total": tokens_saved_total,
                "success_count": success_count,
                "error_count": error_count,
                "daily_history": daily_history,
                "endpoint_breakdown": endpoint_breakdown,
                "recent_logs": recent_logs,
            },
            "keys": keys,
        })
    }

    pub fn monthly_limit(&self) -> i64 {
        self.monthly_limit
    }

    pub fn daily_limit(&self) -> i64 {
        self.daily_limit
    }
}

pub fn emit_audit_log(ev: &AuditLogEvent) {
    if let Ok(line) = serde_json::to_string(ev) {
        eprintln!("[ARIX_AUDIT] {line}");
    }
}
