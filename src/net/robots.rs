use std::collections::HashMap;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use reqwest::Client;
use url::Url;

use crate::net::fetch_with_safe_redirects;

const ROBOTS_CACHE_TTL: Duration = Duration::from_secs(3600);
const MAX_ROBOTS_CACHE: usize = 512;
const MAX_CRAWL_DELAY_MS: u64 = 5_000;

#[derive(Debug, Clone)]
pub struct RobotsPolicy {
    pub disallowed_prefixes: Vec<String>,
    pub allowed_prefixes: Vec<String>,
    pub crawl_delay: Option<Duration>,
    pub sitemaps: Vec<String>,
    pub fetched_at: Instant,
}

impl RobotsPolicy {
    pub fn allow_all() -> Self {
        Self {
            disallowed_prefixes: Vec::new(),
            allowed_prefixes: Vec::new(),
            crawl_delay: None,
            sitemaps: Vec::new(),
            fetched_at: Instant::now(),
        }
    }

    pub fn parse(body: &str) -> Self {
        let mut disallowed = Vec::new();
        let mut allowed = Vec::new();
        let mut crawl_delay: Option<Duration> = None;
        let mut sitemaps = Vec::new();

        let mut applies = false;
        let mut matched_specific = false;

        for raw_line in body.lines() {
            let line = raw_line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let Some((k, v)) = line.split_once(':') else {
                continue;
            };
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            match key.as_str() {
                "user-agent" => {
                    let ua = val.to_ascii_lowercase();
                    if ua.contains("arix") {
                        applies = true;
                        matched_specific = true;
                        disallowed.clear();
                        allowed.clear();
                    } else if ua == "*" && !matched_specific {
                        applies = true;
                    } else {
                        applies = false;
                    }
                }
                "disallow" if applies => {
                    if !val.is_empty() {
                        disallowed.push(val.to_string());
                    }
                }
                "allow" if applies => {
                    if !val.is_empty() {
                        allowed.push(val.to_string());
                    }
                }
                "crawl-delay" if applies => {
                    if let Ok(secs) = val.parse::<f64>() {
                        if secs > 0.0 {
                            let ms = ((secs * 1000.0) as u64).min(MAX_CRAWL_DELAY_MS);
                            crawl_delay = Some(Duration::from_millis(ms));
                        }
                    }
                }
                "sitemap" => {
                    if val.starts_with("http://") || val.starts_with("https://") {
                        sitemaps.push(val.to_string());
                    }
                }
                _ => {}
            }
        }

        Self {
            disallowed_prefixes: disallowed,
            allowed_prefixes: allowed,
            crawl_delay,
            sitemaps,
            fetched_at: Instant::now(),
        }
    }

    pub fn is_allowed(&self, path_and_query: &str) -> bool {
        let longest_allow = self
            .allowed_prefixes
            .iter()
            .filter(|p| path_matches(path_and_query, p))
            .map(|p| p.len())
            .max()
            .unwrap_or(0);
        let longest_disallow = self
            .disallowed_prefixes
            .iter()
            .filter(|p| path_matches(path_and_query, p))
            .map(|p| p.len())
            .max()
            .unwrap_or(0);

        if longest_disallow == 0 {
            true
        } else {
            longest_allow >= longest_disallow
        }
    }
}

fn path_matches(path: &str, rule: &str) -> bool {
    if rule == "/" {
        return true;
    }
    if let Some(prefix) = rule.strip_suffix('$') {
        return path == prefix;
    }
    if rule.contains('*') {
        let parts: Vec<&str> = rule.split('*').filter(|p| !p.is_empty()).collect();
        let mut cursor = path;
        for part in parts {
            if let Some(idx) = cursor.find(part) {
                cursor = &cursor[idx + part.len()..];
            } else {
                return false;
            }
        }
        true
    } else {
        path.starts_with(rule)
    }
}

/// Per-host `robots.txt` cache + `Retry-After` / `Crawl-delay` rate controller.
pub struct HostPolicyManager {
    robots: Mutex<HashMap<String, RobotsPolicy>>,
    next_allowed_at: Mutex<HashMap<String, Instant>>,
}

impl HostPolicyManager {
    pub fn new() -> Self {
        Self {
            robots: Mutex::new(HashMap::new()),
            next_allowed_at: Mutex::new(HashMap::new()),
        }
    }

    pub async fn get_or_fetch_robots(
        &self,
        client: &Client,
        url: &Url,
        allow_loopback_for_test: bool,
    ) -> RobotsPolicy {
        let origin = format!(
            "{}://{}{}",
            url.scheme(),
            url.host_str().unwrap_or(""),
            url.port().map(|p| format!(":{p}")).unwrap_or_default()
        );
        {
            let guard = self.robots.lock();
            if let Some(policy) = guard.get(&origin) {
                if policy.fetched_at.elapsed() < ROBOTS_CACHE_TTL {
                    return policy.clone();
                }
            }
        }

        let robots_url = format!("{origin}/robots.txt");
        let policy = match fetch_with_safe_redirects(
            client,
            &robots_url,
            Duration::from_millis(2200),
            Some("text/plain,*/*;q=0.1"),
            None,
            allow_loopback_for_test,
        )
        .await
        {
            Ok(outcome) if outcome.response.status().is_success() => {
                let bytes = crate::net::read_body_capped(outcome.response, 512 * 1024)
                    .await
                    .unwrap_or_default();
                let text = String::from_utf8_lossy(&bytes);
                RobotsPolicy::parse(&text)
            }
            _ => RobotsPolicy::allow_all(),
        };

        let mut guard = self.robots.lock();
        if guard.len() >= MAX_ROBOTS_CACHE {
            if let Some(oldest) = guard
                .iter()
                .min_by_key(|(_, p)| p.fetched_at)
                .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest);
            }
        }
        guard.insert(origin, policy.clone());
        policy
    }

    /// Records a `Retry-After` header (seconds or HTTP-date) for a host.
    pub fn record_retry_after(&self, host: &str, retry_after_header: &str) {
        let secs = parse_retry_after_secs(retry_after_header).min(60);
        if secs == 0 {
            return;
        }
        let until = Instant::now() + Duration::from_secs(secs);
        let mut map = self.next_allowed_at.lock();
        if map.len() >= MAX_ROBOTS_CACHE {
            let now = Instant::now();
            map.retain(|_, t| *t > now);
        }
        map.insert(host.to_ascii_lowercase(), until);
    }

    /// Enforces per-host `Retry-After` or `Crawl-delay` before issuing a request.
    pub async fn wait_if_throttled(&self, host: &str, crawl_delay: Option<Duration>) {
        let key = host.to_ascii_lowercase();
        let sleep_dur = {
            let now = Instant::now();
            let mut map = self.next_allowed_at.lock();
            let existing = map.get(&key).copied();
            let wait = existing
                .filter(|t| *t > now)
                .map(|t| t.duration_since(now))
                .unwrap_or(Duration::ZERO);
            if let Some(delay) = crawl_delay {
                let next = now + wait + delay;
                map.insert(key, next);
            }
            wait
        };
        if !sleep_dur.is_zero() {
            tokio::time::sleep(sleep_dur.min(Duration::from_secs(5))).await;
        }
    }
}

impl Default for HostPolicyManager {
    fn default() -> Self {
        Self::new()
    }
}

pub fn parse_retry_after_secs(val: &str) -> u64 {
    let trimmed = val.trim();
    if let Ok(secs) = trimmed.parse::<u64>() {
        return secs;
    }
    if let Ok(dt) = chrono::DateTime::parse_from_rfc2822(trimmed) {
        let diff = dt.timestamp() - chrono::Utc::now().timestamp();
        return diff.max(0) as u64;
    }
    0
}

/// Detects anti-bot CAPTCHA / interstitial blocks on HTML search surfaces.
pub fn looks_like_captcha_or_block(status: u16, body: &str) -> bool {
    if status == 429 || status == 503 {
        return true;
    }
    let mut end = body.len().min(8192);
    while end > 0 && !body.is_char_boundary(end) {
        end -= 1;
    }
    let lower = body[..end].to_ascii_lowercase();
    lower.contains("verify you are human")
        || lower.contains("unusual traffic from your computer")
        || lower.contains("g-recaptcha")
        || lower.contains("cf-turnstile")
        || lower.contains("cloudflare turnstile")
        || lower.contains("hcaptcha")
        || lower.contains("bot detection")
        || (lower.contains("captcha") && lower.contains("challenge"))
}
