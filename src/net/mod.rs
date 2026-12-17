pub mod robots;
pub mod ssrf;

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use futures_util::StreamExt;
use once_cell::sync::OnceCell;
use parking_lot::RwLock;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::{header, Client, Response};
use serde::{Deserialize, Serialize};
use tokio::net::lookup_host;
use url::Url;
use std::pin::Pin;
use futures_util::Stream;
use wreq_util::{Emulation, Platform, Profile};

use crate::config::{CONNECT_TIMEOUT, MAX_REDIRECTS, PAGE_FETCH_TIMEOUT, USER_AGENT};
use crate::net::ssrf::{is_public_ip, validate_url_syntax};

static HEADER_PROFILE_IDX: AtomicUsize = AtomicUsize::new(0);

/// Coherent browser profile ensuring TLS JA3/JA4, HTTP/2 frame fingerprint (`wreq_util::Emulation`),
/// User-Agent, Sec-CH-UA, Platform, and Accept-Language never contradict each other.
#[derive(Debug, Clone, Copy)]
pub struct BrowserProfile {
    pub name: &'static str,
    pub user_agent: &'static str,
    pub accept_language: &'static str,
    pub sec_ch_ua: Option<&'static str>,
    pub sec_ch_ua_mobile: Option<&'static str>,
    pub sec_ch_ua_platform: Option<&'static str>,
    pub tls_emulation: Profile,
    pub tls_platform: Platform,
}

const BROWSER_PROFILES: &[BrowserProfile] = &[
    BrowserProfile {
        name: "chrome_131_win",
        user_agent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        accept_language: "en-US,en;q=0.9",
        sec_ch_ua: Some("\"Google Chrome\";v=\"131\", \"Chromium\";v=\"131\", \"Not_A Brand\";v=\"24\""),
        sec_ch_ua_mobile: Some("?0"),
        sec_ch_ua_platform: Some("\"Windows\""),
        tls_emulation: Profile::Chrome131,
        tls_platform: Platform::Windows,
    },
    BrowserProfile {
        name: "chrome_131_mac",
        user_agent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        accept_language: "en-US,en;q=0.9",
        sec_ch_ua: Some("\"Google Chrome\";v=\"131\", \"Chromium\";v=\"131\", \"Not_A Brand\";v=\"24\""),
        sec_ch_ua_mobile: Some("?0"),
        sec_ch_ua_platform: Some("\"macOS\""),
        tls_emulation: Profile::Chrome131,
        tls_platform: Platform::MacOS,
    },
    BrowserProfile {
        name: "firefox_133_linux",
        user_agent: "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
        accept_language: "en-US,en;q=0.8",
        sec_ch_ua: None,
        sec_ch_ua_mobile: None,
        sec_ch_ua_platform: None,
        tls_emulation: Profile::Firefox133,
        tls_platform: Platform::Linux,
    },
    BrowserProfile {
        name: "safari_18_mac",
        user_agent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
        accept_language: "en-GB,en;q=0.9",
        sec_ch_ua: None,
        sec_ch_ua_mobile: None,
        sec_ch_ua_platform: None,
        tls_emulation: Profile::Safari18,
        tls_platform: Platform::MacOS,
    },
];

pub fn next_browser_profile() -> &'static BrowserProfile {
    let idx = HEADER_PROFILE_IDX.fetch_add(1, Ordering::Relaxed) % BROWSER_PROFILES.len();
    &BROWSER_PROFILES[idx]
}

pub fn browser_profile_for_session(session_id: Option<&str>) -> &'static BrowserProfile {
    if let Some(sid) = session_id {
        if !sid.is_empty() {
            let mut h: u64 = 14695981039346656037;
            for b in sid.as_bytes() {
                h ^= *b as u64;
                h = h.wrapping_mul(1099511628211);
            }
            return &BROWSER_PROFILES[(h as usize) % BROWSER_PROFILES.len()];
        }
    }
    next_browser_profile()
}

pub fn next_header_profile() -> (&'static str, &'static str) {
    let p = next_browser_profile();
    (p.user_agent, p.accept_language)
}

/// Active TLS/HTTP2 impersonation backend metadata for `/health`.
pub fn tls_impersonation_backend() -> &'static str {
    "wreq_boringssl"
}

/// 3-Tier Fetch Escalation Ladder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FetchTier {
    /// Tier 1: Fast HTTP/2 pooled client (`reqwest` + rustls) with SafeDnsResolver.
    FastHttp,
    /// Tier 2: Stealth HTTP with real BoringSSL TLS JA3/JA4 + HTTP/2 browser impersonation
    /// (`wreq` + `wreq-util`) + coherent headers + proxy pool rotation.
    StealthHttp,
    /// Tier 3: Stateless Playwright + Chromium browser sidecar.
    BrowserSidecar,
}

impl FetchTier {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::FastHttp => "fast_http",
            Self::StealthHttp => "stealth_http",
            Self::BrowserSidecar => "browser_sidecar",
        }
    }
}

/// Proxy egress tier for per-(domain, tier, proxy_tier) circuit breaking and routing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyTier {
    Direct,
    Datacenter,
    Residential,
}

impl ProxyTier {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Datacenter => "datacenter",
            Self::Residential => "residential",
        }
    }
}

/// Single proxy endpoint parsed from `ARIX_PROXY_POOL`.
/// Custom Debug redacts username/password so credentials never appear in logs.
#[derive(Clone)]
pub struct ProxyEntry {
    pub raw_url: String,
    pub tier: ProxyTier,
    pub redacted_label: String,
}

impl fmt::Debug for ProxyEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyEntry")
            .field("tier", &self.tier)
            .field("endpoint", &self.redacted_label)
            .finish()
    }
}

pub fn redact_proxy_url(raw: &str) -> String {
    match Url::parse(raw) {
        Ok(mut u) => {
            if !u.username().is_empty() || u.password().is_some() {
                let _ = u.set_username("***");
                let _ = u.set_password(Some("***"));
            }
            u.to_string()
        }
        Err(_) => "<invalid-proxy>".to_string(),
    }
}

/// Thread-safe proxy pool supporting HTTP, HTTPS, and SOCKS5 proxies partitioned
/// into datacenter and residential tiers, with sticky session affinity and cached clients.
pub struct ProxyPool {
    datacenter: Vec<ProxyEntry>,
    residential: Vec<ProxyEntry>,
    dc_cursor: AtomicUsize,
    res_cursor: AtomicUsize,
    clients: RwLock<HashMap<String, Client>>,
    allow_loopback_for_test: bool,
}

impl ProxyPool {
    pub fn from_env() -> Self {
        let raw = std::env::var("ARIX_PROXY_POOL").unwrap_or_default();
        Self::from_spec(&raw, false)
    }

    pub fn from_spec(spec: &str, allow_loopback_for_test: bool) -> Self {
        let mut datacenter = Vec::new();
        let mut residential = Vec::new();

        for part in spec.split([',', '\n', ';']) {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let (explicit_tier, url_part) = if let Some(rest) = trimmed.strip_prefix("res:") {
                (Some(ProxyTier::Residential), rest.trim())
            } else if let Some(rest) = trimmed.strip_prefix("residential:") {
                (Some(ProxyTier::Residential), rest.trim())
            } else if let Some(rest) = trimmed.strip_prefix("dc:") {
                (Some(ProxyTier::Datacenter), rest.trim())
            } else if let Some(rest) = trimmed.strip_prefix("datacenter:") {
                (Some(ProxyTier::Datacenter), rest.trim())
            } else {
                (None, trimmed)
            };

            let Ok(mut parsed) = Url::parse(url_part) else {
                continue;
            };
            let frag_tier = match parsed.fragment().map(|f| f.to_ascii_lowercase()).as_deref() {
                Some("residential") | Some("res") => {
                    parsed.set_fragment(None);
                    Some(ProxyTier::Residential)
                }
                Some("datacenter") | Some("dc") => {
                    parsed.set_fragment(None);
                    Some(ProxyTier::Datacenter)
                }
                _ => None,
            };
            let explicit_tier = explicit_tier.or(frag_tier);
            let url_part = parsed.as_str();
            if !matches!(
                parsed.scheme(),
                "http" | "https" | "socks5" | "socks5h"
            ) || parsed.host_str().is_none()
            {
                continue;
            }

            let host_lower = parsed.host_str().unwrap_or("").to_ascii_lowercase();
            let tier = explicit_tier.unwrap_or_else(|| {
                if host_lower.contains("resid")
                    || host_lower.contains(".res.")
                    || host_lower.starts_with("res.")
                    || host_lower.starts_with("res-")
                {
                    ProxyTier::Residential
                } else {
                    ProxyTier::Datacenter
                }
            });

            let entry = ProxyEntry {
                raw_url: url_part.to_string(),
                tier,
                redacted_label: redact_proxy_url(url_part),
            };
            match tier {
                ProxyTier::Residential => residential.push(entry),
                ProxyTier::Datacenter | ProxyTier::Direct => datacenter.push(entry),
            }
        }

        Self {
            datacenter,
            residential,
            dc_cursor: AtomicUsize::new(0),
            res_cursor: AtomicUsize::new(0),
            clients: RwLock::new(HashMap::new()),
            allow_loopback_for_test,
        }
    }

    pub fn has_tier(&self, tier: ProxyTier) -> bool {
        match tier {
            ProxyTier::Direct => true,
            ProxyTier::Datacenter => !self.datacenter.is_empty(),
            ProxyTier::Residential => !self.residential.is_empty(),
        }
    }

    pub fn counts(&self) -> (usize, usize) {
        (self.datacenter.len(), self.residential.len())
    }

    /// Selects a proxy entry for the requested tier. If `session_id` is provided,
    /// deterministically maps to the same proxy for sticky crawl sessions.
    pub fn select(&self, tier: ProxyTier, session_id: Option<&str>) -> Option<&ProxyEntry> {
        let (pool, cursor) = match tier {
            ProxyTier::Direct => return None,
            ProxyTier::Datacenter => {
                if self.datacenter.is_empty() {
                    return None;
                }
                (&self.datacenter, &self.dc_cursor)
            }
            ProxyTier::Residential => {
                if !self.residential.is_empty() {
                    (&self.residential, &self.res_cursor)
                } else if !self.datacenter.is_empty() {
                    (&self.datacenter, &self.dc_cursor)
                } else {
                    return None;
                }
            }
        };

        let idx = if let Some(sid) = session_id {
            if !sid.is_empty() {
                let mut h: u64 = 14695981039346656037;
                for b in sid.as_bytes() {
                    h ^= *b as u64;
                    h = h.wrapping_mul(1099511628211);
                }
                (h as usize) % pool.len()
            } else {
                cursor.fetch_add(1, Ordering::Relaxed) % pool.len()
            }
        } else {
            cursor.fetch_add(1, Ordering::Relaxed) % pool.len()
        };

        pool.get(idx)
    }

    /// Returns a cached `reqwest::Client` routed through `entry` with SafeDnsResolver.
    pub fn client_for(&self, entry: &ProxyEntry, timeout: Duration) -> Result<Client> {
        if let Some(existing) = self.clients.read().get(&entry.raw_url) {
            return Ok(existing.clone());
        }
        let proxy = reqwest::Proxy::all(&entry.raw_url).context("INVALID_PROXY_URL")?;
        let resolver = if self.allow_loopback_for_test {
            SafeDnsResolver::for_testing()
        } else {
            SafeDnsResolver::production()
        };
        let client = Client::builder()
            .proxy(proxy)
            .redirect(reqwest::redirect::Policy::none())
            .dns_resolver(Arc::new(resolver))
            .cookie_store(false)
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(timeout)
            .pool_max_idle_per_host(16)
            .pool_idle_timeout(Duration::from_secs(45))
            .http2_adaptive_window(true)
            .gzip(true)
            .brotli(true)
            .deflate(true)
            .zstd(true)
            .user_agent(USER_AGENT)
            .build()
            .context("PROXY_CLIENT_BUILD_FAILED")?;

        self.clients
            .write()
            .insert(entry.raw_url.clone(), client.clone());
        Ok(client)
    }
}

static GLOBAL_PROXY_POOL: OnceCell<ProxyPool> = OnceCell::new();

pub fn global_proxy_pool() -> &'static ProxyPool {
    GLOBAL_PROXY_POOL.get_or_init(ProxyPool::from_env)
}

/// Custom DNS resolver plugged into BOTH Tier 1 (`reqwest`) and Tier 2 (`wreq` BoringSSL) clients.
/// Pins only verified public IPs on EVERY connection and redirect hop without
/// rebuilding TLS contexts or discarding connection pools.
#[derive(Debug, Clone)]
pub struct SafeDnsResolver {
    allow_loopback_for_test: bool,
}

impl SafeDnsResolver {
    pub fn production() -> Self {
        Self {
            allow_loopback_for_test: false,
        }
    }

    pub fn for_testing() -> Self {
        Self {
            allow_loopback_for_test: true,
        }
    }

    async fn resolve_host_filtered(
        host: String,
        allow_loopback: bool,
    ) -> Result<Vec<SocketAddr>, Box<dyn std::error::Error + Send + Sync>> {
        let lookup = lookup_host((host.as_str(), 0))
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("DNS_FAILED: {e}")))?;

        let mut filtered: Vec<SocketAddr> = Vec::new();
        for sa in lookup {
            if allow_loopback || is_public_ip(sa.ip()) {
                filtered.push(sa);
            }
        }

        if filtered.is_empty() {
            return Err(Box::new(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "NO_PUBLIC_IP_RESOLVED",
            )));
        }
        Ok(filtered)
    }
}

impl Resolve for SafeDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        let allow_loopback = self.allow_loopback_for_test;
        Box::pin(async move {
            let filtered = Self::resolve_host_filtered(host, allow_loopback).await?;
            let addrs: Addrs = Box::new(filtered.into_iter());
            Ok(addrs)
        })
    }
}

impl wreq::dns::Resolve for SafeDnsResolver {
    fn resolve(&self, name: wreq::dns::Name) -> wreq::dns::Resolving {
        let host = name.as_str().to_string();
        let allow_loopback = self.allow_loopback_for_test;
        Box::pin(async move {
            let filtered = Self::resolve_host_filtered(host, allow_loopback).await?;
            let addrs: wreq::dns::Addrs = Box::new(filtered.into_iter());
            Ok(addrs)
        })
    }
}

static GLOBAL_HTTP_CLIENT: OnceCell<Client> = OnceCell::new();
static GLOBAL_STEALTH_PROD_CLIENT: OnceCell<wreq::Client> = OnceCell::new();
static GLOBAL_STEALTH_TEST_CLIENT: OnceCell<wreq::Client> = OnceCell::new();

/// Returns the single global connection-pooled HTTP/2 client (Tier 1 FastHttp) with SafeDnsResolver.
pub fn global_client() -> &'static Client {
    GLOBAL_HTTP_CLIENT.get_or_init(|| {
        build_pooled_client(SafeDnsResolver::production(), PAGE_FETCH_TIMEOUT)
            .expect("failed to build global HTTP/2 reqwest client")
    })
}

/// Returns the global BoringSSL TLS-impersonating HTTP client (Tier 2 StealthHttp) with SafeDnsResolver.
pub fn global_stealth_client(allow_loopback_for_test: bool) -> &'static wreq::Client {
    if allow_loopback_for_test {
        GLOBAL_STEALTH_TEST_CLIENT.get_or_init(|| {
            build_stealth_client(SafeDnsResolver::for_testing(), PAGE_FETCH_TIMEOUT)
                .expect("failed to build test wreq stealth client")
        })
    } else {
        GLOBAL_STEALTH_PROD_CLIENT.get_or_init(|| {
            build_stealth_client(SafeDnsResolver::production(), PAGE_FETCH_TIMEOUT)
                .expect("failed to build production wreq stealth client")
        })
    }
}

pub fn build_stealth_client(resolver: SafeDnsResolver, timeout: Duration) -> Result<wreq::Client> {
    wreq::Client::builder()
        .no_proxy()
        .redirect(wreq::redirect::Policy::none())
        .dns_resolver(Arc::new(resolver))
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(timeout)
        .pool_max_idle_per_host(16)
        .pool_idle_timeout(Duration::from_secs(45))
        .gzip(true)
        .brotli(true)
        .deflate(true)
        .zstd(true)
        .build()
        .context("STEALTH_CLIENT_BUILD_FAILED")
}

pub fn build_pooled_client(resolver: SafeDnsResolver, timeout: Duration) -> Result<Client> {
    Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .dns_resolver(Arc::new(resolver))
        .cookie_store(false)
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(timeout)
        .pool_max_idle_per_host(32)
        .pool_idle_timeout(Duration::from_secs(45))
        .http2_adaptive_window(true)
        .http2_initial_stream_window_size(1024 * 1024)
        .http2_initial_connection_window_size(4 * 1024 * 1024)
        .gzip(true)
        .brotli(true)
        .deflate(true)
        .zstd(true)
        .user_agent(USER_AGENT)
        .build()
        .context("CLIENT_BUILD_FAILED")
}

/// Unified HTTP response abstraction over Tier 1 (`reqwest`) and Tier 2 (`wreq` BoringSSL)
/// preserving identical streaming body caps, status inspection, and header access.
pub enum SafeResponse {
    Reqwest(Response),
    Wreq(wreq::Response),
}

impl From<Response> for SafeResponse {
    fn from(r: Response) -> Self {
        Self::Reqwest(r)
    }
}

impl From<wreq::Response> for SafeResponse {
    fn from(r: wreq::Response) -> Self {
        Self::Wreq(r)
    }
}

impl SafeResponse {
    pub fn status(&self) -> http::StatusCode {
        match self {
            Self::Reqwest(r) => r.status(),
            Self::Wreq(r) => r.status(),
        }
    }

    pub fn headers(&self) -> &header::HeaderMap {
        match self {
            Self::Reqwest(r) => r.headers(),
            Self::Wreq(r) => r.headers(),
        }
    }

    pub fn content_length(&self) -> Option<u64> {
        match self {
            Self::Reqwest(r) => r.content_length(),
            Self::Wreq(r) => r.content_length(),
        }
    }

    pub fn is_tls_impersonated(&self) -> bool {
        matches!(self, Self::Wreq(_))
    }

    pub async fn text(self) -> Result<String> {
        match self {
            Self::Reqwest(r) => r.text().await.map_err(|e| anyhow!("TEXT_READ_FAILED: {e}")),
            Self::Wreq(r) => r.text().await.map_err(|e| anyhow!("STEALTH_TEXT_READ_FAILED: {e}")),
        }
    }

    pub fn bytes_stream(
        self,
    ) -> Pin<Box<dyn Stream<Item = Result<bytes::Bytes, anyhow::Error>> + Send>> {
        match self {
            Self::Reqwest(r) => Box::pin(
                r.bytes_stream()
                    .map(|res| res.map_err(|e| anyhow!("STREAM_READ_FAILED: {e}"))),
            ),
            Self::Wreq(r) => Box::pin(
                r.bytes_stream()
                    .map(|res| res.map_err(|e| anyhow!("STEALTH_STREAM_READ_FAILED: {e}"))),
            ),
        }
    }
}

pub struct SafeFetchOutcome {
    pub response: SafeResponse,
    pub final_url: Url,
    pub redirect_count: usize,
    pub redirect_ms: u128,
    pub retry_after_secs: Option<u64>,
    pub tier_used: FetchTier,
    pub proxy_tier_used: ProxyTier,
    pub proxy_url_used: Option<String>,
}

/// Parses an HTTP `Retry-After` header into delta seconds (capped to 300s).
pub fn parse_retry_after(headers: &header::HeaderMap) -> Option<u64> {
    let raw = headers.get(header::RETRY_AFTER)?.to_str().ok()?.trim();
    if let Ok(secs) = raw.parse::<u64>() {
        return Some(secs.min(300));
    }
    if let Ok(dt) = chrono::DateTime::parse_from_rfc2822(raw) {
        let now = chrono::Utc::now();
        let diff = dt.signed_duration_since(now).num_seconds();
        if diff > 0 {
            return Some((diff as u64).min(300));
        }
    }
    None
}

/// Fetches a URL using the shared connection-pooled client, rotating realistic headers
/// and manually validating every redirect hop (eliminating post-redirect SSRF).
pub async fn fetch_with_safe_redirects(
    client: &Client,
    raw_url: &str,
    timeout: Duration,
    extra_accept: Option<&str>,
    if_none_match: Option<&str>,
    allow_loopback_for_test: bool,
) -> Result<SafeFetchOutcome> {
    fetch_with_safe_redirects_cond(
        client,
        raw_url,
        timeout,
        extra_accept,
        if_none_match,
        None,
        allow_loopback_for_test,
    )
    .await
}

pub async fn fetch_with_safe_redirects_cond(
    client: &Client,
    raw_url: &str,
    timeout: Duration,
    extra_accept: Option<&str>,
    if_none_match: Option<&str>,
    if_modified_since: Option<&str>,
    allow_loopback_for_test: bool,
) -> Result<SafeFetchOutcome> {
    fetch_with_tier(
        client,
        raw_url,
        timeout,
        extra_accept,
        if_none_match,
        if_modified_since,
        FetchTier::FastHttp,
        ProxyTier::Direct,
        None,
        None,
        allow_loopback_for_test,
    )
    .await
}

fn error_chain_contains(err: &(dyn std::error::Error + 'static), needle: &str) -> bool {
    if err.to_string().contains(needle) {
        return true;
    }
    let mut cur = err.source();
    let mut hops = 0usize;
    while let Some(src) = cur {
        if src.to_string().contains(needle) {
            return true;
        }
        cur = src.source();
        hops += 1;
        if hops > 16 {
            break;
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
pub async fn fetch_with_tier(
    base_client: &Client,
    raw_url: &str,
    timeout: Duration,
    extra_accept: Option<&str>,
    if_none_match: Option<&str>,
    if_modified_since: Option<&str>,
    tier: FetchTier,
    requested_proxy_tier: ProxyTier,
    session_id: Option<&str>,
    proxy_pool: Option<&ProxyPool>,
    allow_loopback_for_test: bool,
) -> Result<SafeFetchOutcome> {
    let mut current = validate_url_syntax(raw_url, allow_loopback_for_test)?;
    let mut visited = HashSet::with_capacity(MAX_REDIRECTS + 1);
    let mut redirect_count = 0usize;
    let mut redirect_ms = 0u128;

    let selected_proxy: Option<ProxyEntry> = if requested_proxy_tier != ProxyTier::Direct {
        let pool: &ProxyPool = match proxy_pool {
            Some(p) => p,
            None => global_proxy_pool(),
        };
        pool.select(requested_proxy_tier, session_id).cloned()
    } else {
        None
    };

    let accept_val = extra_accept.unwrap_or(
        "text/html,application/xhtml+xml;q=0.98,application/pdf;q=0.9,application/json;q=0.8,text/plain;q=0.6,*/*;q=0.1",
    );
    let profile = browser_profile_for_session(session_id);
    let deadline = Instant::now() + timeout;

    // Tier 2 StealthHttp: real BoringSSL TLS JA3/JA4 + HTTP/2 browser impersonation via `wreq`
    if tier == FetchTier::StealthHttp {
        let stealth_client = global_stealth_client(allow_loopback_for_test);
        let (wreq_proxy, actual_proxy_tier, proxy_url_used) = if let Some(ref entry) = selected_proxy
        {
            match wreq::Proxy::all(&entry.raw_url) {
                Ok(p) => (Some(p), entry.tier, Some(entry.raw_url.clone())),
                Err(_) => (None, ProxyTier::Direct, None),
            }
        } else {
            (None, ProxyTier::Direct, None)
        };

        let emulation = Emulation::builder()
            .profile(profile.tls_emulation)
            .platform(profile.tls_platform)
            .build();

        loop {
            if !visited.insert(current.as_str().to_string()) {
                return Err(anyhow!("REDIRECT_LOOP"));
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(anyhow!("FETCH_TIMEOUT"));
            }
            // When routing through a proxy, SafeDnsResolver only resolves the proxy host;
            // pre-resolve the target hostname on every hop to prevent proxy-side SSRF.
            if wreq_proxy.is_some() && !allow_loopback_for_test {
                if let Some(host) = current.host_str() {
                    if SafeDnsResolver::resolve_host_filtered(host.to_string(), false)
                        .await
                        .is_err()
                    {
                        return Err(anyhow!("PRIVATE_OR_RESERVED_IP"));
                    }
                }
            }

            let mut req = stealth_client
                .get(current.as_str())
                .emulation(emulation.clone())
                .redirect(wreq::redirect::Policy::none())
                .timeout(remaining)
                .header(header::ACCEPT_LANGUAGE, profile.accept_language);

            if let Some(acc) = extra_accept {
                req = req.header(header::ACCEPT, acc);
            }

            if let Some(ref p) = wreq_proxy {
                req = req.proxy(p.clone());
            }

            if redirect_count == 0 {
                if let Some(etag) = if_none_match {
                    req = req.header(header::IF_NONE_MATCH, etag);
                }
                if let Some(ims) = if_modified_since {
                    req = req.header(header::IF_MODIFIED_SINCE, ims);
                }
            }

            let hop_timer = Instant::now();
            let response = req.send().await.map_err(|e| {
                if error_chain_contains(&e, "NO_PUBLIC_IP_RESOLVED") {
                    anyhow!("PRIVATE_OR_RESERVED_IP")
                } else if e.is_timeout() {
                    anyhow!("FETCH_TIMEOUT")
                } else {
                    anyhow!("STEALTH_FETCH_FAILED: {e}")
                }
            })?;
            redirect_ms += hop_timer.elapsed().as_millis();

            if !response.status().is_redirection() {
                let retry_after_secs = parse_retry_after(response.headers());
                return Ok(SafeFetchOutcome {
                    response: SafeResponse::Wreq(response),
                    final_url: current,
                    redirect_count,
                    redirect_ms,
                    retry_after_secs,
                    tier_used: tier,
                    proxy_tier_used: actual_proxy_tier,
                    proxy_url_used,
                });
            }

            if redirect_count >= MAX_REDIRECTS {
                return Err(anyhow!("REDIRECT_LIMIT"));
            }

            let location = response
                .headers()
                .get(header::LOCATION)
                .ok_or_else(|| anyhow!("REDIRECT_WITHOUT_LOCATION"))?
                .to_str()
                .context("BAD_LOCATION")?;

            let next_url = current.join(location).context("INVALID_REDIRECT")?;
            current = validate_url_syntax(next_url.as_str(), allow_loopback_for_test)?;
            redirect_count += 1;
        }
    }

    // Tier 1 FastHttp: lightweight pooled rustls HTTP/2 client
    let (active_client, actual_proxy_tier, proxy_url_used) = if let Some(ref entry) = selected_proxy
    {
        let pool: &ProxyPool = match proxy_pool {
            Some(p) => p,
            None => global_proxy_pool(),
        };
        match pool.client_for(entry, timeout) {
            Ok(c) => (c, entry.tier, Some(entry.raw_url.clone())),
            Err(_) => (base_client.clone(), ProxyTier::Direct, None),
        }
    } else {
        (base_client.clone(), ProxyTier::Direct, None)
    };

    loop {
        if !visited.insert(current.as_str().to_string()) {
            return Err(anyhow!("REDIRECT_LOOP"));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(anyhow!("FETCH_TIMEOUT"));
        }
        if proxy_url_used.is_some() && !allow_loopback_for_test {
            if let Some(host) = current.host_str() {
                if SafeDnsResolver::resolve_host_filtered(host.to_string(), false)
                    .await
                    .is_err()
                {
                    return Err(anyhow!("PRIVATE_OR_RESERVED_IP"));
                }
            }
        }

        let mut req = active_client
            .get(current.clone())
            .timeout(remaining)
            .header(header::USER_AGENT, profile.user_agent)
            .header(header::ACCEPT, accept_val)
            .header(header::ACCEPT_LANGUAGE, profile.accept_language)
            .header("Sec-Fetch-Dest", "document")
            .header("Sec-Fetch-Mode", "navigate")
            .header("Sec-Fetch-Site", "none")
            .header("Upgrade-Insecure-Requests", "1");

        if redirect_count == 0 {
            if let Some(etag) = if_none_match {
                req = req.header(header::IF_NONE_MATCH, etag);
            }
            if let Some(ims) = if_modified_since {
                req = req.header(header::IF_MODIFIED_SINCE, ims);
            }
        }

        let hop_timer = Instant::now();
        let response = req.send().await.map_err(|e| {
            if error_chain_contains(&e, "NO_PUBLIC_IP_RESOLVED") {
                anyhow!("PRIVATE_OR_RESERVED_IP")
            } else if e.is_timeout() {
                anyhow!("FETCH_TIMEOUT")
            } else {
                anyhow!("FETCH_FAILED: {e}")
            }
        })?;
        redirect_ms += hop_timer.elapsed().as_millis();

        if !response.status().is_redirection() {
            let retry_after_secs = parse_retry_after(response.headers());
            return Ok(SafeFetchOutcome {
                response: SafeResponse::Reqwest(response),
                final_url: current,
                redirect_count,
                redirect_ms,
                retry_after_secs,
                tier_used: tier,
                proxy_tier_used: actual_proxy_tier,
                proxy_url_used,
            });
        }

        if redirect_count >= MAX_REDIRECTS {
            return Err(anyhow!("REDIRECT_LIMIT"));
        }

        let location = response
            .headers()
            .get(header::LOCATION)
            .ok_or_else(|| anyhow!("REDIRECT_WITHOUT_LOCATION"))?
            .to_str()
            .context("BAD_LOCATION")?;

        let next_url = current.join(location).context("INVALID_REDIRECT")?;
        current = validate_url_syntax(next_url.as_str(), allow_loopback_for_test)?;
        redirect_count += 1;
    }
}

static SIDECAR_HTTP_CLIENT: OnceCell<Client> = OnceCell::new();

/// Dedicated HTTP client for operator-configured local/private sidecars
/// (`SEARXNG_URL`, `ARIX_BROWSER_URL`, `ARIX_LLM_BASE_URL`). Allows loopback/private
/// Docker/Fly DNS while still disabling automatic redirects and enforcing strict timeouts.
pub fn sidecar_client() -> &'static Client {
    SIDECAR_HTTP_CLIENT.get_or_init(|| {
        Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(Duration::from_secs(20))
            .pool_max_idle_per_host(12)
            .pool_idle_timeout(Duration::from_secs(30))
            .gzip(true)
            .brotli(true)
            .deflate(true)
            .user_agent(USER_AGENT)
            .build()
            .expect("failed to build sidecar HTTP client")
    })
}

/// Validates an operator-configured sidecar URL (http/https only, non-empty host, no credentials).
pub fn validate_sidecar_url(raw: &str) -> Result<Url> {
    let parsed = Url::parse(raw.trim()).map_err(|_| anyhow!("INVALID_SIDECAR_URL"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(anyhow!("UNSUPPORTED_SIDECAR_SCHEME"));
    }
    let Some(host_raw) = parsed.host_str() else {
        return Err(anyhow!("INVALID_SIDECAR_HOST_OR_CREDENTIALS"));
    };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(anyhow!("INVALID_SIDECAR_HOST_OR_CREDENTIALS"));
    }
    let host = host_raw.trim().to_ascii_lowercase();
    if host.is_empty()
        || host == "metadata.google.internal"
        || host == "metadata.goog"
        || host == "0.0.0.0"
        || host == "169.254.169.254"
        || host.starts_with("169.254.")
        || host.trim_matches(['[', ']']).starts_with("fe80:")
    {
        return Err(anyhow!("SIDECAR_URL_BLOCKED_METADATA"));
    }
    Ok(parsed)
}

/// Streams a `reqwest::Response` or `wreq::Response` body into memory up to `max_bytes`,
/// preventing OOM DoS across both Tier 1 and Tier 2 fetches.
pub async fn read_body_capped<R: Into<SafeResponse>>(resp: R, max_bytes: usize) -> Result<Vec<u8>> {
    match resp.into() {
        SafeResponse::Reqwest(mut r) => {
            let mut out = Vec::with_capacity(
                r.content_length()
                    .map(|c| (c as usize).min(max_bytes).min(256 * 1024))
                    .unwrap_or(8192),
            );
            while let Some(chunk) = r
                .chunk()
                .await
                .map_err(|e| anyhow!("BODY_READ_FAILED: {e}"))?
            {
                if out.len().saturating_add(chunk.len()) > max_bytes {
                    let rem = max_bytes.saturating_sub(out.len());
                    out.extend_from_slice(&chunk[..rem]);
                    break;
                }
                out.extend_from_slice(&chunk);
            }
            Ok(out)
        }
        SafeResponse::Wreq(r) => {
            let mut out = Vec::with_capacity(
                r.content_length()
                    .map(|c| (c as usize).min(max_bytes).min(256 * 1024))
                    .unwrap_or(8192),
            );
            let mut stream = r.bytes_stream();
            while let Some(item) = stream.next().await {
                let chunk = item.map_err(|e| anyhow!("STEALTH_BODY_READ_FAILED: {e}"))?;
                if out.len().saturating_add(chunk.len()) > max_bytes {
                    let rem = max_bytes.saturating_sub(out.len());
                    out.extend_from_slice(&chunk[..rem]);
                    break;
                }
                out.extend_from_slice(&chunk);
            }
            Ok(out)
        }
    }
}
