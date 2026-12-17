pub mod ssrf;

use std::collections::HashSet;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use once_cell::sync::OnceCell;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::{header, Client, Response};
use tokio::net::lookup_host;
use url::Url;

use crate::config::{CONNECT_TIMEOUT, MAX_REDIRECTS, PAGE_FETCH_TIMEOUT, USER_AGENT};
use crate::net::ssrf::{is_public_ip, validate_url_syntax};

/// Custom DNS resolver plugged into the single process-wide reqwest::Client.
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
}

impl Resolve for SafeDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        let allow_loopback = self.allow_loopback_for_test;
        Box::pin(async move {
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
                )) as Box<dyn std::error::Error + Send + Sync>);
            }

            let addrs: Addrs = Box::new(filtered.into_iter());
            Ok(addrs)
        })
    }
}

static GLOBAL_HTTP_CLIENT: OnceCell<Client> = OnceCell::new();

/// Returns the single global connection-pooled HTTP/2 client with SafeDnsResolver.
/// Replaces Arix-Crawler's per-hop Client::builder() anti-pattern.
pub fn global_client() -> &'static Client {
    GLOBAL_HTTP_CLIENT.get_or_init(|| {
        build_pooled_client(SafeDnsResolver::production(), PAGE_FETCH_TIMEOUT)
            .expect("failed to build global HTTP/2 reqwest client")
    })
}

pub fn build_pooled_client(resolver: SafeDnsResolver, timeout: Duration) -> Result<Client> {
    Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .dns_resolver(Arc::new(resolver))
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

pub struct SafeFetchOutcome {
    pub response: Response,
    pub final_url: Url,
    pub redirect_count: usize,
    pub redirect_ms: u128,
}

/// Fetches a URL using the shared connection-pooled client, manually validating
/// every redirect hop (eliminating post-redirect SSRF) with zero Client rebuilds.
pub async fn fetch_with_safe_redirects(
    client: &Client,
    raw_url: &str,
    timeout: Duration,
    extra_accept: Option<&str>,
    if_none_match: Option<&str>,
    allow_loopback_for_test: bool,
) -> Result<SafeFetchOutcome> {
    let mut current = validate_url_syntax(raw_url, allow_loopback_for_test)?;
    let mut visited = HashSet::with_capacity(MAX_REDIRECTS + 1);
    let mut redirect_count = 0usize;
    let mut redirect_ms = 0u128;

    // Fixed Accept header syntax (Arix-Crawler had missing semicolon before q=0.6)
    let accept_val = extra_accept.unwrap_or(
        "text/html,application/xhtml+xml;q=0.98,application/pdf;q=0.9,application/json;q=0.8,text/plain;q=0.6,*/*;q=0.1",
    );

    loop {
        if !visited.insert(current.as_str().to_string()) {
            return Err(anyhow!("REDIRECT_LOOP"));
        }

        let mut req = client
            .get(current.clone())
            .timeout(timeout)
            .header(header::USER_AGENT, USER_AGENT)
            .header(header::ACCEPT, accept_val)
            .header(header::ACCEPT_LANGUAGE, "en-US,en;q=0.8");

        if let Some(etag) = if_none_match {
            if redirect_count == 0 {
                req = req.header(header::IF_NONE_MATCH, etag);
            }
        }

        let hop_timer = Instant::now();
        let response = req.send().await.map_err(|e| {
            let s = e.to_string();
            if s.contains("NO_PUBLIC_IP_RESOLVED") {
                anyhow!("PRIVATE_OR_RESERVED_IP")
            } else if e.is_timeout() {
                anyhow!("FETCH_TIMEOUT")
            } else {
                anyhow!("FETCH_FAILED: {s}")
            }
        })?;
        redirect_ms += hop_timer.elapsed().as_millis();

        if !response.status().is_redirection() {
            return Ok(SafeFetchOutcome {
                response,
                final_url: current,
                redirect_count,
                redirect_ms,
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
