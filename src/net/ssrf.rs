use std::collections::HashSet;
use std::net::IpAddr;

use anyhow::{anyhow, Context, Result};
use once_cell::sync::Lazy;
use url::Url;

use crate::config::MAX_URL_LEN;

/// Exact-host tracking / ad-network blacklist.
/// Matched ONLY against URL.hostname (exact or subdomain suffix), NEVER raw full-URL regex.
static BLOCKED_TRACKING_HOSTS: Lazy<HashSet<&'static str>> = Lazy::new(|| {
    [
        "google-analytics.com",
        "googletagmanager.com",
        "googlesyndication.com",
        "googleadservices.com",
        "doubleclick.net",
        "scorecardresearch.com",
        "pixel.wp.com",
        "adsrvr.org",
        "amazon-adsystem.com",
        "taboola.com",
        "outbrain.com",
        "segment.io",
        "hotjar.com",
        "clarity.ms",
    ]
    .into_iter()
    .collect()
});

/// Exact-host search-engine wrapper & content-farm / login-wall blacklist.
static SEARCH_WRAPPER_HOSTS: Lazy<HashSet<&'static str>> = Lazy::new(|| {
    [
        "google.com",
        "google.co.in",
        "google.co.uk",
        "google.de",
        "google.fr",
        "google.ca",
        "bing.com",
        "search.brave.com",
        "yahoo.com",
        "search.yahoo.com",
        "mojeek.com",
        "duckduckgo.com",
        "html.duckduckgo.com",
        "news.google.com",
        "ecosia.org",
        "yandex.com",
        "yandex.ru",
        "qwant.com",
        "startpage.com",
        "search.aol.com",
        "ask.com",
        "baidu.com",
        "sogou.com",
        "search.naver.com",
    ]
    .into_iter()
    .collect()
});

static SPAM_CONTENT_FARM_HOSTS: Lazy<HashSet<&'static str>> = Lazy::new(|| {
    [
        "pinterest.com",
        "pinterest.co.uk",
        "pinterest.ca",
        "pinterest.de",
        "ezinearticles.com",
        "ehow.com",
        "wikihow.life",
        "answers.com",
        "brainly.in",
        "brainly.com",
        "chegg.com",
        "coursehero.com",
        "studocu.com",
        "scribd.com",
        "slideshare.net",
    ]
    .into_iter()
    .collect()
});

/// Returns true iff `ip` is a globally routable public IP address.
/// Blocks loopback, RFC1918 private, link-local, CGNAT (100.64/10),
/// benchmark (198.18/15), multicast, unspecified, documentation, ULA,
/// IPv4-mapped (::ffff:0:0/96) AND IPv4-compatible (::/96),
/// 6to4 (2002::/16), Teredo (2001:0000::/32), NAT64 (64:ff9b::/96, 64:ff9b:1::/48),
/// and deprecated site-local (fec0::/10).
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || o[0] == 0
                || (o[0] == 100 && (64..=127).contains(&o[1]))
                || (o[0] == 198 && (18..=19).contains(&o[1]))
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
                || o[0] >= 224)
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
                || v6.is_multicast()
            {
                return false;
            }
            // Covers BOTH IPv4-mapped (::ffff:0:0/96) AND IPv4-compatible (::/96)
            if let Some(v4) = v6.to_ipv4() {
                return is_public_ip(IpAddr::V4(v4));
            }
            let seg = v6.segments();
            // 6to4 (2002::/16) — embeds IPv4 in segments 1..=2
            if seg[0] == 0x2002 {
                return false;
            }
            // Teredo (2001:0000::/32)
            if seg[0] == 0x2001 && seg[1] == 0x0000 {
                return false;
            }
            // Documentation (2001:db8::/32)
            if seg[0] == 0x2001 && seg[1] == 0x0db8 {
                return false;
            }
            // NAT64 well-known (64:ff9b::/96) & local-use (64:ff9b:1::/48)
            if seg[0] == 0x0064 && seg[1] == 0xff9b {
                return false;
            }
            // Deprecated site-local (fec0::/10)
            if (seg[0] & 0xffc0) == 0xfec0 {
                return false;
            }
            true
        }
    }
}

pub fn normalize_host(url: &Url) -> String {
    url.host_str()
        .unwrap_or("")
        .to_ascii_lowercase()
        .trim_end_matches('.')
        .trim_start_matches("www.")
        .to_string()
}

pub fn host_matches_set(host: &str, set: &HashSet<&'static str>) -> bool {
    let h = host.to_ascii_lowercase();
    let h = h.trim_end_matches('.').trim_start_matches("www.");
    if set.contains(h) {
        return true;
    }
    let mut rest = h;
    while let Some(pos) = rest.find('.') {
        rest = &rest[pos + 1..];
        if set.contains(rest) {
            return true;
        }
    }
    false
}

pub fn is_search_wrapper_host(host: &str) -> bool {
    host_matches_set(host, &SEARCH_WRAPPER_HOSTS)
}

pub fn is_tracking_host(host: &str) -> bool {
    host_matches_set(host, &BLOCKED_TRACKING_HOSTS)
}

pub fn is_spam_or_login_wall_host(host: &str) -> bool {
    host_matches_set(host, &SPAM_CONTENT_FARM_HOSTS)
}

fn is_blacklisted_exact_page(u: &Url) -> bool {
    let h = normalize_host(u);
    let p = u.path().to_ascii_lowercase();
    h == "brave.com" && p.trim_end_matches('/') == "/terms-of-use"
}

pub fn is_blocked_candidate_url(url: &Url) -> bool {
    let Some(host) = url.host_str() else {
        return true;
    };
    if is_tracking_host(host) || is_search_wrapper_host(host) || is_blacklisted_exact_page(url) {
        return true;
    }
    let path_lower = url.path().to_ascii_lowercase();
    let tracking_segments = [
        "/analytics",
        "/gtag",
        "/ga4",
        "/collect",
        "/pixel",
        "/beacon",
        "/telemetry",
    ];
    tracking_segments
        .iter()
        .any(|seg| path_lower.starts_with(seg) || path_lower.contains(&format!("{seg}/")))
}

/// Validates URL syntax, scheme, absence of userinfo, non-local hostname (with trailing-dot stripping),
/// valid port, and if host is an IP literal, verifies it is publicly routable.
pub fn validate_url_syntax(raw: &str, allow_loopback_for_test: bool) -> Result<Url> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("EMPTY_URL"));
    }
    if trimmed.len() > MAX_URL_LEN {
        return Err(anyhow!("URL_TOO_LONG"));
    }

    let u = Url::parse(trimmed).context("INVALID_URL")?;
    if u.scheme() != "http" && u.scheme() != "https" {
        return Err(anyhow!("UNSUPPORTED_SCHEME"));
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err(anyhow!("USERINFO_NOT_ALLOWED"));
    }
    if is_blacklisted_exact_page(&u) {
        return Err(anyhow!("BLACKLISTED_URL"));
    }

    let host = u
        .host_str()
        .ok_or_else(|| anyhow!("MISSING_HOST"))?
        .to_ascii_lowercase();
    let host_clean = host.trim_end_matches('.');

    let port = u.port_or_known_default().ok_or_else(|| anyhow!("BAD_PORT"))?;
    if port == 0 {
        return Err(anyhow!("BAD_PORT"));
    }

    if !allow_loopback_for_test {
        if host_clean == "localhost"
            || host_clean.ends_with(".localhost")
            || host_clean.ends_with(".local")
            || host_clean.ends_with(".internal")
            || host_clean.ends_with(".home.arpa")
            || host_clean == "metadata.google.internal"
            || host_clean == "169.254.169.254"
        {
            return Err(anyhow!("PRIVATE_HOST"));
        }

        match u.host() {
            Some(url::Host::Ipv4(ip)) => {
                if !is_public_ip(IpAddr::V4(ip)) {
                    return Err(anyhow!("PRIVATE_OR_RESERVED_IP"));
                }
            }
            Some(url::Host::Ipv6(ip)) => {
                if !is_public_ip(IpAddr::V6(ip)) {
                    return Err(anyhow!("PRIVATE_OR_RESERVED_IP"));
                }
            }
            _ => {}
        }
    }

    Ok(u)
}
