use std::time::Duration;

use once_cell::sync::Lazy;
use regex::Regex;
use reqwest::Client;

use crate::net::fetch_with_safe_redirects_cond;
use crate::search::gatekeeper::DiscoveryCandidate;
use crate::search::url_norm::unwrap_and_canonicalize;

static LOC_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?is)<loc>\s*(.*?)\s*</loc>").unwrap());
static LASTMOD_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?is)<lastmod>\s*(.*?)\s*</lastmod>").unwrap());
static URL_BLOCK_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?is)<url\b[^>]*>(.*?)</url>").unwrap());
static SITEMAP_BLOCK_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?is)<sitemap\b[^>]*>(.*?)</sitemap>").unwrap());
static ITEM_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?is)<(?:item|entry)\b[^>]*>(.*?)</(?:item|entry)>").unwrap());
static TITLE_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?is)<title[^>]*>(?:<!\[CDATA\[)?(.*?)(?:\]\]>)?</title>").unwrap());
static LINK_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?is)<link[^>]*href=["']([^"']+)["'][^>]*>|<link[^>]*>(?:<!\[CDATA\[)?(.*?)(?:\]\]>)?</link>"#).unwrap()
});
static PUB_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?is)<(?:pubDate|updated|published)[^>]*>(.*?)</(?:pubDate|updated|published)>")
        .unwrap()
});

#[derive(Debug, Clone)]
pub struct FeedPollResult {
    pub urls: Vec<DiscoveryCandidate>,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub not_modified: bool,
}

/// Polls a `sitemap.xml` (including sitemap index XML) or RSS/Atom feed directly
/// using `If-None-Match` / `If-Modified-Since` conditional headers.
pub async fn poll_sitemap_or_feed(
    client: &Client,
    feed_url: &str,
    etag: Option<&str>,
    last_modified: Option<&str>,
    max_items: usize,
    allow_loopback_for_test: bool,
) -> FeedPollResult {
    let outcome = match fetch_with_safe_redirects_cond(
        client,
        feed_url,
        Duration::from_millis(3500),
        Some("application/xml,application/rss+xml,application/atom+xml,text/xml,*/*;q=0.1"),
        etag,
        last_modified,
        allow_loopback_for_test,
    )
    .await
    {
        Ok(o) => o,
        Err(_) => {
            return FeedPollResult {
                urls: Vec::new(),
                etag: None,
                last_modified: None,
                not_modified: false,
            };
        }
    };

    if outcome.response.status() == reqwest::StatusCode::NOT_MODIFIED {
        return FeedPollResult {
            urls: Vec::new(),
            etag: etag.map(str::to_string),
            last_modified: last_modified.map(str::to_string),
            not_modified: true,
        };
    }

    if !outcome.response.status().is_success() {
        return FeedPollResult {
            urls: Vec::new(),
            etag: None,
            last_modified: None,
            not_modified: false,
        };
    }

    let resp_etag = outcome
        .response
        .headers()
        .get(reqwest::header::ETAG)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let resp_lm = outcome
        .response
        .headers()
        .get(reqwest::header::LAST_MODIFIED)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    let body_bytes = crate::net::read_body_capped(outcome.response, 4 * 1024 * 1024)
        .await
        .unwrap_or_default();
    let body = String::from_utf8_lossy(&body_bytes);
    let mut prefix_end = body.len().min(8192);
    while prefix_end > 0 && !body.is_char_boundary(prefix_end) {
        prefix_end -= 1;
    }
    let lower = body[..prefix_end].to_ascii_lowercase();

    let mut urls = Vec::new();
    if lower.contains("<sitemapindex") {
        // Sitemap index: fetch up to 2 child sitemaps
        let child_locs: Vec<String> = SITEMAP_BLOCK_RE
            .captures_iter(&body)
            .filter_map(|c| {
                LOC_RE
                    .captures(&c[1])
                    .map(|l| html_unescape_basic(l[1].trim()))
            })
            .take(8)
            .collect();
        for child in child_locs {
            if urls.len() >= max_items {
                break;
            }
            if let Ok(sub) = fetch_with_safe_redirects_cond(
                client,
                &child,
                Duration::from_millis(3000),
                Some("application/xml,text/xml,*/*;q=0.1"),
                None,
                None,
                allow_loopback_for_test,
            )
            .await
            {
                if sub.response.status().is_success() {
                    let sub_bytes = crate::net::read_body_capped(sub.response, 4 * 1024 * 1024).await.unwrap_or_default();
                    let sub_body = String::from_utf8_lossy(&sub_bytes);
                    parse_urlset(&sub_body, max_items.saturating_sub(urls.len()), &mut urls);
                }
            }
        }
    } else if lower.contains("<urlset") {
        parse_urlset(&body, max_items, &mut urls);
    } else {
        parse_rss_or_atom(&body, max_items, &mut urls);
    }

    FeedPollResult {
        urls,
        etag: resp_etag,
        last_modified: resp_lm,
        not_modified: false,
    }
}

fn parse_urlset(xml: &str, limit: usize, out: &mut Vec<DiscoveryCandidate>) {
    for cap in URL_BLOCK_RE.captures_iter(xml) {
        if out.len() >= limit {
            break;
        }
        let block = &cap[1];
        let Some(loc_cap) = LOC_RE.captures(block) else {
            continue;
        };
        let raw_u = html_unescape_basic(loc_cap[1].trim());
        let Some(clean) = unwrap_and_canonicalize(&raw_u, None) else {
            continue;
        };
        let lastmod = LASTMOD_RE
            .captures(block)
            .map(|c| c[1].trim().to_string());
        let title = clean
            .path()
            .replace(['/', '-', '_'], " ")
            .trim()
            .to_string();
        out.push(DiscoveryCandidate {
            url: clean.to_string(),
            title: if title.is_empty() {
                clean.host_str().unwrap_or("Page").to_string()
            } else {
                title
            },
            snippet: "Discovered via direct sitemap.xml".to_string(),
            providers: vec!["sitemap".to_string()],
            published_at: lastmod,
            pre_crawl_score: 0.0,
        });
    }
}

fn parse_rss_or_atom(xml: &str, limit: usize, out: &mut Vec<DiscoveryCandidate>) {
    for cap in ITEM_RE.captures_iter(xml) {
        if out.len() >= limit {
            break;
        }
        let block = &cap[1];
        let Some(link_cap) = LINK_RE.captures(block) else {
            continue;
        };
        let raw_u = link_cap
            .get(1)
            .or_else(|| link_cap.get(2))
            .map(|m| html_unescape_basic(m.as_str().trim()))
            .unwrap_or_default();
        let Some(clean) = unwrap_and_canonicalize(&raw_u, None) else {
            continue;
        };
        let title = TITLE_RE
            .captures(block)
            .map(|c| html_unescape_basic(c[1].trim()))
            .unwrap_or_else(|| clean.to_string());
        let pub_date = PUB_RE.captures(block).map(|c| c[1].trim().to_string());
        out.push(DiscoveryCandidate {
            url: clean.to_string(),
            title,
            snippet: "Discovered via direct RSS/Atom feed".to_string(),
            providers: vec!["feed".to_string()],
            published_at: pub_date,
            pre_crawl_score: 0.0,
        });
    }
}

fn html_unescape_basic(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
}
