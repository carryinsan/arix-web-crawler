use std::collections::{HashSet, VecDeque};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::mpsc;
use url::Url;

use crate::config::{ENGINE_NAME, ENGINE_VERSION, MAX_URLS_PER_REQUEST};
use crate::extract::extract_one_url_with_links;
use crate::net::ssrf::validate_url_syntax;
use crate::search::feeds::poll_sitemap_or_feed;
use crate::search::EngineState;
use crate::types::{CrawlPageEntry, CrawlRequest, CrawlResponse, CrawlStreamEvent};


/// Recursive same-origin depth-limited BFS site crawler (`/v1/crawl`),
/// respecting `robots.txt` (`Disallow` + `Crawl-delay`), seeding from `sitemap.xml`,
/// capped at `<= 180` pages/job, and streaming live `CrawlStreamEvent` NDJSON.
pub async fn run_site_crawl(
    state: &Arc<EngineState>,
    req: &CrawlRequest,
    stream_tx: Option<mpsc::Sender<CrawlStreamEvent>>,
) -> Result<CrawlResponse, String> {
    let started = Instant::now();
    let seed = validate_url_syntax(req.url.trim(), state.allow_loopback_for_test)
        .map_err(|e| format!("INVALID_SEED_URL: {e}"))?;

    let origin = format!(
        "{}://{}{}",
        seed.scheme(),
        seed.host_str().unwrap_or(""),
        seed.port().map(|p| format!(":{p}")).unwrap_or_default()
    );
    let seed_host = seed.host_str().unwrap_or("").to_ascii_lowercase();
    let seed_port = seed.port_or_known_default();

    let max_depth = req.max_depth.clamp(0, 5);
    let max_pages = req.max_pages.clamp(1, MAX_URLS_PER_REQUEST);

    // 1. Fetch robots.txt policy for origin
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

    // 2. Optionally seed from sitemap.xml (declared in robots.txt or default /sitemap.xml)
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

    while let Some((current_url, depth)) = queue.pop_front() {
        if pages.len() >= max_pages {
            break;
        }
        if started.elapsed() > Duration::from_secs(crate::config::BATCH_DEADLINE_SECS) {
            break;
        }

        let parsed_cur = match Url::parse(&current_url) {
            Ok(u) => u,
            Err(_) => continue,
        };

        // Enforce robots.txt Disallow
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

        let _permit = state.supervisor.aimd.acquire().await;
        let (page, discovered_links) = extract_one_url_with_links(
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
        )
        .await;

        if page.ok {
            succeeded += 1;
        } else {
            failed += 1;
        }

        // Enqueue same-origin child links discovered in the SAME single fetch pass (zero double-fetch!)
        if page.ok && depth < max_depth && visited.len() < max_pages * 2 {
            for link in discovered_links {
                if visited.len() >= max_pages * 3 {
                    break;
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
