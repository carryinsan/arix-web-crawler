use std::collections::{HashMap, HashSet};

use url::Url;

use crate::config::{MAX_PER_DOMAIN_DISCOVERY, MAX_URLS_PER_REQUEST};
use crate::net::ssrf::{
    is_blocked_candidate_url, is_spam_or_login_wall_host, normalize_host, validate_url_syntax,
};
use crate::rank::{domain_authority, tokenize_normalized};
use crate::search::ast::{normalize_unicode_lower, QueryAst};
use crate::search::url_norm::dedupe_key;

#[derive(Debug, Clone)]
pub struct DiscoveryCandidate {
    pub url: String,
    pub title: String,
    pub snippet: String,
    pub providers: Vec<String>,
    pub published_at: Option<String>,
    pub pre_crawl_score: f64,
}

#[derive(Debug)]
pub struct GatekeeperOutcome {
    pub qualified: Vec<DiscoveryCandidate>,
    pub raw_total: usize,
    pub dropped: usize,
}

/// Checks whether a single term (word-boundary exact token match) or multi-word phrase (substring)
/// is present in a lowercased text + pre-tokenized token slice.
pub fn contains_term_or_phrase(text_lower: &str, tokens: &[String], needle: &str) -> bool {
    let n = normalize_unicode_lower(needle.trim());
    if n.is_empty() {
        return false;
    }
    if n.chars().any(|c| c.is_whitespace() || c == '-' || c == '_') {
        text_lower.contains(&n)
    } else {
        tokens.iter().any(|t| t == &n)
    }
}

/// Extracts a normalized `YYYY-MM-DD` ISO date string from ISO-8601 or RFC-2822 timestamps.
pub fn extract_iso_date(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.len() < 4 {
        return None;
    }
    // 1. ISO-8601 prefix: YYYY-MM-DD or YYYY-MM
    let bytes = s.as_bytes();
    if bytes.len() >= 10
        && bytes[0..4].iter().all(|b| b.is_ascii_digit())
        && bytes[4] == b'-'
        && bytes[5..7].iter().all(|b| b.is_ascii_digit())
        && bytes[7] == b'-'
        && bytes[8..10].iter().all(|b| b.is_ascii_digit())
    {
        return Some(s[0..10].to_string());
    }
    if bytes.len() >= 7
        && bytes[0..4].iter().all(|b| b.is_ascii_digit())
        && bytes[4] == b'-'
        && bytes[5..7].iter().all(|b| b.is_ascii_digit())
    {
        return Some(format!("{}-01", &s[0..7]));
    }

    // 2. RFC-2822 e.g. "Mon, 15 Mar 2024 12:00:00 GMT"
    let lower = s.to_ascii_lowercase();
    let months = [
        ("jan", "01"),
        ("feb", "02"),
        ("mar", "03"),
        ("apr", "04"),
        ("may", "05"),
        ("jun", "06"),
        ("jul", "07"),
        ("aug", "08"),
        ("sep", "09"),
        ("oct", "10"),
        ("nov", "11"),
        ("dec", "12"),
    ];
    let parts: Vec<&str> = lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|p| !p.is_empty())
        .collect();
    let year = parts
        .iter()
        .find(|p| p.len() == 4 && p.chars().all(|c| c.is_ascii_digit()))
        .and_then(|y| y.parse::<u32>().ok().filter(|&v| (1990..=2035).contains(&v)));
    if let Some(y) = year {
        let month = parts
            .iter()
            .find_map(|p| months.iter().find(|(m, _)| p.starts_with(m)).map(|(_, num)| *num))
            .unwrap_or("01");
        let day = parts
            .iter()
            .find(|p| {
                (1..=2).contains(&p.len())
                    && p.chars().all(|c| c.is_ascii_digit())
                    && p.parse::<u32>().map(|d| (1..=31).contains(&d)).unwrap_or(false)
            })
            .and_then(|d| d.parse::<u32>().ok())
            .unwrap_or(1);
        return Some(format!("{y:04}-{month}-{day:02}"));
    }

    None
}

/// Checks whether a URL/host satisfies all explicit `site:` constraints (OR across multiple site: tokens).
pub fn matches_site_constraints(host: &str, site_constraints: &[String]) -> bool {
    if site_constraints.is_empty() {
        return true;
    }
    let h = host
        .to_ascii_lowercase()
        .trim_end_matches('.')
        .trim_start_matches("www.")
        .to_string();
    site_constraints.iter().any(|raw_s| {
        let s_low = raw_s.to_ascii_lowercase();
        let s = s_low.trim_end_matches('.').trim_start_matches("www.");
        h == s || h.ends_with(&format!(".{s}"))
    })
}

/// Algorithm 1 Stage 4: Hard Pre-Crawl Gatekeeper (The Zero-Waste Filter).
///
/// Computes Pre-Crawl Qualification Score from metadata alone BEFORE opening a single TCP socket:
///   S_pre(q, u) = w1*BM25_title(q, t) + w2*BM25_slug(q, slug(u))
///               + w3*ExactAnchorMatch(q, t U s) + w4*Consensus_engines(u) - Penalty_spam(u)
///
/// Hard invariants (immediate drop before crawling):
/// 1. Zero content-token overlap across title, snippet, and URL slug
/// 2. Missing mandatory quoted phrase, intitle: constraint, Boolean CNF group, or CVE/RFC/version/year anchor
/// 3. Matching exact hostname on spam / content-farm / login-wall / search-wrapper blacklist
/// 4. Non-matching hard site: or filetype: filter (e.g. non-PDF when filetype:pdf or content_type == "doc")
/// 5. Excluded boolean `-term` or `-"phrase"` appearing in title/snippet/slug
/// 6. Known `published_at` violating `before:` or `after:` date bounds
///
/// Enforces per-domain cap (<= 4 URLs per host, <= 2 for Wikipedia unless explicitly requested)
/// and strict max_urls <= min(count, 180).
pub fn apply_pre_crawl_gatekeeper(
    ast: &QueryAst,
    raw_candidates: Vec<DiscoveryCandidate>,
    requested_count: usize,
    allow_loopback_for_test: bool,
) -> GatekeeperOutcome {
    let max_urls = requested_count.clamp(1, MAX_URLS_PER_REQUEST);

    // 1. Merge duplicates across providers (accumulating cross-engine consensus)
    let mut merged_map: HashMap<String, DiscoveryCandidate> = HashMap::new();
    let raw_total = raw_candidates.len();

    for cand in raw_candidates {
        let Ok(u) = validate_url_syntax(&cand.url, allow_loopback_for_test) else {
            continue;
        };
        if is_blocked_candidate_url(&u) {
            continue;
        }
        let key = dedupe_key(&u);
        merged_map
            .entry(key)
            .and_modify(|existing| {
                for p in &cand.providers {
                    if !existing.providers.contains(p) {
                        existing.providers.push(p.clone());
                    }
                }
                if cand.title.len() > existing.title.len() {
                    existing.title = cand.title.clone();
                }
                if cand.snippet.len() > existing.snippet.len() {
                    existing.snippet = cand.snippet.clone();
                }
                if existing.published_at.is_none() && cand.published_at.is_some() {
                    existing.published_at = cand.published_at.clone();
                }
            })
            .or_insert_with(|| DiscoveryCandidate {
                url: u.to_string(),
                title: cand.title,
                snippet: cand.snippet,
                providers: cand.providers,
                published_at: cand.published_at,
                pre_crawl_score: 0.0,
            });
    }

    let merged: Vec<DiscoveryCandidate> = merged_map.into_values().collect();

    struct MetaDoc {
        cand: DiscoveryCandidate,
        host: String,
        title_toks: Vec<String>,
        slug_toks: Vec<String>,
        meta_set: HashSet<String>,
        combined_lower: String,
    }

    let mut meta_docs: Vec<MetaDoc> = Vec::with_capacity(merged.len());
    let mut dropped = raw_total.saturating_sub(merged.len());

    for cand in merged {
        let Ok(u) = Url::parse(&cand.url) else {
            dropped += 1;
            continue;
        };
        let host = normalize_host(&u);

        // Hard Invariant 3: Exact-host spam / content-farm / login-wall / search-wrapper rejection
        if is_spam_or_login_wall_host(&host) {
            dropped += 1;
            continue;
        }

        // Hard Invariant 4a: Site constraint check if explicitly specified in query
        if !matches_site_constraints(&host, &ast.site_constraints) {
            dropped += 1;
            continue;
        }

        // Hard Invariant 4b: Hard filetype filter (e.g. filetype:pdf / content_type=doc)
        if let Some(ref ft) = ast.filetype_constraint {
            let path_l = u.path().to_ascii_lowercase();
            let q_l = u.query().unwrap_or("").to_ascii_lowercase();
            let title_l = cand.title.to_ascii_lowercase();
            let is_match = path_l.ends_with(&format!(".{ft}"))
                || path_l.contains(&format!(".{ft}/"))
                || (ft == "pdf" && (path_l.contains("/pdf/") || host == "arxiv.org" && path_l.starts_with("/pdf/")))
                || q_l.contains(&format!(".{ft}"))
                || q_l.contains(&format!("={ft}"))
                || title_l.contains(&format!("[{ft}]"));
            if !is_match {
                dropped += 1;
                continue;
            }
        }

        // Hard Invariant 6: Date bounds check on known candidate published_at
        if ast.before_date.is_some() || ast.after_date.is_some() {
            if let Some(ref pub_raw) = cand.published_at {
                if let Some(iso) = extract_iso_date(pub_raw) {
                    if let Some(ref before) = ast.before_date {
                        if iso.as_str() >= before.as_str() {
                            dropped += 1;
                            continue;
                        }
                    }
                    if let Some(ref after) = ast.after_date {
                        if iso.as_str() <= after.as_str() {
                            dropped += 1;
                            continue;
                        }
                    }
                }
            }
        }

        let title_lower = normalize_unicode_lower(&cand.title);
        let title_toks = tokenize_normalized(&cand.title);
        // Hard Invariant 2a: intitle: constraints on candidate title (word-boundary safe)
        if !ast.intitle_constraints.is_empty() && !title_lower.is_empty() {
            let missing_intitle = ast
                .intitle_constraints
                .iter()
                .any(|it| !contains_term_or_phrase(&title_lower, &title_toks, it));
            if missing_intitle {
                dropped += 1;
                continue;
            }
        }

        let slug_toks = tokenize_normalized(u.path());
        let snippet_toks = tokenize_normalized(&cand.snippet);

        let mut all_meta_toks =
            Vec::with_capacity(title_toks.len() + slug_toks.len() + snippet_toks.len());
        all_meta_toks.extend(title_toks.iter().cloned());
        all_meta_toks.extend(slug_toks.iter().cloned());
        all_meta_toks.extend(snippet_toks.iter().cloned());

        let mut meta_set: HashSet<String> = HashSet::new();
        for t in &all_meta_toks {
            meta_set.insert(t.clone());
        }

        let combined_lower = format!(
            "{} {} {}",
            title_lower,
            normalize_unicode_lower(&cand.snippet),
            normalize_unicode_lower(u.path())
        );

        // Hard Invariant 5: Boolean exclusion (-term or -"phrase")
        if ast
            .exclusions
            .iter()
            .any(|ex| contains_term_or_phrase(&combined_lower, &all_meta_toks, ex))
        {
            dropped += 1;
            continue;
        }

        // Hard Invariant 1: Zero content-token overlap across title, snippet, and URL slug
        if !ast.core_terms.is_empty() {
            let overlap = ast
                .core_terms
                .iter()
                .filter(|t| meta_set.contains(t.as_str()) || combined_lower.contains(t.as_str()))
                .count();
            if overlap == 0 {
                dropped += 1;
                continue;
            }
        }

        let has_snippet = !cand.snippet.trim().is_empty();
        // Hard Invariant 2b: Missing mandatory quoted phrase or CVE/RFC/version/year anchor
        // (When a provider returns an empty snippet like Brave/OpenAlex, defer body-level quote/boolean checks to post-extraction)
        if has_snippet {
            let missing_quote = ast
                .quoted_phrases
                .iter()
                .any(|p| !combined_lower.contains(&normalize_unicode_lower(p)));
            if missing_quote {
                dropped += 1;
                continue;
            }
        }
        let missing_anchor = ast
            .mandatory_anchors
            .iter()
            .any(|a| !combined_lower.contains(&normalize_unicode_lower(a)));
        if missing_anchor && has_snippet {
            dropped += 1;
            continue;
        }

        // Hard Invariant 2c: Boolean CNF AND/OR clause groups (when explicit AND/OR used)
        if !ast.boolean_or_groups.is_empty() && has_snippet {
            let failed_bool = ast.boolean_or_groups.iter().any(|or_group| {
                !or_group
                    .iter()
                    .any(|branch| contains_term_or_phrase(&combined_lower, &all_meta_toks, branch))
            });
            if failed_bool {
                dropped += 1;
                continue;
            }
        }

        meta_docs.push(MetaDoc {
            cand,
            host,
            title_toks,
            slug_toks,
            meta_set,
            combined_lower,
        });
    }

    if meta_docs.is_empty() {
        return GatekeeperOutcome {
            qualified: Vec::new(),
            raw_total,
            dropped,
        };
    }

    // Compute BM25 stats for Title and Slug
    let n_docs = meta_docs.len().max(1) as f64;
    let avg_title =
        (meta_docs.iter().map(|d| d.title_toks.len()).sum::<usize>() as f64 / n_docs).max(1.0);
    let avg_slug =
        (meta_docs.iter().map(|d| d.slug_toks.len()).sum::<usize>() as f64 / n_docs).max(1.0);

    let mut df_map: HashMap<&str, usize> = HashMap::new();
    for term in &ast.core_terms {
        let df = meta_docs
            .iter()
            .filter(|d| d.meta_set.contains(term.as_str()))
            .count();
        df_map.insert(term.as_str(), df);
    }

    const W1_TITLE: f64 = 18.0;
    const W2_SLUG: f64 = 10.0;
    const W3_ANCHOR: f64 = 14.0;
    const W4_CONSENSUS: f64 = 9.0;

    let mut scored: Vec<(DiscoveryCandidate, String)> = Vec::with_capacity(meta_docs.len());

    for mut d in meta_docs {
        let mut bm25_title = 0.0f64;
        let mut bm25_slug = 0.0f64;

        for term in &ast.core_terms {
            let df = *df_map.get(term.as_str()).unwrap_or(&0) as f64;
            let idf = ((n_docs - df + 0.5) / (df + 0.5) + 1.0).ln();

            let tf_t = d.title_toks.iter().filter(|x| *x == term).count() as f64;
            if tf_t > 0.0 {
                bm25_title += idf * (tf_t * 2.2)
                    / (tf_t + 1.2 * (0.4 + 0.6 * (d.title_toks.len() as f64 / avg_title)));
            }

            let tf_s = d.slug_toks.iter().filter(|x| *x == term).count() as f64;
            if tf_s > 0.0 {
                bm25_slug += idf * (tf_s * 2.2)
                    / (tf_s + 1.2 * (0.5 + 0.5 * (d.slug_toks.len() as f64 / avg_slug)));
            }
        }

        let anchor_hits = ast
            .quoted_phrases
            .iter()
            .chain(ast.mandatory_anchors.iter())
            .chain(ast.proper_nouns.iter())
            .filter(|a| d.combined_lower.contains(&a.to_lowercase()))
            .count() as f64;

        let consensus = (d.cand.providers.len() as f64).ln_1p();
        let authority_bonus = domain_authority(&d.host) * 8.0;
        let spam_penalty = if d.cand.title.len() < 8 || d.cand.url.len() > 260 {
            6.0
        } else {
            0.0
        };

        let s_pre = W1_TITLE * bm25_title
            + W2_SLUG * bm25_slug
            + W3_ANCHOR * (anchor_hits / (1.0 + anchor_hits))
            + W4_CONSENSUS * consensus
            + authority_bonus
            - spam_penalty;

        d.cand.pre_crawl_score = (s_pre * 100.0).round() / 100.0;
        scored.push((d.cand, d.host));
    }

    scored.sort_by(|a, b| {
        b.0.pre_crawl_score
            .partial_cmp(&a.0.pre_crawl_score)
            .unwrap_or(std::cmp::Ordering::Equal)
    });

    // Enforce per-domain cap (<= 4 URLs per host, <= 2 for Wikipedia unless explicitly constrained)
    let explicit_wiki = ast
        .site_constraints
        .iter()
        .any(|s| s.contains("wikipedia.org"));
    let mut domain_counts: HashMap<String, usize> = HashMap::new();
    let mut qualified: Vec<DiscoveryCandidate> = Vec::with_capacity(max_urls);

    for (cand, host) in scored {
        if qualified.len() >= max_urls {
            dropped += 1;
            continue;
        }
        let cap = if !explicit_wiki && host.ends_with("wikipedia.org") {
            2
        } else {
            MAX_PER_DOMAIN_DISCOVERY
        };
        let count = domain_counts.entry(host).or_insert(0);
        if *count >= cap {
            dropped += 1;
            continue;
        }
        *count += 1;
        qualified.push(cand);
    }

    GatekeeperOutcome {
        qualified,
        raw_total,
        dropped,
    }
}
