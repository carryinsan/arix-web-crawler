use std::collections::{HashMap, HashSet};

use url::Url;

use crate::config::{MAX_PER_DOMAIN_DISCOVERY, MAX_URLS_PER_REQUEST};
use crate::net::ssrf::{
    is_blocked_candidate_url, is_spam_or_login_wall_host, normalize_host, validate_url_syntax,
};
use crate::rank::{domain_authority, tokenize_normalized};
use crate::search::ast::QueryAst;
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

/// Algorithm 1 Stage 4: Hard Pre-Crawl Gatekeeper (The Zero-Waste Filter).
///
/// Computes Pre-Crawl Qualification Score from metadata alone BEFORE opening a single TCP socket:
///   S_pre(q, u) = w1*BM25_title(q, t) + w2*BM25_slug(q, slug(u))
///               + w3*ExactAnchorMatch(q, t U s) + w4*Consensus_engines(u) - Penalty_spam(u)
///
/// Hard invariants (immediate drop before crawling):
/// 1. Zero content-token overlap across title, snippet, and URL slug
/// 2. Missing mandatory quoted phrase or version/CVE/RFC/year anchor when specified
/// 3. Matching exact hostname on spam / content-farm / login-wall / search-wrapper blacklist
/// 4. Non-matching hard type filter (e.g. non-PDF when filetype:pdf or content_type == "doc")
/// 5. Excluded boolean `-term` appearing in title/slug
///
/// Enforces per-domain cap (<= 4 URLs per host) and strict max_urls <= min(count, 180).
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

    // Precompute title & slug tokens once per candidate (no inner-loop allocations)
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

        // Hard Invariant 4: Hard filetype filter (e.g. filetype:pdf / content_type=doc)
        if let Some(ref ft) = ast.filetype_constraint {
            let path_l = u.path().to_ascii_lowercase();
            let q_l = u.query().unwrap_or("").to_ascii_lowercase();
            let title_l = cand.title.to_ascii_lowercase();
            let is_match = path_l.ends_with(&format!(".{ft}"))
                || path_l.contains(&format!(".{ft}/"))
                || (ft == "pdf" && path_l.contains("/pdf/"))
                || q_l.contains(&format!(".{ft}"))
                || q_l.contains(&format!("={ft}"))
                || title_l.contains(&format!("[{ft}]"));
            if !is_match {
                dropped += 1;
                continue;
            }
        }

        // Site constraint check if explicitly specified in query
        if !ast.site_constraints.is_empty()
            && !ast
                .site_constraints
                .iter()
                .any(|s| host == *s || host.ends_with(&format!(".{s}")))
        {
            dropped += 1;
            continue;
        }

        let title_toks = tokenize_normalized(&cand.title);
        let slug_toks = tokenize_normalized(u.path());
        let snippet_toks = tokenize_normalized(&cand.snippet);

        let mut meta_set: HashSet<String> = HashSet::new();
        for t in title_toks
            .iter()
            .chain(slug_toks.iter())
            .chain(snippet_toks.iter())
        {
            meta_set.insert(t.clone());
        }

        let combined_lower = format!(
            "{} {} {}",
            cand.title.to_ascii_lowercase(),
            cand.snippet.to_ascii_lowercase(),
            u.path().to_ascii_lowercase()
        );

        // Hard Invariant 5: Boolean exclusion (-term)
        if ast
            .exclusions
            .iter()
            .any(|ex| title_toks.iter().any(|t| t == ex) || slug_toks.iter().any(|t| t == ex))
        {
            dropped += 1;
            continue;
        }

        // Hard Invariant 1: Zero content-token overlap across title, snippet, and URL slug
        if !ast.core_terms.is_empty() {
            let overlap = ast
                .core_terms
                .iter()
                .filter(|t| meta_set.contains(t.as_str()))
                .count();
            if overlap == 0 {
                dropped += 1;
                continue;
            }
        }

        // Hard Invariant 2: Missing mandatory quoted phrase or CVE/RFC/version/year anchor
        let missing_quote = ast
            .quoted_phrases
            .iter()
            .any(|p| !combined_lower.contains(&p.to_ascii_lowercase()));
        if missing_quote {
            dropped += 1;
            continue;
        }
        let missing_anchor = ast
            .mandatory_anchors
            .iter()
            .any(|a| !combined_lower.contains(&a.to_ascii_lowercase()));
        if missing_anchor {
            dropped += 1;
            continue;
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
    let avg_title = (meta_docs.iter().map(|d| d.title_toks.len()).sum::<usize>() as f64 / n_docs).max(1.0);
    let avg_slug = (meta_docs.iter().map(|d| d.slug_toks.len()).sum::<usize>() as f64 / n_docs).max(1.0);

    let mut df_map: HashMap<&str, usize> = HashMap::new();
    for term in &ast.core_terms {
        let df = meta_docs
            .iter()
            .filter(|d| d.meta_set.contains(term.as_str()))
            .count();
        df_map.insert(term.as_str(), df);
    }

    // S_pre(q, u) weights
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
                bm25_title +=
                    idf * (tf_t * 2.2) / (tf_t + 1.2 * (0.4 + 0.6 * (d.title_toks.len() as f64 / avg_title)));
            }

            let tf_s = d.slug_toks.iter().filter(|x| *x == term).count() as f64;
            if tf_s > 0.0 {
                bm25_slug +=
                    idf * (tf_s * 2.2) / (tf_s + 1.2 * (0.5 + 0.5 * (d.slug_toks.len() as f64 / avg_slug)));
            }
        }

        let anchor_hits = ast
            .quoted_phrases
            .iter()
            .chain(ast.mandatory_anchors.iter())
            .chain(ast.proper_nouns.iter())
            .filter(|a| d.combined_lower.contains(&a.to_ascii_lowercase()))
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

    // Enforce per-domain cap (<= 4 URLs per host) and strict max_urls <= min(count, 180)
    let mut domain_counts: HashMap<String, usize> = HashMap::new();
    let mut qualified: Vec<DiscoveryCandidate> = Vec::with_capacity(max_urls);

    for (cand, host) in scored {
        if qualified.len() >= max_urls {
            dropped += 1;
            continue;
        }
        let count = domain_counts.entry(host).or_insert(0);
        if *count >= MAX_PER_DOMAIN_DISCOVERY {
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
