use std::collections::HashSet;

use crate::search::ast::QueryAst;

#[derive(Debug, Clone)]
pub struct QueryArm {
    pub label: &'static str,
    pub query: String,
}

fn push_unique_arm(
    arms: &mut Vec<QueryArm>,
    seen: &mut HashSet<String>,
    label: &'static str,
    q: String,
) {
    let norm = q.split_whitespace().collect::<Vec<_>>().join(" ");
    if norm.len() >= 2 && seen.insert(norm.to_ascii_lowercase()) {
        arms.push(QueryArm { label, query: norm });
    }
}

/// Generates 4–6 orthogonal, non-redundant query arms from the parsed QueryAst:
/// (a) Exact Anchor Arm — preserves quoted phrases & technical/CVE/RFC/version IDs
/// (b) Core Noun-Phrase Arm — strips conversational filler/stopwords
/// (c) Canonical Source Arm — appends site:docs.* / site:github.com / filetype:pdf when active
/// (d) Freshness Arm — adds temporal/year framing when live/news intent is detected
/// (e) Academic / Official Gov Arm — when academic or gov intent is active
pub fn synthesize_orthogonal_arms(ast: &QueryAst) -> Vec<QueryArm> {
    let mut arms: Vec<QueryArm> = Vec::with_capacity(6);
    let mut seen: HashSet<String> = HashSet::new();

    // (a) Exact Anchor Arm
    push_unique_arm(&mut arms, &mut seen, "exact_anchor", ast.raw_query.clone());

    // (b) Core Noun-Phrase Arm (filler stripped, preserving mandatory quoted phrases & exclusions)
    if !ast.core_terms.is_empty() {
        let mut parts: Vec<String> = ast
            .quoted_phrases
            .iter()
            .map(|p| format!("\"{p}\""))
            .collect();
        for term in &ast.core_terms {
            if !parts.iter().any(|p| p.to_ascii_lowercase().contains(term)) {
                parts.push(term.clone());
            }
        }
        for ex in &ast.exclusions {
            parts.push(format!("-{ex}"));
        }
        push_unique_arm(&mut arms, &mut seen, "core_noun_phrase", parts.join(" "));
    }

    let mut base_parts = if ast.core_terms.is_empty() {
        vec![ast.cleaned_query.clone()]
    } else {
        ast.core_terms.clone()
    };
    for ex in &ast.exclusions {
        base_parts.push(format!("-{ex}"));
    }
    for site in &ast.site_constraints {
        base_parts.push(format!("site:{site}"));
    }
    let base_core = base_parts.join(" ");
    let has_site_constraints = !ast.site_constraints.is_empty();

    // (c) Canonical Source Arm (docs/code or PDF)
    if ast.intent.pdf >= 0.25 || ast.filetype_constraint.as_deref() == Some("pdf") {
        push_unique_arm(
            &mut arms,
            &mut seen,
            "canonical_pdf",
            format!("{base_core} filetype:pdf"),
        );
    } else if ast.intent.docs_code >= 0.25 && !has_site_constraints {
        push_unique_arm(
            &mut arms,
            &mut seen,
            "canonical_docs",
            format!("{base_core} (site:docs.rs OR site:github.com OR site:developer.mozilla.org)"),
        );
    } else {
        push_unique_arm(
            &mut arms,
            &mut seen,
            "canonical_reference",
            format!("{base_core} documentation OR specification"),
        );
    }

    // (d) Freshness Arm
    if ast.intent.news >= 0.20 || !ast.temporal_tokens.is_empty() {
        let has_year = ast
            .temporal_tokens
            .iter()
            .any(|t| t.len() == 4 && t.chars().all(|c| c.is_ascii_digit()));
        if has_year {
            push_unique_arm(
                &mut arms,
                &mut seen,
                "freshness",
                format!("{base_core} latest update"),
            );
        } else {
            let year = chrono::Utc::now().format("%Y");
            push_unique_arm(
                &mut arms,
                &mut seen,
                "freshness",
                format!("{base_core} {year}"),
            );
        }
    }

    // (e) Academic Arm
    if ast.intent.academic >= 0.22 && !has_site_constraints {
        push_unique_arm(
            &mut arms,
            &mut seen,
            "academic",
            format!("{base_core} (site:arxiv.org OR site:acm.org OR site:ieee.org)"),
        );
    }

    // (f) Official Gov Arm (query-driven TLD only)
    if let Some(ref tld) = ast.gov_tld {
        if ast.intent.gov >= 0.22 && !has_site_constraints {
            push_unique_arm(
                &mut arms,
                &mut seen,
                "official_gov",
                format!("{base_core} site:{tld}"),
            );
        }
    }

    // Ensure at least 4 orthogonal arms when query has >= 2 core terms
    if arms.len() < 4 && ast.core_terms.len() >= 2 {
        push_unique_arm(
            &mut arms,
            &mut seen,
            "overview",
            format!("{base_core} guide OR analysis"),
        );
    }

    arms.truncate(6);
    arms
}
