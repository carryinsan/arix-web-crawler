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
    if norm.len() >= 2 && seen.insert(norm.to_lowercase()) {
        arms.push(QueryArm { label, query: norm });
    }
}

/// Generates 4–6 orthogonal, non-redundant query arms from the parsed QueryAst while preserving
/// every user-specified search operator (`site:`, `filetype:`, `intitle:`, `-term`, `before:`, `after:`).
pub fn synthesize_orthogonal_arms(ast: &QueryAst) -> Vec<QueryArm> {
    let mut arms: Vec<QueryArm> = Vec::with_capacity(6);
    let mut seen: HashSet<String> = HashSet::new();

    // (a) Exact Anchor Arm — preserves full user query verbatim
    push_unique_arm(&mut arms, &mut seen, "exact_anchor", ast.raw_query.clone());

    // Helper suffix that preserves hard operators across secondary arms
    let mut op_parts: Vec<String> = Vec::new();
    for ex in &ast.exclusions {
        if ex.contains(' ') {
            op_parts.push(format!("-\"{ex}\""));
        } else {
            op_parts.push(format!("-{ex}"));
        }
    }
    for site in &ast.site_constraints {
        op_parts.push(format!("site:{site}"));
    }
    for it in &ast.intitle_constraints {
        if it.contains(' ') {
            op_parts.push(format!("intitle:\"{it}\""));
        } else {
            op_parts.push(format!("intitle:{it}"));
        }
    }
    if let Some(ref ft) = ast.filetype_constraint {
        op_parts.push(format!("filetype:{ft}"));
    }
    if let Some(ref b) = ast.before_date {
        op_parts.push(format!("before:{b}"));
    }
    if let Some(ref a) = ast.after_date {
        op_parts.push(format!("after:{a}"));
    }

    // (b) Core Noun-Phrase Arm (filler stripped, preserving mandatory quoted phrases & operators)
    if !ast.core_terms.is_empty() {
        let mut parts: Vec<String> = ast
            .quoted_phrases
            .iter()
            .map(|p| format!("\"{p}\""))
            .collect();
        for term in &ast.core_terms {
            if !parts.iter().any(|p| p.to_lowercase().contains(term)) {
                parts.push(term.clone());
            }
        }
        parts.extend(op_parts.iter().cloned());
        push_unique_arm(&mut arms, &mut seen, "core_noun_phrase", parts.join(" "));
    }

    let mut base_parts = if ast.core_terms.is_empty() {
        vec![ast.cleaned_query.clone()]
    } else {
        ast.core_terms.clone()
    };
    base_parts.extend(op_parts.iter().cloned());
    let base_core = base_parts.join(" ");
    let has_site_constraints = !ast.site_constraints.is_empty();
    let has_filetype = ast.filetype_constraint.is_some();

    // (c) Canonical Source Arm (docs/code or PDF)
    if ast.intent.pdf >= 0.25 || ast.filetype_constraint.as_deref() == Some("pdf") {
        let q = if has_filetype {
            base_core.clone()
        } else {
            format!("{base_core} filetype:pdf")
        };
        push_unique_arm(&mut arms, &mut seen, "canonical_pdf", q);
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
        if has_year || ast.before_date.is_some() || ast.after_date.is_some() {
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
