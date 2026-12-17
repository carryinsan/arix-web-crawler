pub mod bpe;
pub mod codec;
pub mod sam;
pub mod stream_batch;

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::Instant;

use crate::compress::bpe::BpeCounter;
use crate::compress::codec::{
    decode_deterministic, format_with_dict_header, stage1_sigil_and_canonical_fold,
    stage2_repair_bpe_optimal, stage3_fold_columnar_tuples,
};
use crate::config::{COMPRESS_ARENA_CAP_BYTES, COMPRESS_BUDGET_MS, COMPRESS_SOFT_CAP_MS};
use crate::types::CompressionInfo;

#[derive(Debug, Clone)]
pub struct CompressedPayload {
    pub text: String,
    pub info: CompressionInfo,
}

impl CompressedPayload {
    fn bypass_raw(
        raw: String,
        raw_tokens: usize,
        raw_hash_hex: String,
        elapsed_ms: u128,
    ) -> Self {
        // Frame raw text starting with "@ARIX4[" so decode_deterministic() is 100% bijective
        let framed = if raw.starts_with("@ARIX4[") {
            format!("@ARIX4[R]\n{raw}")
        } else {
            raw
        };
        Self {
            text: framed,
            info: CompressionInfo {
                tier: "tier3_bypass_raw".to_string(),
                sigil: String::new(),
                raw_tokens,
                compressed_tokens: raw_tokens,
                saved_tokens: 0,
                reduction_pct: 0.0,
                blake3_hex: raw_hash_hex,
                round_trip_verified: true,
                bypassed_raw: true,
                rules_count: 0,
                tuples_count: 0,
                elapsed_ms,
            },
        }
    }
}

/// Algorithm 5: Deterministic Bijective Token-Lattice & Grammar Compressor (DB-TLGC — Poka-Yoke Lossless).
pub fn compress_poka_yoke(raw: &str, bpe: &BpeCounter, budget_ms: u64) -> CompressedPayload {
    compress_poka_yoke_with_tier(raw, bpe, budget_ms, false)
}

/// Batch-level compression across multiple documents; enforces the 64 MB arena cap
/// and executes Tier 1 (local-only per-document Re-Pair) when batch exceeds 64 MB.
pub fn compress_batch_poka_yoke(
    docs: &[&str],
    bpe: &BpeCounter,
    budget_ms: u64,
) -> CompressedPayload {
    compress_batch_with_cap(docs, bpe, budget_ms, COMPRESS_ARENA_CAP_BYTES)
}

pub fn compress_batch_with_cap(
    docs: &[&str],
    bpe: &BpeCounter,
    budget_ms: u64,
    arena_cap_bytes: usize,
) -> CompressedPayload {
    const BOUNDARY: &str = "\n\n===ARIX_DOC_BOUNDARY===\n\n";
    let joined = docs.join(BOUNDARY);

    if joined.len() <= arena_cap_bytes {
        return compress_poka_yoke_with_tier(&joined, bpe, budget_ms, false);
    }

    // Tier 1 (Local-Only): batch exceeds arena cap -> compress each doc individually
    // and wrap in a bijective length-prefixed @ARIX4[B] container.
    let started = Instant::now();
    let raw_hash_bytes = blake3::hash(joined.as_bytes());
    let raw_hash = raw_hash_bytes.to_hex().to_string();
    let raw_tokens = bpe.count_exact(&joined);
    let per_doc_budget = (budget_ms / docs.len().max(1) as u64).max(5);

    let mut combined_text = String::from("@ARIX4[B]\n");
    let mut total_rules = 0usize;
    let mut total_tuples = 0usize;

    for doc in docs {
        let p = compress_poka_yoke_with_tier(doc, bpe, per_doc_budget, true);
        total_rules += p.info.rules_count;
        total_tuples += p.info.tuples_count;
        combined_text.push_str(&format!("{}:{}\n", p.text.len(), p.text));
    }

    // Poka-Yoke Rule #2: verify full batch container round-trips bit-for-bit
    let verified = match decode_deterministic(&combined_text) {
        Ok(decoded) => blake3::hash(decoded.as_bytes()) == raw_hash_bytes,
        Err(_) => false,
    };
    if !verified {
        return CompressedPayload::bypass_raw(
            joined,
            raw_tokens,
            raw_hash,
            started.elapsed().as_millis(),
        );
    }

    let comp_tokens = bpe.count_exact(&combined_text);
    if comp_tokens >= raw_tokens {
        return CompressedPayload::bypass_raw(
            joined,
            raw_tokens,
            raw_hash,
            started.elapsed().as_millis(),
        );
    }

    let saved = raw_tokens.saturating_sub(comp_tokens);
    let reduction_pct = if raw_tokens > 0 {
        ((saved as f64 / raw_tokens as f64) * 1000.0).round() / 10.0
    } else {
        0.0
    };

    CompressedPayload {
        text: combined_text,
        info: CompressionInfo {
            tier: "tier1_local_only".to_string(),
            sigil: "B".to_string(),
            raw_tokens,
            compressed_tokens: comp_tokens,
            saved_tokens: saved,
            reduction_pct,
            blake3_hex: raw_hash,
            round_trip_verified: true,
            bypassed_raw: false,
            rules_count: total_rules,
            tuples_count: total_tuples,
            elapsed_ms: started.elapsed().as_millis(),
        },
    }
}

fn compress_poka_yoke_with_tier(
    raw: &str,
    bpe: &BpeCounter,
    budget_ms: u64,
    force_local_tier: bool,
) -> CompressedPayload {
    let budget = if budget_ms == 0 {
        COMPRESS_BUDGET_MS
    } else {
        budget_ms
    };
    let soft_cap = (budget * 3 / 5).max(COMPRESS_SOFT_CAP_MS.min(budget));
    let raw_hash = blake3::hash(raw.as_bytes());
    let raw_hash_hex = raw_hash.to_hex().to_string();
    // Ensure one-time Lazy BPE table initialization finishes before starting the watchdog timer
    let raw_tokens = bpe.count_exact(raw);
    let started = Instant::now();

    if raw.len() < 40 || raw.len() > COMPRESS_ARENA_CAP_BYTES {
        return CompressedPayload::bypass_raw(
            raw.to_string(),
            raw_tokens,
            raw_hash_hex,
            started.elapsed().as_millis(),
        );
    }

    let attempt = catch_unwind(AssertUnwindSafe(
        || -> Option<(String, String, char, usize, usize, usize)> {
            let (sigil, escaped_sigil, canon) = stage1_sigil_and_canonical_fold(raw);
            if started.elapsed().as_millis() as u64 > budget {
                return None;
            }

            let (dict, folded) =
                stage2_repair_bpe_optimal(&canon, bpe, sigil, escaped_sigil, soft_cap, started);
            if started.elapsed().as_millis() as u64 > budget {
                let tier2_candidate = format_with_dict_header(sigil, escaped_sigil, &[], &canon);
                let tier2_tokens = bpe.count_exact(&tier2_candidate);
                if tier2_tokens < raw_tokens {
                    if let Ok(decoded) = decode_deterministic(&tier2_candidate) {
                        if blake3::hash(decoded.as_bytes()) == raw_hash {
                            return Some((
                                "tier2_canonical_fold".to_string(),
                                tier2_candidate,
                                sigil,
                                tier2_tokens,
                                0,
                                0,
                            ));
                        }
                    }
                }
                return None;
            }

            let (packed, tuples_count) = stage3_fold_columnar_tuples(&folded, sigil);
            let candidate = format_with_dict_header(sigil, escaped_sigil, &dict, &packed);

            let comp_tokens = bpe.count_exact(&candidate);
            if comp_tokens < raw_tokens {
                if let Ok(reconstructed) = decode_deterministic(&candidate) {
                    if blake3::hash(reconstructed.as_bytes()) == raw_hash {
                        let tier_name = if dict.is_empty() && tuples_count == 0 {
                            "tier2_canonical_fold"
                        } else if force_local_tier {
                            "tier1_local_only"
                        } else {
                            "tier0_full_db_tlgc"
                        };
                        return Some((
                            tier_name.to_string(),
                            candidate,
                            sigil,
                            comp_tokens,
                            dict.len(),
                            tuples_count,
                        ));
                    }
                }
            }

            let tier2_candidate = format_with_dict_header(sigil, escaped_sigil, &[], &canon);
            let tier2_tokens = bpe.count_exact(&tier2_candidate);
            if tier2_tokens < raw_tokens {
                if let Ok(reconstructed) = decode_deterministic(&tier2_candidate) {
                    if blake3::hash(reconstructed.as_bytes()) == raw_hash {
                        return Some((
                            "tier2_canonical_fold".to_string(),
                            tier2_candidate,
                            sigil,
                            tier2_tokens,
                            0,
                            0,
                        ));
                    }
                }
            }

            None
        },
    ));

    let elapsed_ms = started.elapsed().as_millis();
    match attempt {
        Ok(Some((tier, text, sigil, comp_tokens, rules_count, tuples_count))) => {
            let saved = raw_tokens.saturating_sub(comp_tokens);
            let reduction_pct = if raw_tokens > 0 {
                ((saved as f64 / raw_tokens as f64) * 1000.0).round() / 10.0
            } else {
                0.0
            };
            CompressedPayload {
                text,
                info: CompressionInfo {
                    tier,
                    sigil: sigil.to_string(),
                    raw_tokens,
                    compressed_tokens: comp_tokens,
                    saved_tokens: saved,
                    reduction_pct,
                    blake3_hex: raw_hash_hex,
                    round_trip_verified: true,
                    bypassed_raw: false,
                    rules_count,
                    tuples_count,
                    elapsed_ms,
                },
            }
        }
        _ => CompressedPayload::bypass_raw(raw.to_string(), raw_tokens, raw_hash_hex, elapsed_ms),
    }
}

pub fn decompress_and_verify(
    payload: &str,
    expected_blake3: Option<&str>,
) -> Result<(String, String, bool), String> {
    let decoded = decode_deterministic(payload)?;
    let actual_hash = blake3::hash(decoded.as_bytes()).to_hex().to_string();
    let verified = match expected_blake3 {
        Some(expected) => expected.eq_ignore_ascii_case(&actual_hash),
        None => true,
    };
    if !verified {
        return Err(format!(
            "BLAKE3_MISMATCH: expected {}, got {}",
            expected_blake3.unwrap_or(""),
            actual_hash
        ));
    }
    Ok((decoded, actual_hash, verified))
}
