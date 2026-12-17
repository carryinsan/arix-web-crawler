use std::time::Instant;

use crate::compress::bpe::BpeCounter;
use crate::compress::codec::decode_deterministic;
use crate::compress::{compress_poka_yoke, CompressedPayload};
use crate::config::{COMPRESS_ARENA_CAP_BYTES, COMPRESS_BUDGET_MS};
use crate::types::CompressionInfo;

const BOUNDARY: &str = "\n\n===ARIX_DOC_BOUNDARY===\n\n";

/// Streaming Incremental Batch Dictionary Compressor.
/// Accepts pages incrementally as they finish extraction, maintaining a bounded 64 MB arena.
/// When total raw size fits in the arena, builds a shared cross-document `@DICT`; when the
/// arena cap is exceeded, flushes incremental `@ARIX4[B]` length-prefixed chunks without ever
/// materializing an unbounded monolithic buffer.
pub struct StreamingBatchCompressor {
    arena_cap_bytes: usize,
    buffered_docs: Vec<String>,
    buffered_bytes: usize,
    flushed_chunks: Vec<String>,
    raw_hasher: blake3::Hasher,
    total_rules: usize,
    total_tuples: usize,
    docs_seen: usize,
    started: Instant,
    bpe: BpeCounter,
    per_doc_budget_ms: u64,
}

impl StreamingBatchCompressor {
    pub fn new(bpe: BpeCounter, budget_ms: u64) -> Self {
        Self::with_arena_cap(bpe, budget_ms, COMPRESS_ARENA_CAP_BYTES)
    }

    pub fn with_arena_cap(bpe: BpeCounter, budget_ms: u64, arena_cap_bytes: usize) -> Self {
        Self {
            arena_cap_bytes: arena_cap_bytes.max(1024),
            buffered_docs: Vec::new(),
            buffered_bytes: 0,
            flushed_chunks: Vec::new(),
            raw_hasher: blake3::Hasher::new(),
            total_rules: 0,
            total_tuples: 0,
            docs_seen: 0,
            started: Instant::now(),
            bpe,
            per_doc_budget_ms: (budget_ms / 8).clamp(5, COMPRESS_BUDGET_MS),
        }
    }

    /// Feeds one newly extracted document into the streaming compressor.
    pub fn push_doc(&mut self, doc: &str) {
        if self.docs_seen > 0 {
            self.raw_hasher.update(BOUNDARY.as_bytes());
        }
        self.raw_hasher.update(doc.as_bytes());
        self.docs_seen += 1;

        let doc_bytes = doc.len() + BOUNDARY.len();
        if !self.flushed_chunks.is_empty() || self.buffered_bytes + doc_bytes > self.arena_cap_bytes {
            // Spill any buffered docs into individual compressed chunks first
            if !self.buffered_docs.is_empty() {
                let drained: Vec<String> = self.buffered_docs.drain(..).collect();
                self.buffered_bytes = 0;
                for d in drained {
                    let p = compress_poka_yoke(&d, &self.bpe, self.per_doc_budget_ms);
                    self.total_rules += p.info.rules_count;
                    self.total_tuples += p.info.tuples_count;
                    self.flushed_chunks.push(p.text);
                }
            }
            let p = compress_poka_yoke(doc, &self.bpe, self.per_doc_budget_ms);
            self.total_rules += p.info.rules_count;
            self.total_tuples += p.info.tuples_count;
            self.flushed_chunks.push(p.text);
        } else {
            self.buffered_bytes += doc_bytes;
            self.buffered_docs.push(doc.to_string());
        }
    }

    /// Finalizes the streaming batch and runs Poka-Yoke BLAKE3-256 verification.
    pub fn finish(self, total_budget_ms: u64) -> CompressedPayload {
        if self.docs_seen == 0 {
            let empty_hash = blake3::hash(b"").to_hex().to_string();
            return CompressedPayload::bypass_raw(String::new(), 0, empty_hash, 0);
        }

        // Fast path: all documents fit inside the 64 MB shared-dictionary arena
        if self.flushed_chunks.is_empty() {
            let joined = self.buffered_docs.join(BOUNDARY);
            return compress_poka_yoke(&joined, &self.bpe, total_budget_ms);
        }

        // Streaming Tier 1 path: emit bijective `@ARIX4[B]\n` container
        let raw_hash_bytes = self.raw_hasher.finalize();
        let raw_hash_hex = raw_hash_bytes.to_hex().to_string();

        let mut combined = String::from("@ARIX4[B]\n");
        for chunk in &self.flushed_chunks {
            combined.push_str(&format!("{}:{}\n", chunk.len(), chunk));
        }

        let decoded = match decode_deterministic(&combined) {
            Ok(d) if blake3::hash(d.as_bytes()) == raw_hash_bytes => d,
            _ => {
                let mut recovered = Vec::with_capacity(self.flushed_chunks.len());
                for chunk in &self.flushed_chunks {
                    if let Ok(part) = decode_deterministic(chunk) {
                        recovered.push(part);
                    }
                }
                let joined = recovered.join(BOUNDARY);
                let rec_hash = blake3::hash(joined.as_bytes()).to_hex().to_string();
                let rec_tokens = self.bpe.count_exact(&joined);
                return CompressedPayload::bypass_raw(
                    joined,
                    rec_tokens,
                    rec_hash,
                    self.started.elapsed().as_millis(),
                );
            }
        };

        let raw_tokens = self.bpe.count_exact(&decoded);
        let comp_tokens = self.bpe.count_exact(&combined);
        if comp_tokens >= raw_tokens {
            return CompressedPayload::bypass_raw(
                decoded,
                raw_tokens,
                raw_hash_hex,
                self.started.elapsed().as_millis(),
            );
        }

        let saved = raw_tokens.saturating_sub(comp_tokens);
        let reduction_pct = if raw_tokens > 0 {
            ((saved as f64 / raw_tokens as f64) * 1000.0).round() / 10.0
        } else {
            0.0
        };

        CompressedPayload {
            text: combined,
            info: CompressionInfo {
                tier: "tier1_streaming_batch".to_string(),
                sigil: "B".to_string(),
                raw_tokens,
                compressed_tokens: comp_tokens,
                saved_tokens: saved,
                reduction_pct,
                blake3_hex: raw_hash_hex,
                round_trip_verified: true,
                bypassed_raw: false,
                rules_count: self.total_rules,
                tuples_count: self.total_tuples,
                elapsed_ms: self.started.elapsed().as_millis(),
            },
        }
    }
}
