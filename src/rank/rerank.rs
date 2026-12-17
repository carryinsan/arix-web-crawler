//! Pillar 3: Stage 2 Hybrid Reranker (0.55 semantic + 0.25 lexical + 0.15 authority +
//! 0.05 freshness) with real pure-Rust ONNX neural cross-encoder/dense inference via
//! `tract-onnx` (`--features rerank`) and Recall@10 / MRR@10 / NDCG@10 evaluation harness.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::types::RankedSource;

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct RerankWeights {
    pub semantic: f64,
    pub lexical: f64,
    pub authority: f64,
    pub freshness: f64,
}

impl Default for RerankWeights {
    fn default() -> Self {
        Self {
            semantic: 0.55,
            lexical: 0.25,
            authority: 0.15,
            freshness: 0.05,
        }
    }
}

/// Reports the active Stage 2 reranker backend for `/health` and telemetry.
pub fn rerank_backend_status() -> &'static str {
    #[cfg(feature = "rerank")]
    {
        match onnx_neural::global_onnx_reranker_status() {
            Ok(true) => "onnx_neural",
            Ok(false) => "onnx_ready_lexical_fallback",
            Err(_) => "onnx_load_error",
        }
    }
    #[cfg(not(feature = "rerank"))]
    {
        "lexical_hybrid"
    }
}

/// Builds a normalized character 3-gram + word-bigram vector for fast, deterministic
/// local semantic similarity when no ONNX neural model file is mounted.
fn char_trigram_vector(text: &str) -> HashMap<u64, f64> {
    let lower: String = text
        .chars()
        .map(|c| {
            if c.is_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                ' '
            }
        })
        .collect();

    let mut vec: HashMap<u64, f64> = HashMap::new();
    let bytes = lower.as_bytes();
    if bytes.len() >= 3 {
        for w in bytes.windows(3) {
            if w == b"   " {
                continue;
            }
            let h = fnv64(w);
            *vec.entry(h).or_insert(0.0) += 1.0;
        }
    }
    let words: Vec<&str> = lower.split_whitespace().collect();
    for w in &words {
        if w.len() >= 2 {
            *vec.entry(fnv64(w.as_bytes()) ^ 0x9e3779b97f4a7c15).or_insert(0.0) += 2.0;
        }
    }
    for pair in words.windows(2) {
        let mut buf = String::with_capacity(pair[0].len() + pair[1].len() + 1);
        buf.push_str(pair[0]);
        buf.push('_');
        buf.push_str(pair[1]);
        *vec.entry(fnv64(buf.as_bytes()) ^ 0x517cc1b727220a95).or_insert(0.0) += 2.5;
    }

    let norm = vec.values().map(|v| v * v).sum::<f64>().sqrt();
    if norm > 0.0 {
        for v in vec.values_mut() {
            *v /= norm;
        }
    }
    vec
}

fn cosine_sim(a: &HashMap<u64, f64>, b: &HashMap<u64, f64>) -> f64 {
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let (small, large) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    let mut dot = 0.0f64;
    for (k, v) in small {
        if let Some(ov) = large.get(k) {
            dot += v * ov;
        }
    }
    dot.clamp(0.0, 1.0)
}

fn fnv64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn build_doc_head(src: &RankedSource) -> String {
    let mut doc_head = String::with_capacity(1200);
    doc_head.push_str(&src.title);
    doc_head.push(' ');
    doc_head.push_str(&src.snippet);
    if let Some(ref t) = src.text {
        let take = t.len().min(1000);
        let mut end = take;
        while end > 0 && !t.is_char_boundary(end) {
            end -= 1;
        }
        doc_head.push(' ');
        doc_head.push_str(&t[..end]);
    }
    doc_head
}

/// Real pure-Rust ONNX neural reranker using `tract-onnx` (`--features rerank`).
/// Supports both:
/// 1. Standard HuggingFace Cross-Encoder ONNX graphs (e.g. `ms-marco-MiniLM-L-6-v2`,
///    `bge-reranker-base`) accepting `input_ids`, `attention_mask`, and optional
///    `token_type_ids` (`[1, seq_len]` int64) with WordPiece tokenization.
/// 2. Distilled dense float32 ONNX neural scoring graphs accepting `[1, feature_dim]`
///    float32 query-document feature vectors and outputting a relevance logit.
#[cfg(feature = "rerank")]
pub mod onnx_neural {
    use std::collections::HashMap;
    use std::io::Cursor;
    use std::path::Path;

    use anyhow::{anyhow, Context, Result};
    use once_cell::sync::OnceCell;
    use tract_onnx::prelude::*;
    use tract_onnx::tract_hir::infer::Factoid;

    use super::{build_doc_head, char_trigram_vector, cosine_sim, fnv64, RerankWeights};
    use crate::types::RankedSource;

    type RunnableOnnxModel = std::sync::Arc<TypedRunnableModel>;

    /// Pure-Rust WordPiece tokenizer supporting standard `vocab.txt`, HuggingFace
    /// `tokenizer.json` (WordPiece/BPE vocab map), or deterministic hashed fallback.
    #[derive(Debug, Clone)]
    pub struct WordPieceTokenizer {
        vocab: HashMap<String, i64>,
        cls_id: i64,
        sep_id: i64,
        unk_id: i64,
        pad_id: i64,
        vocab_size: usize,
    }

    impl WordPieceTokenizer {
        pub fn hashed_default() -> Self {
            Self {
                vocab: HashMap::new(),
                cls_id: 101,
                sep_id: 102,
                unk_id: 100,
                pad_id: 0,
                vocab_size: 30522,
            }
        }

        pub fn from_vocab_txt(text: &str) -> Self {
            let mut vocab = HashMap::new();
            for (idx, line) in text.lines().enumerate() {
                let tok = line.trim();
                if !tok.is_empty() {
                    vocab.insert(tok.to_string(), idx as i64);
                }
            }
            let cls_id = *vocab.get("[CLS]").or_else(|| vocab.get("<s>")).unwrap_or(&101);
            let sep_id = *vocab.get("[SEP]").or_else(|| vocab.get("</s>")).unwrap_or(&102);
            let unk_id = *vocab.get("[UNK]").or_else(|| vocab.get("<unk>")).unwrap_or(&100);
            let pad_id = *vocab.get("[PAD]").or_else(|| vocab.get("<pad>")).unwrap_or(&0);
            let vocab_size = vocab.len().max(1);
            Self {
                vocab,
                cls_id,
                sep_id,
                unk_id,
                pad_id,
                vocab_size,
            }
        }

        pub fn from_tokenizer_json(json_str: &str) -> Result<Self> {
            let val: serde_json::Value =
                serde_json::from_str(json_str).context("INVALID_TOKENIZER_JSON")?;
            let mut vocab = HashMap::new();
            if let Some(obj) = val.pointer("/model/vocab").and_then(|v| v.as_object()) {
                for (k, v) in obj {
                    if let Some(id) = v.as_i64() {
                        vocab.insert(k.clone(), id);
                    }
                }
            } else if let Some(arr) = val.pointer("/model/vocab").and_then(|v| v.as_array()) {
                // SentencePiece Unigram format (e.g. bge-reranker-base): [[piece, score], ...]
                for (idx, item) in arr.iter().enumerate() {
                    if let Some(piece) = item.as_array().and_then(|a| a.first()).and_then(|p| p.as_str()) {
                        vocab.insert(piece.to_string(), idx as i64);
                    }
                }
            }
            if let Some(added) = val.get("added_tokens").and_then(|v| v.as_array()) {
                for item in added {
                    if let (Some(content), Some(id)) = (
                        item.get("content").and_then(|v| v.as_str()),
                        item.get("id").and_then(|v| v.as_i64()),
                    ) {
                        vocab.insert(content.to_string(), id);
                    }
                }
            }
            if vocab.is_empty() {
                return Err(anyhow!("EMPTY_TOKENIZER_VOCAB"));
            }
            let cls_id = *vocab.get("[CLS]").or_else(|| vocab.get("<s>")).unwrap_or(&101);
            let sep_id = *vocab.get("[SEP]").or_else(|| vocab.get("</s>")).unwrap_or(&102);
            let unk_id = *vocab.get("[UNK]").or_else(|| vocab.get("<unk>")).unwrap_or(&100);
            let pad_id = *vocab.get("[PAD]").or_else(|| vocab.get("<pad>")).unwrap_or(&0);
            let vocab_size = vocab.len();
            Ok(Self {
                vocab,
                cls_id,
                sep_id,
                unk_id,
                pad_id,
                vocab_size,
            })
        }

        pub fn from_path(path: &Path) -> Result<Self> {
            let content = std::fs::read_to_string(path).context("TOKENIZER_FILE_READ_FAILED")?;
            if path
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.eq_ignore_ascii_case("json"))
                .unwrap_or(false)
            {
                Self::from_tokenizer_json(&content)
            } else {
                Ok(Self::from_vocab_txt(&content))
            }
        }

        fn tokenize_single(&self, text: &str, max_tokens: usize) -> Vec<i64> {
            let mut ids = Vec::with_capacity(max_tokens.min(128));
            let lower = text.to_lowercase();
            let mut current = String::new();
            let mut words = Vec::new();
            for ch in lower.chars() {
                let is_cjk = matches!(
                    ch as u32,
                    0x4E00..=0x9FFF | 0x3400..=0x4DBF | 0x3040..=0x30FF | 0xAC00..=0xD7AF
                );
                if is_cjk {
                    if !current.is_empty() {
                        words.push(std::mem::take(&mut current));
                    }
                    words.push(ch.to_string());
                } else if ch.is_alphanumeric() {
                    current.push(ch);
                } else {
                    if !current.is_empty() {
                        words.push(std::mem::take(&mut current));
                    }
                    if !ch.is_whitespace() && (ch.is_ascii_punctuation() || !ch.is_control()) {
                        words.push(ch.to_string());
                    }
                }
            }
            if !current.is_empty() {
                words.push(current);
            }

            for word in words {
                if ids.len() >= max_tokens {
                    break;
                }
                if self.vocab.is_empty() {
                    let h = fnv64(word.as_bytes());
                    let id = 1000 + (h % (self.vocab_size.saturating_sub(1000).max(1) as u64)) as i64;
                    ids.push(id);
                    continue;
                }
                if let Some(&id) = self.vocab.get(&word) {
                    ids.push(id);
                    continue;
                }
                // Greedy longest-match-first WordPiece subword splitting (bounded to prevent O(L^2) DoS)
                let chars: Vec<char> = word.chars().collect();
                if chars.len() > 100 {
                    ids.push(self.unk_id);
                    continue;
                }
                let mut start = 0usize;
                let mut sub_ids = Vec::new();
                let mut bad = false;
                while start < chars.len() {
                    let mut end = chars.len();
                    let mut matched_id = None;
                    while start < end {
                        let piece: String = chars[start..end].iter().collect();
                        let candidate = if start > 0 {
                            format!("##{piece}")
                        } else {
                            piece
                        };
                        if let Some(&id) = self.vocab.get(&candidate) {
                            matched_id = Some(id);
                            break;
                        }
                        end -= 1;
                    }
                    if let Some(id) = matched_id {
                        sub_ids.push(id);
                        start = end;
                    } else {
                        bad = true;
                        break;
                    }
                }
                if bad {
                    ids.push(self.unk_id);
                } else {
                    for id in sub_ids {
                        if ids.len() >= max_tokens {
                            break;
                        }
                        ids.push(id);
                    }
                }
            }
            ids
        }

        /// Encodes `(query, document)` into `(input_ids, attention_mask, token_type_ids)`
        /// padded/truncated to `seq_len`.
        pub fn encode_pair(
            &self,
            query: &str,
            document: &str,
            seq_len: usize,
        ) -> (Vec<i64>, Vec<i64>, Vec<i64>) {
            let seq_len = seq_len.clamp(8, 512);
            let max_q = (seq_len / 4).max(4);
            let q_toks = self.tokenize_single(query, max_q);
            let max_d = seq_len.saturating_sub(q_toks.len() + 3);
            let d_toks = self.tokenize_single(document, max_d);

            let mut input_ids = Vec::with_capacity(seq_len);
            let mut attention_mask = Vec::with_capacity(seq_len);
            let mut token_type_ids = Vec::with_capacity(seq_len);

            input_ids.push(self.cls_id);
            attention_mask.push(1);
            token_type_ids.push(0);

            for t in q_toks {
                input_ids.push(t);
                attention_mask.push(1);
                token_type_ids.push(0);
            }
            input_ids.push(self.sep_id);
            attention_mask.push(1);
            token_type_ids.push(0);

            for t in d_toks {
                if input_ids.len() + 1 >= seq_len {
                    break;
                }
                input_ids.push(t);
                attention_mask.push(1);
                token_type_ids.push(1);
            }
            input_ids.push(self.sep_id);
            attention_mask.push(1);
            token_type_ids.push(1);

            while input_ids.len() < seq_len {
                input_ids.push(self.pad_id);
                attention_mask.push(0);
                token_type_ids.push(0);
            }

            (input_ids, attention_mask, token_type_ids)
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum OnnxInputMode {
        /// Standard transformer cross-encoder: 2 or 3 int64 inputs (`input_ids`, `attention_mask`, optional `token_type_ids`)
        TransformerCrossEncoder {
            input_count: usize,
            seq_len: usize,
            use_i32: bool,
        },
        /// Dense float32 neural scoring graph: 1 float32 input `[1, feature_dim]`
        DenseFeatureNet { feature_dim: usize },
    }

    /// Loaded pure-Rust `tract-onnx` neural reranker ready for thread-safe concurrent inference.
    pub struct OnnxNeuralReranker {
        plan: RunnableOnnxModel,
        mode: OnnxInputMode,
        tokenizer: WordPieceTokenizer,
    }

    impl OnnxNeuralReranker {
        pub fn mode(&self) -> OnnxInputMode {
            self.mode
        }

        /// Loads an ONNX neural reranker from disk (with optional adjacent `vocab.txt` / `tokenizer.json`).
        pub fn from_file(model_path: &Path, tokenizer_path: Option<&Path>) -> Result<Self> {
            let bytes = std::fs::read(model_path).with_context(|| {
                format!("FAILED_TO_READ_ONNX_MODEL: {}", model_path.display())
            })?;
            let tokenizer = if let Some(tp) = tokenizer_path {
                WordPieceTokenizer::from_path(tp)?
            } else if let Some(parent) = model_path.parent() {
                let vocab = parent.join("vocab.txt");
                let tok_json = parent.join("tokenizer.json");
                if vocab.exists() {
                    WordPieceTokenizer::from_path(&vocab)
                        .unwrap_or_else(|_| WordPieceTokenizer::hashed_default())
                } else if tok_json.exists() {
                    WordPieceTokenizer::from_path(&tok_json)
                        .unwrap_or_else(|_| WordPieceTokenizer::hashed_default())
                } else {
                    WordPieceTokenizer::hashed_default()
                }
            } else {
                WordPieceTokenizer::hashed_default()
            };
            Self::from_bytes(&bytes, tokenizer)
        }

        /// Loads an ONNX neural reranker from raw ONNX protobuf bytes.
        pub fn from_bytes(onnx_bytes: &[u8], tokenizer: WordPieceTokenizer) -> Result<Self> {
            let seq_len = std::env::var("ARIX_RERANK_MAX_LEN")
                .ok()
                .and_then(|v| v.trim().parse::<usize>().ok())
                .unwrap_or(128)
                .clamp(8, 512);

            let mut reader = Cursor::new(onnx_bytes);
            let mut model = tract_onnx::onnx()
                .model_for_read(&mut reader)
                .context("ONNX_MODEL_PARSE_FAILED")?;

            let input_count = model.inputs.len();
            if input_count == 0 {
                return Err(anyhow!("ONNX_MODEL_HAS_ZERO_INPUTS"));
            }

            // Detect whether input 0 is int64 (Transformer Cross-Encoder) or float32 (Dense Neural Net)
            let first_fact = model.input_fact(0).context("ONNX_INPUT_FACT_MISSING")?;
            let concrete_dt = first_fact.datum_type.concretize();
            let is_int = matches!(concrete_dt, Some(DatumType::I64) | Some(DatumType::I32));
            let use_i32 = matches!(concrete_dt, Some(DatumType::I32));

            let mode = if is_int && input_count >= 2 {
                let dt = if use_i32 {
                    i32::datum_type()
                } else {
                    i64::datum_type()
                };
                for i in 0..input_count.min(3) {
                    model
                        .set_input_fact(i, InferenceFact::dt_shape(dt, tvec!(1, seq_len)))
                        .with_context(|| format!("ONNX_SET_INPUT_FACT_FAILED_{i}"))?;
                }
                OnnxInputMode::TransformerCrossEncoder {
                    input_count: input_count.min(3),
                    seq_len,
                    use_i32,
                }
            } else {
                let feature_dim = first_fact
                    .shape
                    .concretize()
                    .and_then(|dims| dims.last().and_then(|d| d.to_i64().ok()).map(|n| n as usize))
                    .filter(|&n| n > 0 && n <= 4096)
                    .unwrap_or(8);
                model
                    .set_input_fact(
                        0,
                        InferenceFact::dt_shape(f32::datum_type(), tvec!(1, feature_dim)),
                    )
                    .context("ONNX_SET_DENSE_INPUT_FACT_FAILED")?;
                OnnxInputMode::DenseFeatureNet { feature_dim }
            };

            let plan = model
                .into_optimized()
                .context("ONNX_OPTIMIZE_FAILED")?
                .into_runnable()
                .context("ONNX_RUNNABLE_FAILED")?;

            Ok(Self {
                plan,
                mode,
                tokenizer,
            })
        }

        /// Runs a real ONNX forward pass for `(query, doc_text)` and returns a sigmoid-normalized
        /// neural relevance score in `[0.0, 1.0]`.
        pub fn score_pair(
            &self,
            query: &str,
            doc_text: &str,
            lexical_norm: f64,
            authority: f64,
            freshness: f64,
        ) -> Result<f64> {
            let outputs = match self.mode {
                OnnxInputMode::TransformerCrossEncoder {
                    input_count,
                    seq_len,
                    use_i32,
                } => {
                    let (ids, mask, types) = self.tokenizer.encode_pair(query, doc_text, seq_len);
                    if use_i32 {
                        let ids32: Vec<i32> = ids.into_iter().map(|v| v as i32).collect();
                        let mask32: Vec<i32> = mask.into_iter().map(|v| v as i32).collect();
                        let t_ids: Tensor =
                            tract_ndarray::Array2::from_shape_vec((1, seq_len), ids32)?.into();
                        let t_mask: Tensor =
                            tract_ndarray::Array2::from_shape_vec((1, seq_len), mask32)?.into();
                        if input_count >= 3 {
                            let types32: Vec<i32> = types.into_iter().map(|v| v as i32).collect();
                            let t_types: Tensor =
                                tract_ndarray::Array2::from_shape_vec((1, seq_len), types32)?.into();
                            self.plan.run(tvec!(t_ids.into(), t_mask.into(), t_types.into()))?
                        } else {
                            self.plan.run(tvec!(t_ids.into(), t_mask.into()))?
                        }
                    } else {
                        let t_ids: Tensor =
                            tract_ndarray::Array2::from_shape_vec((1, seq_len), ids)?.into();
                        let t_mask: Tensor =
                            tract_ndarray::Array2::from_shape_vec((1, seq_len), mask)?.into();
                        if input_count >= 3 {
                            let t_types: Tensor =
                                tract_ndarray::Array2::from_shape_vec((1, seq_len), types)?.into();
                            self.plan.run(tvec!(t_ids.into(), t_mask.into(), t_types.into()))?
                        } else {
                            self.plan.run(tvec!(t_ids.into(), t_mask.into()))?
                        }
                    }
                }
                OnnxInputMode::DenseFeatureNet { feature_dim } => {
                    let q_vec = char_trigram_vector(query);
                    let d_vec = char_trigram_vector(doc_text);
                    let cos = cosine_sim(&q_vec, &d_vec) as f32;

                    // Compute exact token overlap ratio & length ratio features
                    let q_words: std::collections::HashSet<String> = query
                        .to_ascii_lowercase()
                        .split(|c: char| !c.is_alphanumeric())
                        .filter(|w| w.len() >= 2)
                        .map(str::to_string)
                        .collect();
                    let d_words: std::collections::HashSet<String> = doc_text
                        .to_ascii_lowercase()
                        .split(|c: char| !c.is_alphanumeric())
                        .filter(|w| w.len() >= 2)
                        .map(str::to_string)
                        .collect();
                    let overlap = if q_words.is_empty() {
                        0.0f32
                    } else {
                        q_words.intersection(&d_words).count() as f32 / q_words.len() as f32
                    };
                    let phrase_hit = if !query.trim().is_empty()
                        && doc_text
                            .to_ascii_lowercase()
                            .contains(&query.trim().to_ascii_lowercase())
                    {
                        1.0f32
                    } else {
                        0.0f32
                    };
                    let doc_len_norm = (doc_text.len() as f32 / 1000.0).clamp(0.0, 1.0);

                    let base = [
                        cos,
                        overlap,
                        phrase_hit,
                        lexical_norm as f32,
                        authority as f32,
                        freshness as f32,
                        doc_len_norm,
                        (cos * overlap).sqrt(),
                    ];
                    let mut feats = vec![0.0f32; feature_dim];
                    for (i, slot) in feats.iter_mut().enumerate() {
                        *slot = base[i % base.len()];
                    }
                    let t_in: Tensor =
                        tract_ndarray::Array2::from_shape_vec((1, feature_dim), feats)?.into();
                    self.plan.run(tvec!(t_in.into()))?
                }
            };

            let out_tensor = outputs
                .first()
                .ok_or_else(|| anyhow!("ONNX_EMPTY_OUTPUT"))?;
            let flat = out_tensor.cast_to::<f32>()?;
            let view = flat.to_plain_array_view::<f32>()?; let slice: Vec<f32> = view.iter().copied().collect();
            if slice.is_empty() {
                return Err(anyhow!("ONNX_ZERO_LEN_OUTPUT"));
            }
            if slice.len() > 2 {
                return Err(anyhow!("ONNX_UNEXPECTED_OUTPUT_SHAPE: len={}", slice.len()));
            }
            // Binary cross-encoder may output [logit] or [neg_logit, pos_logit]
            let logit = if slice.len() >= 2 {
                (slice[1] - slice[0]) as f64
            } else {
                slice[0] as f64
            };
            if !logit.is_finite() {
                return Err(anyhow!("ONNX_NON_FINITE_LOGIT"));
            }
            let sigmoid: f64 = 1.0 / (1.0 + (-logit.clamp(-30.0, 30.0)).exp());
            Ok(sigmoid.clamp(0.0, 1.0))
        }
    }

    static GLOBAL_ONNX_RERANKER: OnceCell<Result<Option<OnnxNeuralReranker>, String>> =
        OnceCell::new();

    fn init_global_onnx_reranker() -> &'static Result<Option<OnnxNeuralReranker>, String> {
        GLOBAL_ONNX_RERANKER.get_or_init(|| {
            let Some(model_path) = std::env::var("ARIX_RERANK_MODEL_PATH")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
            else {
                return Ok(None);
            };
            let tok_path = std::env::var("ARIX_RERANK_TOKENIZER_PATH")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            match OnnxNeuralReranker::from_file(
                Path::new(&model_path),
                tok_path.as_deref().map(Path::new),
            ) {
                Ok(model) => Ok(Some(model)),
                Err(e) => {
                    let msg = format!("{e:#}");
                    eprintln!("[arix-rerank] ERROR loading ONNX model {model_path}: {msg}");
                    Err(msg)
                }
            }
        })
    }

    pub fn global_onnx_reranker_status() -> Result<bool, &'static str> {
        match init_global_onnx_reranker() {
            Ok(Some(_)) => Ok(true),
            Ok(None) => Ok(false),
            Err(msg) => Err(msg.as_str()),
        }
    }

    /// Lazily loads the process-wide ONNX neural reranker from `ARIX_RERANK_MODEL_PATH`
    /// (and optional `ARIX_RERANK_TOKENIZER_PATH`). Cached once for zero per-request I/O.
    pub fn global_onnx_reranker() -> Option<&'static OnnxNeuralReranker> {
        init_global_onnx_reranker().as_ref().ok().and_then(|o| o.as_ref())
    }

    /// Applies Stage 2 hybrid reranking using an explicit `OnnxNeuralReranker` instance
    /// (used both by the global pipeline and deterministic ONNX neural execution tests).
    pub fn apply_hybrid_rerank_with_onnx(
        query: &str,
        sources: &mut [RankedSource],
        weights: RerankWeights,
        model: &OnnxNeuralReranker,
    ) {
        if sources.len() <= 1 {
            return;
        }
        let top_k = std::env::var("ARIX_RERANK_TOP_K")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(40)
            .clamp(2, 180)
            .min(sources.len());

        let q_vec = char_trigram_vector(query);
        let max_lex = sources
            .iter()
            .map(|s| s.bm25f_score.max(0.0))
            .fold(0.0001f64, f64::max);

        for (idx, src) in sources.iter_mut().enumerate() {
            let doc_head = build_doc_head(src);
            let lexical = (src.bm25f_score.max(0.0) / max_lex).clamp(0.0, 1.0);
            let authority = src.authority_score.clamp(0.0, 1.0);
            let freshness = src.freshness_score.clamp(0.0, 1.0);

            let semantic = if idx < top_k {
                model
                    .score_pair(query, &doc_head, lexical, authority, freshness)
                    .unwrap_or_else(|_| {
                        let d_vec = char_trigram_vector(&doc_head);
                        cosine_sim(&q_vec, &d_vec)
                    })
            } else {
                let d_vec = char_trigram_vector(&doc_head);
                cosine_sim(&q_vec, &d_vec)
            };

            let blended = weights.semantic * semantic
                + weights.lexical * lexical
                + weights.authority * authority
                + weights.freshness * freshness;

            src.final_score = ((0.65 * blended + 0.35 * src.final_score.clamp(0.0, 1.0)) * 10000.0)
                .round()
                / 10000.0;
        }

        sources[..top_k].sort_by(|a, b| {
            b.final_score
                .partial_cmp(&a.final_score)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        for (i, src) in sources.iter_mut().enumerate() {
            src.rank = i + 1;
        }
    }
}

/// Applies Stage 2 hybrid reranking over the top-K Stage 1 candidates using
/// `0.55 * semantic + 0.25 * lexical + 0.15 * authority + 0.05 * freshness`.
/// When compiled with `--features rerank` and `ARIX_RERANK_MODEL_PATH` is set,
/// `semantic` is computed via real `tract-onnx` neural inference.
pub fn apply_hybrid_rerank(query: &str, sources: &mut [RankedSource], weights: RerankWeights) {
    if sources.len() <= 1 {
        return;
    }

    #[cfg(feature = "rerank")]
    {
        if let Some(model) = onnx_neural::global_onnx_reranker() {
            onnx_neural::apply_hybrid_rerank_with_onnx(query, sources, weights, model);
            return;
        }
    }

    let q_vec = char_trigram_vector(query);
    let max_lex = sources
        .iter()
        .map(|s| s.bm25f_score.max(0.0))
        .fold(0.0001f64, f64::max);

    for src in sources.iter_mut() {
        let doc_head = build_doc_head(src);
        let d_vec = char_trigram_vector(&doc_head);
        let semantic = cosine_sim(&q_vec, &d_vec);
        let lexical = (src.bm25f_score.max(0.0) / max_lex).clamp(0.0, 1.0);
        let authority = src.authority_score.clamp(0.0, 1.0);
        let freshness = src.freshness_score.clamp(0.0, 1.0);

        let blended = weights.semantic * semantic
            + weights.lexical * lexical
            + weights.authority * authority
            + weights.freshness * freshness;

        // Blend cleanly with Stage 1 score so exact structural/CPESC signals are preserved
        src.final_score = ((0.65 * blended + 0.35 * src.final_score.clamp(0.0, 1.0)) * 10000.0)
            .round()
            / 10000.0;
    }

    sources.sort_by(|a, b| {
        b.final_score
            .partial_cmp(&a.final_score)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    for (i, src) in sources.iter_mut().enumerate() {
        src.rank = i + 1;
    }
}

/// Computes Recall@K, MRR@K, and NDCG@K for IR benchmark evaluation (`benches/eval_100.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvalMetrics {
    pub recall_at_k: f64,
    pub mrr_at_k: f64,
    pub ndcg_at_k: f64,
}

pub fn evaluate_ranking_at_k(
    retrieved_domains: &[String],
    expected_domains: &[String],
    k: usize,
) -> EvalMetrics {
    if expected_domains.is_empty() || k == 0 {
        return EvalMetrics {
            recall_at_k: 0.0,
            mrr_at_k: 0.0,
            ndcg_at_k: 0.0,
        };
    }
    let expected: HashSet<String> = expected_domains
        .iter()
        .map(|d| d.to_ascii_lowercase().trim_start_matches("www.").to_string())
        .collect();

    let mut matched = HashSet::new();
    let mut mrr = 0.0f64;
    let mut dcg = 0.0f64;

    for (idx, dom) in retrieved_domains.iter().take(k).enumerate() {
        let norm = dom.to_ascii_lowercase();
        let clean = norm.trim_start_matches("www.");
        if let Some(matched_exp) = expected
            .iter()
            .find(|e| clean == *e || clean.ends_with(&format!(".{e}")))
        {
            if mrr == 0.0 {
                mrr = 1.0 / (idx as f64 + 1.0);
            }
            if matched.insert(matched_exp.clone()) {
                dcg += 1.0 / ((idx as f64) + 2.0).log2();
            }
        }
    }

    let recall = matched.len() as f64 / expected.len() as f64;
    let ideal_hits = expected.len().min(k);
    let mut idcg = 0.0f64;
    for i in 0..ideal_hits {
        idcg += 1.0 / ((i as f64) + 2.0).log2();
    }
    let ndcg = if idcg > 0.0 { dcg / idcg } else { 0.0 };

    EvalMetrics {
        recall_at_k: (recall * 10000.0).round() / 10000.0,
        mrr_at_k: (mrr * 10000.0).round() / 10000.0,
        ndcg_at_k: (ndcg * 10000.0).round() / 10000.0,
    }
}
