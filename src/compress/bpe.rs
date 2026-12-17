use once_cell::sync::Lazy;
use tiktoken_rs::{cl100k_base, o200k_base, CoreBPE};

static CL100K_BPE: Lazy<CoreBPE> =
    Lazy::new(|| cl100k_base().expect("bundled offline cl100k_base BPE table"));
static O200K_BPE: Lazy<CoreBPE> =
    Lazy::new(|| o200k_base().expect("bundled offline o200k_base BPE table"));

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenizerKind {
    Cl100kBase,
    O200kBase,
}

/// Offline exact `tiktoken-rs` BPE token counter (`cl100k_base` and `o200k_base`)
/// with zero network calls.
#[derive(Debug, Clone, Copy)]
pub struct BpeCounter {
    kind: TokenizerKind,
}

impl BpeCounter {
    pub fn cl100k() -> Self {
        Self {
            kind: TokenizerKind::Cl100kBase,
        }
    }

    pub fn o200k() -> Self {
        Self {
            kind: TokenizerKind::O200kBase,
        }
    }

    pub fn from_name(name: Option<&str>) -> Self {
        match name.map(|s| s.to_ascii_lowercase()).as_deref() {
            Some("o200k") | Some("o200k_base") | Some("gpt-4o") => Self::o200k(),
            _ => Self::cl100k(),
        }
    }

    pub fn name(&self) -> &'static str {
        match self.kind {
            TokenizerKind::Cl100kBase => "cl100k_base",
            TokenizerKind::O200kBase => "o200k_base",
        }
    }

    /// Exact offline BPE token count using bundled `tiktoken-rs` merge tables.
    pub fn count_exact(&self, text: &str) -> usize {
        if text.is_empty() {
            return 0;
        }
        match self.kind {
            TokenizerKind::Cl100kBase => CL100K_BPE.encode_ordinary(text).len(),
            TokenizerKind::O200kBase => O200K_BPE.encode_ordinary(text).len(),
        }
    }
}
