#![no_main]

use arix_v4::compress::bpe::BpeCounter;
use arix_v4::compress::{compress_poka_yoke, decompress_and_verify};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let bpe = BpeCounter::cl100k();
        let compressed = compress_poka_yoke(text, &bpe, 25);
        let (reconstructed, hash_hex, verified) =
            decompress_and_verify(&compressed.text, Some(&compressed.info.blake3_hex))
                .expect("DB-TLGC decode must never fail on its own output");
        assert!(verified, "BLAKE3 digest mismatch");
        assert_eq!(hash_hex, compressed.info.blake3_hex);
        assert_eq!(reconstructed, text, "DB-TLGC bijection violated");
    }
});
