use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::process::ExitCode;

use arix_v4::compress::decompress_and_verify;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut input_file: Option<String> = None;
    let mut expected_blake3: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                eprintln!(
                    "arix-decode — Standalone DB-TLGC Deterministic Inverse Decoder\n\n\
                     USAGE:\n  arix-decode [--file PATH] [--blake3 HEX]\n\n\
                     Reads compressed payload from --file or stdin, reconstructs exact UTF-8 to stdout,\n\
                     and verifies optional BLAKE3-256 digest."
                );
                return ExitCode::SUCCESS;
            }
            "-f" | "--file" => {
                if i + 1 < args.len() {
                    input_file = Some(args[i + 1].clone());
                    i += 2;
                    continue;
                }
            }
            "-b" | "--blake3" => {
                if i + 1 < args.len() {
                    expected_blake3 = Some(args[i + 1].clone());
                    i += 2;
                    continue;
                }
            }
            other if input_file.is_none() && !other.starts_with('-') => {
                input_file = Some(other.to_string());
            }
            _ => {}
        }
        i += 1;
    }

    let payload = match input_file {
        Some(path) => match fs::read_to_string(&path) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("arix-decode: failed to read {path}: {e}");
                return ExitCode::FAILURE;
            }
        },
        None => {
            let mut buf = String::new();
            if let Err(e) = io::stdin().read_to_string(&mut buf) {
                eprintln!("arix-decode: failed to read stdin: {e}");
                return ExitCode::FAILURE;
            }
            buf
        }
    };

    match decompress_and_verify(&payload, expected_blake3.as_deref()) {
        Ok((decoded, hash_hex, verified)) => {
            if !verified {
                eprintln!("arix-decode: BLAKE3_MISMATCH (computed={hash_hex})");
                return ExitCode::from(2);
            }
            if let Err(e) = io::stdout().write_all(decoded.as_bytes()) {
                eprintln!("arix-decode: stdout write error: {e}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("arix-decode: decode failed: {e}");
            ExitCode::FAILURE
        }
    }
}
