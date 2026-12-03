// sha256_ref.rs — reference oracle for the SPARK Omnid.Sha256 slice
// (the state-hash port: SHA-256 + the pf.rs marker filter).
//
// The filter chain below is the Config pf.rs state_hash block
// EXTRACTED VERBATIM (pf.rs @ 97-105: lines/filter/map/collect —
// the marker lines drop, every kept line gains a trailing LF).
// The hash step (sys.rs sha256_hex) delegates to the sha2 crate,
// which cannot ride in a rustc-only oracle; this oracle delegates
// the SAME step to the system sha256sum instead — an independent
// NIST-conformant implementation, cross-pinned three ways by the
// FIPS KAT goldens in tests/run_sha256.sh (SPARK == golden AND
// sha256sum == golden).  The daemon's own sha2 wrapper is covered
// by its cksum unit test (sys.rs sha256_known_vector).
//
// Recorded divergences asserted by the harness (never matched):
//   * Max_Hash_Input = 1 MiB: the typed model rejects oversize
//     input (TOOBIG from the Ada side); the Rust reader is
//     unbounded.
//
// Protocol notes:
//   * the file bytes are read and hashed as-is; the filter mode
//     decodes with from_utf8_lossy EXACTLY like the daemon's exec
//     output path (pfctl -sr output is ASCII; the corpus stays
//     ASCII in filter mode);
//   * a final line without a trailing LF still gains one (the
//     push('\n') in the verbatim chain).
//
// Mode (byte-compatible with the omnid_core CLI):
//   hashfile   <path>   -> 64-hex digest of the file bytes
//   statehash  <path>   -> filter chain + digest
//   hashargv   <text>   -> digest of the argv bytes (no NULs)
//   -> the 64-hex digest, or nothing (exit 1) on IO failure

use std::io::Write;
use std::process::{Command, Stdio};

fn hash_bytes(data: &[u8]) -> String {
    let mut child = Command::new("sha256sum")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("sha256sum");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(data)
        .expect("write to sha256sum");
    let out = child.wait_with_output().expect("sha256sum output");
    let line = String::from_utf8_lossy(&out.stdout);
    line.split_whitespace()
        .next()
        .unwrap_or_default()
        .to_string()
}

/// The pf.rs state_hash filter chain, extracted verbatim
/// (pf.rs @ 97-105).  Do not modify; re-copy when pf.rs changes.
fn filter_rules(out: &str) -> String {
    let filtered: String = out
            .lines()
            .filter(|l| !l.contains("omnid_m_"))
            .map(|l| {
                let mut s = l.to_string();
                s.push('\n');
                s
            })
            .collect();
    filtered
}

fn read_file(path: &str) -> Vec<u8> {
    std::fs::read(path).expect("read input file")
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mode = args.first().map(|s| s.as_str()).unwrap_or("");
    match mode {
        "hashfile" | "statehash" => {
            let bytes = read_file(args.get(1).map(|s| s.as_str()).unwrap_or(""));
            if mode == "hashfile" {
                println!("{}", hash_bytes(&bytes));
            } else {
                let text = String::from_utf8_lossy(&bytes);
                println!("{}", hash_bytes(filter_rules(&text).as_bytes()));
            }
        }
        "hashargv" => {
            println!(
                "{}",
                hash_bytes(args.get(1).map(|s| s.as_bytes()).unwrap_or(b""))
            );
        }
        _ => {
            eprintln!("usage: hashfile|statehash <path> | hashargv <text>");
            std::process::exit(1);
        }
    }
}
