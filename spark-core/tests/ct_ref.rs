// ct_ref.rs — reference oracle for the SPARK Omnid.Auth.Ct_Equal port.
// The function below is a VERBATIM copy of gateway/src/main.rs ct_eq
// (v1.0.4) — do not modify; re-copy when the gateway auth changes.
//
// Note: the SPARK Token type is bounded at 256 bytes; this oracle
// truncates both inputs to 256 the same way the CLI's Read_Token does,
// so the comparison surface is identical.

use std::fs;

/// Constant-time comparison (no early-exit byte leaks).
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut x = 0u8;
    for (i, j) in a.iter().zip(b.iter()) {
        x |= i ^ j;
    }
    x == 0
}

fn read_token(path: &str) -> Vec<u8> {
    let mut v = fs::read(path).expect("read token file");
    v.truncate(256);
    v
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if ct_eq(&read_token(&args[1]), &read_token(&args[2])) {
        println!("EQ");
    } else {
        println!("NE");
    }
}
