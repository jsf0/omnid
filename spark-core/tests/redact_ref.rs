// redact_ref.rs — reference oracle for the SPARK Omnid.Redact port.
// The function below is a VERBATIM copy of omnid::txn::redact_secrets
// from src/txn.rs @ v1.0.4 (bd1694b) — do not modify it; when the
// daemon's function changes, re-copy it here and re-run tests/run_diff.sh.

use std::fs;

pub fn redact_secrets(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for line in text.lines() {
        // Diff markers (+/-) and TOML indentation must survive.
        let core = line.trim_start_matches(['+', '-', ' ', '\t']);
        let is_secret = core.starts_with("private_key ")
            || core.starts_with("preshared_key ")
            || core.starts_with("wpakey ");
        if is_secret {
            if let Some(eq) = line.find('=') {
                out.push_str(&line[..eq + 1]);
                out.push_str(" \"<redacted>\"");
            } else {
                out.push_str(line);
            }
        } else {
            out.push_str(line);
        }
        out.push('\n');
    }
    out
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let text = fs::read_to_string(&args[1]).expect("read input");
    fs::write(&args[2], redact_secrets(&text)).expect("write output");
}
