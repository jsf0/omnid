//! spark_glue — the Rust side of the C ABI into the proved SPARK core
//! (spark-core/, GNATprove-proved; proof state in spark-core/README.md).
//! Compiled only under feature `spark-core`.
//!
//! Discipline (v2.0 port, plan SS1.5): the wrappers are safe Rust and
//! fall back to the audited Rust implementation on ANY error (bounds,
//! capacity, encoding) — the proven path widens guarantees, it never
//! narrows them. Ada runtime elaboration (adainit, from the gnatbind
//! binder unit) runs exactly once, lazily, via std::sync::Once, so any
//! call order is safe; the daemon mains call ensure_init() early,
//! before privilege separation, as a matter of discipline.
//!
//! v2.0 semantics carried by the core (deliberate divergences from
//! v1.x, goldens in spark-core/tests/expected/): L3 — redaction
//! classifies by parsed key token (no-space forms are redacted too).

use std::sync::Once;

extern "C" {
    fn adainit();
    fn omnid_redact(
        in_buf: *const u8,
        in_len: usize,
        out_buf: *mut u8,
        out_cap: usize,
        out_len: *mut usize,
    ) -> i32;
    fn omnid_rollback_index(len: u64, n: u64, target: *mut u64) -> i32;
}

static ADA_INIT: Once = Once::new();

/// Run the Ada runtime's elaboration exactly once (idempotent).
pub fn ensure_init() {
    ADA_INIT.call_once(|| unsafe { adainit() });
}

/// Max_Input of the proved core (the Redact_Text precondition bound;
/// anything larger falls back to the Rust implementation).
const MAX_INPUT: usize = 1 << 27;

/// Proved redaction (v2.0 / L3: key-token classification).
/// None on any boundary/capacity/encoding error — callers fall back.
pub fn redact(text: &str) -> Option<String> {
    ensure_init();
    let bytes = text.as_bytes();
    if bytes.len() > MAX_INPUT {
        return None;
    }
    // The proved worst-case capacity: len + 14 per possible line.
    let cap = bytes
        .len()
        .saturating_mul(15)
        .saturating_add(16)
        .min(MAX_INPUT);
    let mut out = vec![0u8; cap];
    let mut out_len: usize = 0;
    let rc = unsafe {
        omnid_redact(
            bytes.as_ptr(),
            bytes.len(),
            out.as_mut_ptr(),
            cap,
            &mut out_len,
        )
    };
    if rc != 0 || out_len > out.len() {
        return None;
    }
    String::from_utf8(out[..out_len].to_vec()).ok()
}

/// Proved rollback-index bounds (the v1.0.1 wrap class, Gold
/// contract: Some(i) ⇒ i = len-1-n and i < len; None ⇒ n predates
/// history or the request was out of the proved domain).
pub fn rollback_target_index(len: usize, n: u64) -> Option<usize> {
    ensure_init();
    let mut target: u64 = 0;
    let rc = unsafe { omnid_rollback_index(len as u64, n, &mut target) };
    if rc == 0 {
        Some(target as usize)
    } else {
        None
    }
}
