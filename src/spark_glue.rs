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
    // Omnid.Valid (W1(b)): tri-state — 1 = proved accept,
    // 0 = proved reject, -1 = outside the proved domain.
    fn omnid_valid_mac(
        in_buf: *const u8,
        in_len: usize,
        out_buf: *mut u8,
        out_cap: usize,
    ) -> i32;
    fn omnid_valid_hostname(in_buf: *const u8, in_len: usize) -> i32;
    fn omnid_parse_endpoint(
        in_buf: *const u8,
        in_len: usize,
        colon: *mut u64,
        port: *mut u64,
    ) -> i32;
    fn omnid_valid_md5_password(in_buf: *const u8, in_len: usize) -> i32;
    fn omnid_valid_secret_name(in_buf: *const u8, in_len: usize) -> i32;
    fn omnid_valid_secret_path(in_buf: *const u8, in_len: usize) -> i32;
    fn omnid_valid_wg_iface_name(in_buf: *const u8, in_len: usize) -> i32;
    fn omnid_valid_pf_table_entry(in_buf: *const u8, in_len: usize) -> i32;
    fn omnid_valid_pf_net(in_buf: *const u8, in_len: usize) -> i32;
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

// ---------------------------------------------------------------------
// Omnid.Valid (W1(b) live wiring): the nine model.rs validators.
//
// Decision convention across these wrappers:
//   Some(true)  = the core PROVED accept
//   Some(false) = the core PROVED reject — final (the v2.0 accept
//                 language ships live; error TEXT is rendered by the
//                 shell, which owns messages by design)
//   None        = outside the proved domain (bounds/encoding/ABI
//                 anomaly) — callers fall back to the retained Rust
//                 implementation; the proven path only widens
//                 guarantees, never narrows them.
// ---------------------------------------------------------------------

/// Map the C ABI tri-state onto the Option<bool> decision.
fn decision(rc: i32) -> Option<bool> {
    match rc {
        1 => Some(true),
        0 => Some(false),
        _ => None,
    }
}

macro_rules! bool_validator {
    ($(#[$m:meta])* $name:ident, $ffi:ident) => {
        $(#[$m])*
        pub fn $name(s: &str) -> Option<bool> {
            ensure_init();
            let bytes = s.as_bytes();
            if bytes.len() > MAX_INPUT {
                return None;
            }
            decision(unsafe { $ffi(bytes.as_ptr(), bytes.len()) })
        }
    };
}

/// Proved MAC validation + normalization (model.rs valid_mac).
/// Some(Some(text)) = proved accept (canonical 17-byte lowercase
/// image), Some(None) = proved reject, None = fall back.
pub fn valid_mac(s: &str) -> Option<Option<String>> {
    ensure_init();
    let bytes = s.as_bytes();
    if bytes.len() > MAX_INPUT {
        return None;
    }
    let mut out = [0u8; 17];
    let rc = unsafe { omnid_valid_mac(bytes.as_ptr(), bytes.len(), out.as_mut_ptr(), out.len()) };
    match decision(rc) {
        // 17 ASCII bytes; a non-UTF8 image is an ABI anomaly → fall back.
        Some(true) => Some(Some(String::from_utf8(out.to_vec()).ok()?)),
        Some(false) => Some(None),
        None => None,
    }
}

bool_validator!(
    /// Proved hostname grammar (model.rs valid_hostname, RFC 1123-ish).
    valid_hostname,
    omnid_valid_hostname
);

/// Proved endpoint parse (model.rs parse_endpoint, rsplit at the
/// last colon; v2.0 liberty L1: strict port and IPv4 grammars).
/// Some(Some((colon0, port))) = proved accept — colon0 is the 0-based
/// byte offset of the LAST ':' (host = &s[..colon0]), port 1..=65535;
/// Some(None) = proved reject; None = fall back.
pub fn parse_endpoint(s: &str) -> Option<Option<(usize, u16)>> {
    ensure_init();
    let bytes = s.as_bytes();
    if bytes.len() > MAX_INPUT {
        return None;
    }
    let mut colon: u64 = 0;
    let mut port: u64 = 0;
    let rc = unsafe { omnid_parse_endpoint(bytes.as_ptr(), bytes.len(), &mut colon, &mut port) };
    match decision(rc) {
        Some(true) => {
            if colon >= bytes.len() as u64 || port == 0 || port > 65535 {
                return None; // defensive: ABI anomaly → fall back
            }
            Some(Some((colon as usize, port as u16)))
        }
        Some(false) => Some(None),
        None => None,
    }
}

bool_validator!(
    /// Proved md5 password content (model.rs valid_md5_password).
    valid_md5_password,
    omnid_valid_md5_password
);

bool_validator!(
    /// Proved secret file-name grammar (model.rs valid_secret_name).
    valid_secret_name,
    omnid_valid_secret_name
);

bool_validator!(
    /// Proved secret reference path (model.rs valid_secret_path —
    /// the v1.0.2 traversal fence).
    valid_secret_path,
    omnid_valid_secret_path
);

bool_validator!(
    /// Proved WireGuard clone-name grammar (valid_wg_iface_name).
    valid_wg_iface_name,
    omnid_valid_wg_iface_name
);

bool_validator!(
    /// Proved pf table address charset (audit M7).
    valid_pf_table_entry,
    omnid_valid_pf_table_entry
);

bool_validator!(
    /// Proved management-net charset (audit M7).
    valid_pf_net,
    omnid_valid_pf_net
);
