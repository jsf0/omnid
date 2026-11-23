//! Event logging — the 3am contract.
//!
//! The persona: a tired network engineer is paged and needs to know,
//! in under a minute, what omnid did, whether it worked, and whether
//! anything needs human hands — without reading source or guessing.
//! Every event therefore has:
//!
//! 1. A STABLE TOKEN (`ev`) — greppable across syslog and the event
//!    log: `grep APPLY_FAIL /var/log/daemon` always works.
//! 2. A one-line human message with the NEXT ACTION when human action
//!    is possible ("auto-reverted; no action needed" vs "manual
//!    console intervention may be required").
//! 3. Structured data (JSON) with correlation ids: commit seq, state
//!    hash, drifted artifact names, durations.
//!
//! Severity discipline — syslog traffic the operator can filter on:
//!   crit  = the box needs a human NOW (revert ladder exhausted)
//!   err   = an operation failed but the safety net held
//!   warn  = something changed that omnid did not ask for (drift)
//!   note  = the system state changed (commit applied, rollback done)
//!   info  = routine operational facts (watcher armed, confirm acked)
//!   debug = per-stage detail (unused by default)
//!
//! Routing: every business event is emitted from the unprivileged
//! child (all state decisions happen there) and lands in BOTH
//! /var/log/daemon (via syslog, short token line) and the append-only
//! JSONL event log /var/omnid/log/events.jsonl (queried by
//! `omnid log`). The pledged parent/supervisor cannot write
//! /var/omnid (veil "r") — its lifecycle lines go to syslog only,
//! which is where a dead/crash-looping daemon is diagnosed anyway
//! (`omnid status` failing is the first clue).
//!
//! SECRET HYGIINE: event data is secret-free BY CONSTRUCTION —
//! artifact contents are represented by short sha256 prefixes, never
//! diffed or dumped (managed artifacts carry PSK/MD5 literals). The
//! integration suite asserts the known test PSK never appears in the
//! event log.

use crate::sys;
use serde_json::{json, Value};
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};

pub const EVENT_LOG: &str = "/var/omnid/log/events.jsonl";
/// Rotate at 1 MiB, keep 5 generations (events are rare; 5 MiB of
/// history spans months of ordinary churn).
const MAX_BYTES: u64 = 1024 * 1024;
const KEEP: u32 = 5;

/// Severity, ordered debug..crit (rank grows with urgency so a
/// minimum-severity filter is a single >= comparison).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Sev {
    Debug,
    Info,
    Note,
    Warn,
    Err,
    Crit,
}

impl Sev {
    pub fn as_str(self) -> &'static str {
        match self {
            Sev::Debug => "debug",
            Sev::Info => "info",
            Sev::Note => "note",
            Sev::Warn => "warn",
            Sev::Err => "err",
            Sev::Crit => "crit",
        }
    }
    /// syslog(3) priority for LOG_DAEMON.
    pub fn syslog_level(self) -> i32 {
        match self {
            Sev::Debug => 7,
            Sev::Info => 6,
            Sev::Note => 5,
            Sev::Warn => 4,
            Sev::Err => 3,
            Sev::Crit => 2,
        }
    }
    pub fn from_name(s: &str) -> Option<Sev> {
        Some(match s {
            "debug" => Sev::Debug,
            "info" => Sev::Info,
            "note" => Sev::Note,
            "warn" => Sev::Warn,
            "err" => Sev::Err,
            "crit" => Sev::Crit,
            _ => return None,
        })
    }
}

/// Emit one event: JSONL line + tokened syslog line.
///
/// `msg` must be a complete one-line human sentence (it is what the
/// tired operator reads). `data` carries structured fields; keep them
/// small and secret-free.
pub fn emit(sev: Sev, ev: &str, msg: &str, data: Value) {
    let line = json!({
        "ts": rfc3339_now(),
        "sev": sev.as_str(),
        "ev": ev,
        "msg": msg,
        "data": data,
    });
    let path = std::env::var("OMNID_EVENT_LOG").unwrap_or_else(|_| EVENT_LOG.to_string());
    if let Err(e) = append_rotated(&path, &line.to_string(), MAX_BYTES, KEEP) {
        // Best effort: an unwritable event log must NEVER fail a
        // commit or a drift repair. Complain once per process.
        static ONCE: AtomicBool = AtomicBool::new(false);
        if !ONCE.swap(true, Ordering::Relaxed) {
            sys::syslog(4, &format!("event log append failed (further failures silent): {}", e));
        }
    }
    // The syslog line mirrors the JSONL fields so the two streams can
    // be correlated by token + message.
    let mut s = format!("EV={} {}", ev, msg);
    if let Some(extra) = compact_data(&line["data"]) {
        s.push(' ');
        s.push_str(&extra);
    }
    sys::syslog(sev.syslog_level(), &s);
}

/// Append one line, rotating when the file exceeds `max` bytes.
fn append_rotated(path: &str, line: &str, max: u64, keep: u32) -> Result<(), String> {
    if let Some(dir) = std::path::Path::new(path).parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("mkdir {}: {}", dir.display(), e))?;
    }
    if let Ok(md) = std::fs::metadata(path) {
        if md.len() >= max {
            // events.jsonl.(N-1) -> .N ... events.jsonl -> .1
            let mut i = keep - 1;
            loop {
                let from = format!("{}.{}", path, i);
                let to = format!("{}.{}", path, i + 1);
                let _ = std::fs::rename(&from, &to);
                if i == 1 {
                    break;
                }
                i -= 1;
            }
            let _ = std::fs::rename(path, format!("{}.1", path));
        }
    }
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("open {}: {}", path, e))?;
    f.write_all(line.as_bytes())
        .and_then(|_| f.write_all(b"\n"))
        .map_err(|e| format!("append {}: {}", path, e))
}

/// Render `{"k": v, ...}` as `k=v` pairs for the syslog mirror line.
fn compact_data(data: &Value) -> Option<String> {
    let obj = data.as_object()?;
    let mut parts = Vec::new();
    for (k, v) in obj {
        let vs = match v {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        if vs.is_empty() || vs == "null" {
            continue;
        }
        // Values with spaces would break the k=v reading; quote them.
        if vs.contains(' ') {
            parts.push(format!("{}=\"{}\"", k, vs));
        } else {
            parts.push(format!("{}={}", k, vs));
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" "))
    }
}

/// Read the last `n` events, newest last, optionally filtered to
/// `min_sev` and up. Returns raw JSONL lines (`raw=true`) or
/// rendered one-line summaries (`raw=false`).
pub fn tail(n: usize, min_sev: Option<Sev>, raw: bool) -> Result<Vec<String>, String> {
    let path = std::env::var("OMNID_EVENT_LOG").unwrap_or_else(|_| EVENT_LOG.to_string());
    let text = match crate::sys::read_regfile(&path) {
        Ok(Some(t)) => t,
        // v1.0.2: absent or non-regular (planted FIFO) event log
        // reads as EMPTY — `omnid log` returns nothing instead of
        // wedging the caller's handler thread.
        _ => return Ok(Vec::new()),
    };
    let min = min_sev.unwrap_or(Sev::Debug);
    let mut out = Vec::new();
    for line in text.lines().rev() {
        if line.trim().is_empty() {
            continue;
        }
        let v: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(_) => continue, // torn tail line; skip, never fail the op
        };
        let sev = Sev::from_name(v.get("sev").and_then(|s| s.as_str()).unwrap_or("debug"))
            .unwrap_or(Sev::Debug);
        if sev < min {
            continue;
        }
        if raw {
            out.push(line.to_string());
        } else {
            out.push(render(&v));
        }
        if out.len() >= n {
            break;
        }
    }
    out.reverse();
    Ok(out)
}

/// One rendered line: `ts sev EV msg [k=v ...]` — everything a paged
/// operator needs on one row.
fn render(v: &Value) -> String {
    let ts = v.get("ts").and_then(|t| t.as_str()).unwrap_or("?");
    let sev = v.get("sev").and_then(|s| s.as_str()).unwrap_or("?");
    let ev = v.get("ev").and_then(|e| e.as_str()).unwrap_or("?");
    let msg = v.get("msg").and_then(|m| m.as_str()).unwrap_or("");
    let mut s = format!("{} {:<5} {} {}", ts, sev, ev, msg);
    if let Some(extra) = compact_data(v.get("data").unwrap_or(&Value::Null)) {
        s.push(' ');
        s.push_str(&extra);
    }
    s
}

/// RFC3339 UTC, second precision — hand-rolled (no chrono dep).
pub fn rfc3339_now() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    rfc3339(secs)
}

/// epoch seconds -> "YYYY-MM-DDTHH:MM:SSZ" (proleptic Gregorian,
/// Howard Hinnant's civil_from_days).
pub fn rfc3339(secs: u64) -> String {
    let days = (secs / 86400) as i64;
    let rem = secs % 86400;
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        y,
        m,
        d,
        rem / 3600,
        (rem / 60) % 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_known_values() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        // 2026-11-10T03:24:50Z (the v0.12.0 commit time)
        assert_eq!(rfc3339(1794281090), "2026-11-10T03:24:50Z");
        // leap-year day: 2024-02-29T12:00:00Z
        assert_eq!(rfc3339(1709208000), "2024-02-29T12:00:00Z");
        // year boundary: 2025-01-01T00:00:00Z
        assert_eq!(rfc3339(1735689600), "2025-01-01T00:00:00Z");
    }

    #[test]
    fn append_rotate_and_tail() {
        let dir = std::env::temp_dir().join(format!("omnid-evtest-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("events.jsonl");
        // tiny cap to force rotation
        for i in 0..40 {
            let line = json!({"ts": rfc3339(1700000000 + i), "sev": "note", "ev": "TEST", "msg": format!("m{}", i), "data": {}}).to_string();
            append_rotated(&path.to_string_lossy(), &line, 600, 3).unwrap();
        }
        // rotation happened: .1 exists, live file is under the cap
        assert!(dir.join("events.jsonl.1").exists());
        // rotation triggers when len >= cap BEFORE an append, so the
        // live file can hold at most cap + one line
        assert!(std::fs::metadata(&path).unwrap().len() < 600 + 160);
        // KEEP=3 was respected: .4 must not exist
        assert!(!dir.join("events.jsonl.4").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sev_order_and_filter() {
        assert!(Sev::Warn < Sev::Crit);
        assert_eq!(Sev::Err.syslog_level(), 3);
        let dir = std::env::temp_dir().join(format!("omnid-evtest2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("events.jsonl");
        for (sev, ev) in [
            (Sev::Info, "A"),
            (Sev::Warn, "B"),
            (Sev::Crit, "C"),
        ] {
            let line = json!({"ts": "t", "sev": sev.as_str(), "ev": ev, "msg": "m", "data": {"seq": 7, "note": ""}}).to_string();
            append_rotated(&path.to_string_lossy(), &line, 1 << 20, 3).unwrap();
        }
        std::env::set_var("OMNID_EVENT_LOG", &path);
        let all = tail(10, None, false).unwrap();
        assert_eq!(all.len(), 3);
        let warned = tail(10, Some(Sev::Warn), false).unwrap();
        assert_eq!(warned.len(), 2);
        assert!(warned[0].contains("note") == false);
        assert!(warned.iter().all(|l| !l.contains(" info ")));
        // rendered line carries the data pair (empty note dropped)
        assert!(warned.iter().any(|l| l.contains("seq=7")));
        std::env::remove_var("OMNID_EVENT_LOG");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
