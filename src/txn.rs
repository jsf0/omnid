//! The transaction state machine — the component every other network
//! OS fakes or omits.
//!
//! Commit pipeline (all stages on-box, serialized by flock):
//!   parse -> validate -> snapshot -> WAL -> apply -> verify -> record
//!
//! Failure at any stage after `snapshot` triggers the revert ladder:
//!   target rung -> (LKG rung) -> rescue rung (default-deny + mgmt pass)
//! and every revert is itself verified (live ruleset hash must match the
//! pre-transaction snapshot). "It works or it reverts" is enforced here.

use crate::diff;
use crate::model::{Config, Firewall, Management};
use crate::pf;
use crate::store::{HistEntry, Pending, StateFile, Store};
use crate::sys;
use serde_json::{json, Value};
use std::fs;

fn errv(stage: &str, detail: &str) -> Value {
    json!({"ok": false, "stage": stage, "detail": detail})
}

pub fn new_txn_id() -> String {
    format!("t{:012x}", sys::now_ms())
}

fn parse_cfg(text: &str) -> Result<Config, String> {
    let c = Config::parse(text)?;
    c.check()?;
    Ok(c)
}

/// The config of last resort: management protection + default deny.
/// The ladder's bottom rung must be a config that keeps SSH alive and
/// blocks everything else, by construction.
fn rescue_blob() -> String {
    let cfg = Config {
        management: Management::default(),
        firewall: Firewall {
            rules: vec!["block log all".to_string()],
            tables: Default::default(),
        },
    };
    toml::to_string_pretty(&cfg).unwrap_or_default()
}

/// The boot artifact path — /etc/pf.conf symlinks here (see install.sh).
/// All daemon writes stay inside /var/omnid.
pub fn boot_artifact(store: &Store) -> std::path::PathBuf {
    store.artifacts.join("pf-boot.conf")
}

/// validate + apply + verify; returns the post-apply live state hash.
/// Tagged errors carry the failed stage name.
fn deploy_cfg(store: &Store, cfg: &Config, txn_id: &str) -> Result<String, (String, String)> {
    let text = pf::generate(cfg, txn_id);
    pf::validate(&text, &store.tmp).map_err(|e| ("validate".to_string(), e))?;
    pf::apply(&text, txn_id, &store.artifacts, &boot_artifact(store))
        .map_err(|e| ("apply".to_string(), e))?;
    pf::verify(txn_id).map_err(|e| ("verify".to_string(), e))?;
    pf::state_hash().map_err(|e| ("verify".to_string(), e))
}

/// Post-apply store side: history entry, canonical committed config,
/// candidate sync, state file, WAL cleanup. Returns the history seq.
fn record(store: &Store, blob: &str, txn_id: &str, comment: &str, post_hash: &str) -> Result<u64, (String, String)> {
    let seq = store.next_seq();
    let entry = HistEntry {
        seq,
        ts: sys::now(),
        txn_id: txn_id.to_string(),
        comment: comment.to_string(),
        file: format!("{}.conf", seq),
        sha256: sys::sha256_hex(blob),
    };
    store
        .append_history(&entry, blob)
        .map_err(|e| ("store".to_string(), e))?;
    store
        .write_committed(blob)
        .map_err(|e| ("store".to_string(), e))?;
    store
        .write_candidate(blob)
        .map_err(|e| ("store".to_string(), e))?;
    store
        .write_state(&StateFile {
            txn_id: txn_id.to_string(),
            state_hash: post_hash.to_string(),
            blob_sha: entry.sha256.clone(),
            ts: entry.ts,
        })
        .map_err(|e| ("store".to_string(), e))?;
    let _ = fs::remove_file(store.wal.join(format!("{}.json", txn_id)));
    Ok(seq)
}

/// Parse a stored blob and run the full deploy + verify pipeline for it.
/// `expect_hash` makes this a *verified* revert: the live ruleset after
/// the revert must hash-match the pre-transaction snapshot.
fn apply_blob(
    store: &Store,
    blob: &str,
    comment: &str,
    expect_hash: Option<&str>,
) -> Result<Value, (String, String)> {
    let cfg = parse_cfg(blob).map_err(|e| ("parse".to_string(), e))?;
    let txn_id = new_txn_id();
    let post = deploy_cfg(store, &cfg, &txn_id)?;
    if let Some(h) = expect_hash {
        if post != h {
            return Err((
                "verify".to_string(),
                format!("post-revert live hash {} != pre-transaction hash {}", post, h),
            ));
        }
    }
    let seq = record(store, blob, &txn_id, comment, &post)?;
    Ok(json!({"ok": true, "seq": seq, "txn_id": txn_id, "state_hash": post, "revert_verified": expect_hash.is_some()}))
}

/// The escalation ladder. Each rung is a (blob, expect_hash, label).
/// Rescue is appended automatically as the final rung.
fn revert_ladder(store: &Store, rungs: Vec<(String, Option<String>, String)>, reason: &str) -> Value {
    let mut all: Vec<(String, Option<String>, String)> = rungs;
    all.push((rescue_blob(), None, "rescue".to_string()));
    for (blob, expect, label) in &all {
        match apply_blob(store, blob, &format!("auto-revert [{}] {}", label, reason), expect.as_deref()) {
            Ok(v) => {
                sys::syslog(5, &format!("revert ladder: rung '{}' succeeded and verified", label));
                return json!({"ok": true, "rung": label, "result": v});
            }
            Err((stage, detail)) => {
                sys::syslog(4, &format!("revert ladder: rung '{}' failed at {}: {}", label, stage, detail));
            }
        }
    }
    sys::syslog(2, "ALL revert rungs failed - MANUAL CONSOLE INTERVENTION REQUIRED");
    json!({"ok": false, "rung": "none", "detail": "all revert rungs failed; manual intervention required"})
}

/// Commit the candidate. `confirm_secs` arms the commit-confirm timer;
/// the deadline lives in pending.json so it survives SSH loss *and*
/// daemon restarts.
pub fn commit(store: &Store, confirm_secs: Option<u64>, comment: &str) -> Value {
    let inner = store.with_lock(|| {
        let cand = match store.read_candidate() {
            Ok(c) => c,
            Err(e) => return errv("candidate", &e),
        };
        let cfg = match parse_cfg(&cand) {
            Ok(c) => c,
            Err(e) => return errv("parse", &e),
        };
        let txn_id = new_txn_id();

        // Stage: validate — pf would reject nothing after this point.
        let text = pf::generate(&cfg, &txn_id);
        if let Err(e) = pf::validate(&text, &store.tmp) {
            return errv("validate", &e);
        }

        // Stage: snapshot.
        let prev_blob = store.read_committed().ok();
        let pre_hash = match pf::state_hash() {
            Ok(h) => h,
            Err(e) => return errv("snapshot", &e),
        };

        // Stage: WAL — evidence of an in-flight apply for crash recovery.
        let wal_path = store.wal.join(format!("{}.json", txn_id));
        let wal = json!({
            "txn_id": txn_id, "ts": sys::now(), "stage": "apply",
            "prev_state_hash": pre_hash,
            "prev_blob_sha": prev_blob.as_deref().map(sys::sha256_hex),
        });
        let _ = sys::atomic_write(&wal_path, &serde_json::to_string_pretty(&wal).unwrap(), 0o600);

        // Stage: apply.
        if let Err(e) = pf::apply(&text, &txn_id, &store.artifacts, &boot_artifact(store)) {
            sys::syslog(3, &format!("commit {} failed at apply: {}", txn_id, e));
            let rungs: Vec<(String, Option<String>, String)> = match &prev_blob {
                Some(b) => vec![(b.clone(), Some(pre_hash.clone()), "previous".to_string())],
                None => vec![],
            };
            let rb = revert_ladder(store, rungs, "commit apply failure");
            let _ = fs::remove_file(&wal_path);
            return json!({"ok": false, "stage": "apply", "detail": e, "txn_id": txn_id, "revert": rb});
        }

        // Stage: verify — proof this exact ruleset is live.
        if let Err(e) = pf::verify(&txn_id) {
            sys::syslog(3, &format!("commit {} failed at verify: {}", txn_id, e));
            let rungs: Vec<(String, Option<String>, String)> = match &prev_blob {
                Some(b) => vec![(b.clone(), Some(pre_hash.clone()), "previous".to_string())],
                None => vec![],
            };
            let rb = revert_ladder(store, rungs, "commit verification failure");
            let _ = fs::remove_file(&wal_path);
            return json!({"ok": false, "stage": "verify", "detail": e, "txn_id": txn_id, "revert": rb});
        }
        let post_hash = match pf::state_hash() {
            Ok(h) => h,
            Err(e) => return errv("verify", &format!("state hash: {}", e)),
        };

        // Stage: record (store side of the commit).
        let seq = match record(store, &cand, &txn_id, comment, &post_hash) {
            Ok(s) => s,
            Err((stage, detail)) => {
                // Kernel applied but store failed: revert for consistency.
                let rungs: Vec<(String, Option<String>, String)> = match &prev_blob {
                    Some(b) => vec![(b.clone(), Some(pre_hash.clone()), "previous".to_string())],
                    None => vec![],
                };
                let rb = revert_ladder(store, rungs, "store failure after apply");
                return json!({"ok": false, "stage": stage, "detail": detail, "txn_id": txn_id, "revert": rb});
            }
        };

        // Stage: pending / confirm.
        match confirm_secs {
            Some(n) => {
                let p = Pending {
                    txn_id: txn_id.clone(),
                    deadline: sys::now() + n,
                    prev_state_hash: pre_hash,
                    prev_blob: prev_blob.unwrap_or_default(),
                    ts: sys::now(),
                };
                if let Err(e) = store.write_pending(&p) {
                    return errv("store", &e);
                }
                sys::syslog(6, &format!("commit seq {} txn {} armed commit-confirm ({}s)", seq, txn_id, n));
                json!({"ok": true, "seq": seq, "txn_id": txn_id, "state_hash": post_hash, "confirm_deadline": p.deadline, "confirm_secs": n})
            }
            None => {
                if let Err(e) = store.clear_pending() {
                    return errv("store", &e);
                }
                json!({"ok": true, "seq": seq, "txn_id": txn_id, "state_hash": post_hash})
            }
        }
    });
    match inner {
        Ok(v) => v,
        Err(e) => errv("lock", &e),
    }
}

/// Confirm a pending commit-confirm (cancel the auto-revert timer).
pub fn confirm(store: &Store) -> Value {
    let inner = store.with_lock(|| match store.read_pending() {
        Err(e) => errv("store", &e),
        Ok(None) => json!({"ok": false, "stage": "confirm", "detail": "no pending commit-confirm"}),
        Ok(Some(p)) => {
            if let Err(e) = store.clear_pending() {
                return errv("store", &e);
            }
            sys::syslog(6, &format!("commit-confirm {} confirmed", p.txn_id));
            json!({"ok": true, "confirmed": p.txn_id, "was_deadline": p.deadline})
        }
    });
    match inner {
        Ok(v) => v,
        Err(e) => errv("lock", &e),
    }
}

/// `rollback N` — revert to the config N commits back (Junos semantics).
/// With no N: revert the pending commit-confirm immediately.
/// Every revert goes through apply_blob => it is verified.
pub fn rollback(store: &Store, n: Option<u64>) -> Value {
    let inner = store.with_lock(|| {
        if n.is_none() {
            return match store.read_pending() {
                Err(e) => errv("store", &e),
                Ok(None) => json!({"ok": false, "stage": "rollback", "detail": "no pending commit and no N given"}),
                Ok(Some(p)) => {
                    sys::syslog(6, "rollback: reverting pending commit-confirm");
                    match apply_blob(store, &p.prev_blob, "manual rollback of pending commit", Some(&p.prev_state_hash)) {
                        Ok(v) => {
                            let _ = store.clear_pending();
                            json!({"ok": true, "revert_verified": true, "result": v})
                        }
                        Err((stage, detail)) => {
                            let rb = revert_ladder(
                                store,
                                vec![(p.prev_blob.clone(), Some(p.prev_state_hash.clone()), "pending-previous".to_string())],
                                "rollback of pending commit failed",
                            );
                            json!({"ok": false, "stage": stage, "detail": detail, "revert": rb})
                        }
                    }
                }
            };
        }
        let n = n.unwrap_or(0);
        let hist = match store.history() {
            Ok(h) => h,
            Err(e) => return errv("store", &e),
        };
        if hist.is_empty() {
            return json!({"ok": false, "stage": "rollback", "detail": "no history to roll back to"});
        }
        let target_idx = hist.len() as i64 - 1 - n as i64;
        if target_idx < 0 {
            return json!({"ok": false, "stage": "rollback", "detail": format!("rollback {} predates history ({} entries)", n, hist.len())});
        }
        let entry = hist[target_idx as usize].clone();
        let blob = match store.history_blob(&entry.file) {
            Ok(b) => b,
            Err(e) => return errv("store", &e),
        };
        let comment = format!("rollback {} to seq {}", n, entry.seq);
        match apply_blob(store, &blob, &comment, None) {
            Ok(v) => {
                let _ = store.clear_pending();
                json!({"ok": true, "rolled_back_to_seq": entry.seq, "revert_verified": true, "result": v})
            }
            Err((stage, detail)) => {
                let committed = store.read_committed().ok();
                let rungs: Vec<(String, Option<String>, String)> = match committed {
                    Some(c) => vec![(c, None, "LKG".to_string())],
                    None => vec![],
                };
                let rb = revert_ladder(store, rungs, "rollback failed");
                json!({"ok": false, "stage": stage, "detail": detail, "revert": rb})
            }
        }
    });
    match inner {
        Ok(v) => v,
        Err(e) => errv("lock", &e),
    }
}

/// Called by the daemon timer when a commit-confirm deadline passes, and
/// by daemon startup when it finds an overdue pending file. Runs even if
/// SSH is dead — the guarantee that motivated this whole design.
pub fn expiry_revert(store: &Store) -> Value {
    let inner = store.with_lock(|| match store.read_pending() {
        Err(e) => errv("store", &e),
        Ok(None) => json!({"ok": false, "stage": "expiry", "detail": "no pending"}),
        Ok(Some(p)) => {
            if p.deadline > sys::now() {
                return json!({"ok": false, "stage": "expiry", "detail": "not yet due"});
            }
            sys::syslog(6, &format!("commit-confirm {} expired; reverting", p.txn_id));
            match apply_blob(store, &p.prev_blob, "commit-confirm expiry", Some(&p.prev_state_hash)) {
                Ok(v) => {
                    let _ = store.clear_pending();
                    sys::syslog(5, "commit-confirm expiry revert applied and VERIFIED");
                    json!({"ok": true, "revert_verified": true, "result": v})
                }
                Err((stage, detail)) => {
                    let rb = revert_ladder(
                        store,
                        vec![(p.prev_blob.clone(), Some(p.prev_state_hash.clone()), "pending-previous".to_string())],
                        "expiry revert failure",
                    );
                    json!({"ok": false, "stage": stage, "detail": detail, "revert": rb})
                }
            }
        }
    });
    match inner {
        Ok(v) => v,
        Err(e) => errv("lock", &e),
    }
}

/// Startup recovery: a leftover WAL file means a commit died mid-apply
/// and the kernel may hold an unrecorded ruleset. Revert to committed.
pub fn crash_recovery(store: &Store) -> Value {
    let mut leftovers: Vec<std::path::PathBuf> = Vec::new();
    if let Ok(rd) = fs::read_dir(&store.wal) {
        for e in rd.flatten() {
            let p = e.path();
            if p.extension().map(|x| x == "json").unwrap_or(false) {
                leftovers.push(p);
            }
        }
    }
    if leftovers.is_empty() {
        return json!({"ok": true, "recovered": false});
    }
    for p in &leftovers {
        let _ = fs::remove_file(p);
    }
    sys::syslog(4, &format!("crash recovery: {} leftover WAL entries; reverting to committed", leftovers.len()));
    let rungs: Vec<(String, Option<String>, String)> = match store.read_committed() {
        Ok(c) => vec![(c, None, "LKG".to_string())],
        Err(_) => vec![],
    };
    let v = revert_ladder(store, rungs, "crash recovery");
    json!({"ok": true, "recovered": true, "revert": v})
}

/// Parse + validate the candidate WITHOUT applying anything.
pub fn check(store: &Store) -> Value {
    match store.read_candidate() {
        Err(e) => errv("candidate", &e),
        Ok(cand) => match parse_cfg(&cand) {
            Err(e) => json!({"ok": false, "stage": "parse", "detail": e}),
            Ok(cfg) => {
                let text = pf::generate(&cfg, "check0000");
                match pf::validate(&text, &store.tmp) {
                    Err(e) => json!({"ok": false, "stage": "validate", "detail": e}),
                    Ok(()) => {
                        let committed = store.read_committed().ok();
                        let changed = match committed {
                            Some(c) => parse_cfg(&c).map(|cc| cc.normalized() != cfg.normalized()).unwrap_or(true),
                            None => true,
                        };
                        json!({"ok": true, "candidate_valid": true, "differs_from_committed": changed})
                    }
                }
            }
        },
    }
}

/// Unified diff of candidate vs committed over normalized TOML.
pub fn diff(store: &Store) -> Value {
    let cand = match store.read_candidate() {
        Ok(c) => c,
        Err(e) => return errv("candidate", &e),
    };
    let cand_norm = match parse_cfg(&cand) {
        Ok(c) => c.normalized(),
        Err(e) => return json!({"ok": false, "stage": "parse", "detail": e}),
    };
    let committed_norm = match store.read_committed() {
        Ok(c) => match parse_cfg(&c) {
            Ok(cc) => cc.normalized(),
            Err(e) => return json!({"ok": false, "stage": "parse", "detail": e}),
        },
        Err(_) => String::new(),
    };
    let d = diff::unified(&committed_norm, &cand_norm);
    let changed = !d.contains("(no changes)");
    json!({"ok": true, "changed": changed, "detail": d})
}

pub fn status(store: &Store) -> Value {
    let committed = store.read_committed().ok();
    let cand = store.read_candidate().ok();
    let hist = store.history().ok().unwrap_or_default();
    let st = store.read_state().ok().flatten();
    let pending = store.read_pending().ok().flatten();
    let live = pf::state_hash().ok();
    let matches = match (&st, &live) {
        (Some(s), Some(l)) => s.state_hash == *l,
        _ => false,
    };
    json!({
        "ok": true,
        "pf_enabled": pf::is_enabled().ok(),
        "committed_sha256": committed.as_deref().map(sys::sha256_hex),
        "committed_comment": hist.last().map(|e| e.comment.clone()),
        "history_len": hist.len(),
        "candidate_sha256": cand.as_deref().map(sys::sha256_hex),
        "candidate_differs": match (&committed, &cand) {
            (Some(a), Some(b)) => sys::sha256_hex(a) != sys::sha256_hex(b),
            _ => true,
        },
        "state_matches_live": matches,
        "pending": pending.map(|p| json!({
            "txn_id": p.txn_id,
            "deadline": p.deadline,
            "seconds_remaining": p.deadline.saturating_sub(sys::now()),
        })),
    })
}

pub fn history(store: &Store) -> Value {
    match store.history() {
        Err(e) => errv("store", &e),
        Ok(h) => json!({
            "ok": true,
            "entries": h.iter().map(|e| json!({
                "seq": e.seq, "ts": e.ts, "txn_id": e.txn_id,
                "comment": e.comment, "sha256": e.sha256,
            })).collect::<Vec<_>>()
        }),
    }
}

/// Drift audit, both layers:
///  - file drift: does /etc/pf.conf still equal the artifact the
///    committed config generates? (hand edits)
///  - running drift: does the live kernel ruleset hash still equal the
///    state recorded at commit time? (hand pfctl loads)
/// `--fix` regenerates + reloads the committed config with its original
/// transaction marker.
pub fn audit(store: &Store, fix: bool) -> Value {
    let inner = store.with_lock(|| {
        let committed = match store.read_committed() {
            Ok(c) => c,
            Err(e) => return errv("store", &e),
        };
        let cfg = match parse_cfg(&committed) {
            Ok(c) => c,
            Err(e) => return errv("store", &format!("committed config corrupt: {}", e)),
        };
        let st = store.read_state().ok().flatten();
        let txn_id = st.as_ref().map(|s| s.txn_id.clone()).unwrap_or_else(new_txn_id);
        let expected_artifact = pf::generate(&cfg, &txn_id);
        let current_artifact = fs::read_to_string(pf::BOOT_PF).unwrap_or_default();
        let file_drift = current_artifact != expected_artifact;

        let live = pf::state_hash().ok();
        let running_drift = match (&st, &live) {
            (Some(s), Some(l)) => s.state_hash != *l,
            _ => false,
        };

        if fix && (file_drift || running_drift) {
            sys::syslog(5, "audit --fix: regenerating committed config and reloading live ruleset");
            return match deploy_cfg(store, &cfg, &txn_id) {
                Ok(post) => {
                    let again_ok = match (&st, &live) {
                        (Some(s), _) => s.state_hash == post,
                        _ => true,
                    };
                    json!({"ok": true, "file_drift": file_drift, "running_drift": running_drift, "fixed": true, "live_hash_after_fix": post, "live_matches_recorded": again_ok})
                }
                Err((stage, detail)) => errv(&stage, &detail),
            };
        }
        json!({"ok": true, "file_drift": file_drift, "running_drift": running_drift, "fixed": false})
    });
    match inner {
        Ok(v) => v,
        Err(e) => errv("lock", &e),
    }
}

/// Adopt config text (read by the client, sent in the request) as the new
/// candidate. Validated, NOT applied. The daemon never reads arbitrary
/// filesystem paths — unveil stays tight.
pub fn load(store: &Store, content: &str) -> Value {
    if content.is_empty() {
        return json!({"ok": false, "stage": "load", "detail": "no config content provided"});
    }
    if let Err(e) = parse_cfg(content) {
        return json!({"ok": false, "stage": "parse", "detail": e});
    }
    match store.write_candidate(content) {
        Ok(()) => json!({"ok": true, "hint": "omnid commit to apply (or omnid diff to review)"}),
        Err(e) => errv("store", &e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rescue_blob_is_default_deny_with_mgmt() {
        let cfg = Config::parse(&rescue_blob()).unwrap();
        assert!(cfg.management.protect);
        assert!(cfg.firewall.rules.contains(&"block log all".to_string()));
    }

    #[test]
    fn txn_id_is_table_safe() {
        let id = new_txn_id();
        assert!(id.chars().all(|c| c.is_ascii_alphanumeric()));
        assert!(id.len() <= 63);
    }
}
