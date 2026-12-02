//! The transaction state machine — the component every other network
//! OS fakes or omits.
//!
//! v0.2: the pipeline is a unified multi-adapter deploy. Commit and
//! revert are THE SAME operation with different desired configs:
//!
//!   parse -> validate (all adapters) -> snapshot -> WAL -> apply
//!            (iface -> route -> pf) -> verify (all adapters)
//!            -> record -> [arm commit-confirm]
//!
//! Adapters are declarative diff-appliers: they compute the minimal
//! action set against live state, so rollback needs no imperative
//! inverse journal — it re-deploys the old config through the same
//! machinery. Failure at any stage after snapshot triggers the revert
//! ladder (target -> rescue), and every revert is itself verified.

use crate::adapters;
use crate::diff;
use crate::event::{self, Sev};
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

pub fn parse_cfg(text: &str) -> Result<Config, String> {
    let c = Config::parse(text)?;
    c.check()?;
    Ok(c)
}

/// The config of last resort: management protection + default deny,
/// no managed interfaces or routes. The ladder's bottom rung must keep
/// SSH alive and block everything else, by construction.
fn rescue_blob() -> String {
    let mut cfg = Config::empty();
    cfg.firewall = Firewall {
        rules: vec!["block log all".to_string()],
        tables: Default::default(),
    };
    cfg.management = Management::default();
    toml::to_string_pretty(&cfg).unwrap_or_default()
}

/// The boot artifact paths — /etc/pf.conf and /etc/dhcpd.conf symlink
/// here (see install.sh). All daemon writes stay inside /var/omnid.
pub fn boot_artifact(store: &Store) -> std::path::PathBuf {
    store.artifacts.join("pf-boot.conf")
}

pub fn dhcpd_boot_artifact(store: &Store) -> std::path::PathBuf {
    store.artifacts.join(adapters::dhcpd::ARTIFACT_NAME)
}

pub fn unbound_boot_artifact(store: &Store) -> std::path::PathBuf {
    store.artifacts.join(adapters::unbound::ARTIFACT_NAME)
}

pub fn sysctl_boot_artifact(store: &Store) -> std::path::PathBuf {
    store.artifacts.join(adapters::sysctl::ARTIFACT_NAME)
}

pub fn dhcpleased_artifact(store: &Store) -> std::path::PathBuf {
    store.artifacts.join(adapters::resolver::DHCPLEASED_ARTIFACT_NAME)
}

pub fn resolv_artifact(store: &Store) -> std::path::PathBuf {
    store.artifacts.join(adapters::resolver::RESOLV_ARTIFACT_NAME)
}

pub fn resolv_seed(store: &Store) -> std::path::PathBuf {
    store.artifacts.join(adapters::resolver::RESOLV_SEED_NAME)
}

pub fn store_paths(store: &Store) -> adapters::StorePaths {
    adapters::StorePaths {
        artifacts: store.artifacts.clone(),
        boot_artifact: boot_artifact(store),
        dhcpd_boot_artifact: dhcpd_boot_artifact(store),
        unbound_boot_artifact: unbound_boot_artifact(store),
        bgpd_boot_artifact: store.artifacts.join(adapters::bgpd::ARTIFACT_NAME),
        iked_boot_artifact: store.artifacts.join(adapters::iked::ARTIFACT_NAME),
        sysctl_boot_artifact: sysctl_boot_artifact(store),
        dhcpleased_artifact: dhcpleased_artifact(store),
        resolv_artifact: resolv_artifact(store),
        resolv_seed: resolv_seed(store),
        tmp: store.tmp.clone(),
    }
}

/// Post-deploy store side: history entry, canonical committed config,
/// candidate sync, state file (with the hashed universe, so later
/// comparisons reproduce it), WAL cleanup. Returns the history seq.
fn record(
    store: &Store,
    blob: &str,
    txn_id: &str,
    comment: &str,
    post_hash: &str,
    universe_ifaces: &[String],
    universe_prefixes: &[String],
    universe_wg: &[String],
) -> Result<u64, (String, String)> {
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
    // Publish the human-facing canonical mirror (the watcher keeps it
    // equal to the committed blob; hand edits are quarantined).
    store
        .publish(blob)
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
            universe_ifaces: universe_ifaces.to_vec(),
            universe_prefixes: universe_prefixes.to_vec(),
            universe_wg: universe_wg.to_vec(),
        })
        .map_err(|e| ("store".to_string(), e))?;
    let _ = fs::remove_file(store.wal.join(format!("{}.json", txn_id)));
    Ok(seq)
}

pub struct DeployOut {
    pub seq: u64,
    pub txn_id: String,
    pub pre_hash: String,
    pub post_hash: String,
}

/// The unified pipeline used by BOTH commits and reverts.
///
/// `old_blob` is the config the system most recently reflected. It
/// drives managed-subset removals: things the OLD config managed that
/// the DESIRED config does not are removed. For a commit that is the
/// committed config; for reverting a failed commit it is the candidate
/// (so candidate-added state is removed); for expiry it is the current
/// committed config.
///
/// `wal_required` (v0.10.2): the WAL is the crash-recovery contract —
/// a leftover WAL at startup means "a deploy died mid-apply, re-deploy
/// the committed config". A deploy that cannot WRITE its WAL must not
/// apply anything: if it did and then crashed, the kernel would hold
/// unrecorded state with no WAL to trigger recovery. So primary
/// deploys (commit, rollback, expiry) fail closed at a WAL write
/// error — safely, before anything is applied. Revert-ladder rungs are
/// the opposite: a revert to a known-committed config must NEVER be
/// blocked by a WAL failure (a blocked revert strands the half-applied
/// state it exists to undo), so they proceed with a syslog warning.
fn run_deploy(
    store: &Store,
    desired_blob: &str,
    old_blob: &str,
    comment: &str,
    expect_hash: Option<&str>,
    wal_required: bool,
) -> Result<DeployOut, (String, String)> {
    let cfg = parse_cfg(desired_blob).map_err(|e| ("parse".to_string(), e))?;
    let old = Config::parse(old_blob).unwrap_or_else(|_| Config::empty());

    // Stage: validate — every adapter accepts BEFORE anything is applied.
    adapters::validate(&cfg, &store.tmp).map_err(|e| ("validate".to_string(), e))?;

    // Stage: snapshot. The universe (managed set hashed) is the union
    // of desired+old — symmetric, so a commit's pre-hash and its
    // expiry-revert post-hash cover identical universes.
    let (universe_ifaces, universe_wg, universe_prefixes) = adapters::universe(&cfg, &old);
    let pre_hash =
        adapters::combined_hash_universe(&universe_ifaces, &universe_wg, &universe_prefixes, &store_paths(store))
            .map_err(|e| ("snapshot".to_string(), e))?;

    // Stage: WAL — evidence of an in-flight apply for crash recovery.
    // v0.10.2: a primary deploy ABORTS here (before apply) if the WAL
    // cannot be written; a revert-ladder rung logs and continues —
    // see the wal_required doc above.
    let txn_id = new_txn_id();
    let wal_path = store.wal.join(format!("{}.json", txn_id));
    let wal = json!({
        "txn_id": txn_id, "ts": sys::now(), "stage": "apply",
        "pre_state_hash": pre_hash,
        "old_blob_sha": sys::sha256_hex(old_blob),
    });
    match sys::atomic_write(&wal_path, &serde_json::to_string_pretty(&wal).unwrap(), 0o600) {
        Ok(()) => {}
        Err(e) => {
            if wal_required {
                return Err((
                    "wal".to_string(),
                    format!("cannot write WAL {}: {} (crash-recovery evidence is part of the deploy contract)", wal_path.display(), e),
                ));
            }
            event::emit(Sev::Warn, "WAL_WRITE_FAIL",
                &format!("revert rung: WAL write failed; continuing without crash-recovery evidence: {}", e),
                json!({"wal": wal_path.display().to_string()}));
        }
    }

    // Stage: apply — dependency order: interfaces -> wg -> routes
    // -> pf -> dhcpd.
    adapters::apply(&cfg, &old, &txn_id, &store_paths(store)).map_err(|e| {
        let _ = fs::remove_file(&wal_path);
        ("apply".to_string(), e)
    })?;

    // Stage: verify — live state must match desired, per adapter.
    adapters::verify(&cfg, &txn_id, &store_paths(store)).map_err(|e| {
        let _ = fs::remove_file(&wal_path);
        ("verify".to_string(), e)
    })?;
    let post_hash =
        adapters::combined_hash_universe(&universe_ifaces, &universe_wg, &universe_prefixes, &store_paths(store))
            .map_err(|e| ("verify".to_string(), e))?;

    // A revert only counts if the post-deploy state hash matches the
    // pre-transaction snapshot of the transaction being undone.
    if let Some(h) = expect_hash {
        if post_hash != h {
            return Err((
                "verify".to_string(),
                format!("post-deploy state hash {} != pre-transaction hash {}", post_hash, h),
            ));
        }
    }

    // Stage: record.
    let seq = record(
        store,
        desired_blob,
        &txn_id,
        comment,
        &post_hash,
        &universe_ifaces,
        &universe_prefixes,
        &universe_wg,
    )?;
    Ok(DeployOut {
        seq,
        txn_id,
        pre_hash,
        post_hash,
    })
}

/// The escalation ladder. Each rung is (desired_blob, old_blob,
/// expect_hash, label). Rescue is appended automatically as the final
/// rung — old_blob for rescue is the current committed config so all
/// managed state is unmanaged.
fn revert_ladder(store: &Store, rungs: Vec<(String, String, Option<String>, String)>, reason: &str) -> Value {
    let mut all = rungs;
    let committed = store.read_committed().unwrap_or_default();
    all.push((rescue_blob(), committed, None, "rescue".to_string()));
    for (desired, old, expect, label) in &all {
        match run_deploy(
            store,
            desired,
            old,
            &format!("auto-revert [{}] {}", label, reason),
            expect.as_deref(),
            false, // revert rungs never block on a WAL write failure
        ) {
            Ok(out) => {
                event::emit(Sev::Note, "REVERT_OK",
                    &format!("revert rung '{}' deployed and verified", label),
                    json!({"rung": label, "seq": out.seq, "txn_id": out.txn_id, "state_hash": out.post_hash}));
                return json!({"ok": true, "rung": label, "seq": out.seq, "txn_id": out.txn_id, "state_hash": out.post_hash});
            }
            Err((stage, detail)) => {
                event::emit(Sev::Warn, "REVERT_RUNG_FAIL",
                    &format!("revert rung '{}' failed at {}: {}", label, stage, detail),
                    json!({"rung": label, "stage": stage, "detail": detail}));
            }
        }
    }
    event::emit(Sev::Crit, "REVERT_FAILED_ALL",
        "ALL revert rungs failed - MANUAL CONSOLE INTERVENTION MAY BE REQUIRED",
        json!({"reason": reason}));
    json!({"ok": false, "rung": "none", "detail": "all revert rungs failed; manual intervention required"})
}

/// Commit the candidate. `confirm_secs` arms the commit-confirm timer;
/// the deadline lives in pending.json so it survives SSH loss *and*
/// daemon restarts.
pub fn commit(store: &Store, confirm_secs: Option<u64>, comment: &str) -> Value {
    let t0 = std::time::Instant::now();
    let inner = store.with_lock(|| {
        let cand = match store.read_candidate() {
            Ok(c) => c,
            Err(e) => return errv("candidate", &e),
        };
        let old = store.read_committed().unwrap_or_default();

        match run_deploy(store, &cand, &old, comment, None, true) {
            Err((stage, detail)) => {
                let short: String = detail.chars().take(200).collect();
                event::emit(Sev::Err, "APPLY_FAIL",
                    &format!("commit failed at stage {}; auto-revert engaged: {}", stage, short),
                    json!({"stage": stage, "detail": detail}));
                // Revert through the same pipeline. old_blob for the
                // revert is the CANDIDATE: anything it half-applied is
                // candidate-managed and must be removed.
                let rungs = if old.is_empty() {
                    vec![]
                } else {
                    vec![(old.clone(), cand.clone(), None, "previous".to_string())]
                };
                let rb = revert_ladder(store, rungs, "commit failure");
                if rb.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
                    event::emit(Sev::Note, "AUTO_REVERTED",
                        "auto-revert succeeded; box is at the previous committed state; no action needed",
                        json!({"rung": rb.get("rung").cloned().unwrap_or(json!("?")),
                               "seq": rb.get("seq").cloned().unwrap_or(json!(0))}));
                } else {
                    event::emit(Sev::Crit, "AUTO_REVERT_FAILED",
                        "auto-revert failed - MANUAL CONSOLE INTERVENTION MAY BE REQUIRED",
                        json!({}));
                }
                json!({"ok": false, "stage": stage, "detail": detail, "revert": rb})
            }
            Ok(out) => {
                event::emit(Sev::Note, "COMMIT_OK",
                    &format!("commit seq {} applied and verified in {:.1}s", out.seq, t0.elapsed().as_secs_f64()),
                    json!({"seq": out.seq, "txn_id": out.txn_id, "state_hash": out.post_hash,
                           "duration_s": (t0.elapsed().as_secs_f64() * 10.0).round() / 10.0}));
                match confirm_secs {
                Some(n) => {
                    let p = Pending {
                        txn_id: out.txn_id.clone(),
                        deadline: sys::now() + n,
                        prev_state_hash: out.pre_hash.clone(),
                        prev_blob: old,
                        ts: sys::now(),
                    };
                    if let Err(e) = store.write_pending(&p) {
                        return errv("store", &e);
                    }
                    event::emit(Sev::Info, "CONFIRM_ARMED",
                        &format!("commit-confirm armed: run 'omnid confirm' within {} s or it auto-reverts", n),
                        json!({"seq": out.seq, "txn_id": out.txn_id, "confirm_secs": n, "deadline": p.deadline}));
                    json!({"ok": true, "seq": out.seq, "txn_id": out.txn_id, "state_hash": out.post_hash, "confirm_deadline": p.deadline, "confirm_secs": n})
                }
                None => {
                    if let Err(e) = store.clear_pending() {
                        return errv("store", &e);
                    }
                    json!({"ok": true, "seq": out.seq, "txn_id": out.txn_id, "state_hash": out.post_hash})
                }
                }
            },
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
            event::emit(Sev::Info, "CONFIRM_ACK",
                &format!("commit-confirm {} confirmed; timer disarmed", p.txn_id),
                json!({"txn_id": p.txn_id}));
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
pub fn rollback(store: &Store, n: Option<u64>) -> Value {
    let inner = store.with_lock(|| {
        if n.is_none() {
            return match store.read_pending() {
                Err(e) => errv("store", &e),
                Ok(None) => json!({"ok": false, "stage": "rollback", "detail": "no pending commit and no N given"}),
                Ok(Some(p)) => {
                    event::emit(Sev::Info, "ROLLBACK_PENDING",
                        "rollback: reverting the pending commit-confirm now",
                        json!({"txn_id": p.txn_id}));
                    let cur_committed = store.read_committed().unwrap_or_default();
                    match run_deploy(store, &p.prev_blob, &cur_committed, "manual rollback of pending commit", Some(&p.prev_state_hash), true) {
                        Ok(out) => {
                            let _ = store.clear_pending();
                            event::emit(Sev::Note, "ROLLBACK_OK",
                                "rollback of the pending commit applied and verified",
                                json!({"seq": out.seq, "state_hash": out.post_hash}));
                            json!({"ok": true, "revert_verified": true, "seq": out.seq, "txn_id": out.txn_id, "state_hash": out.post_hash})
                        }
                        Err((stage, detail)) => {
                            event::emit(Sev::Err, "ROLLBACK_FAIL",
                                &format!("rollback of pending commit failed at stage {}", stage),
                                json!({"stage": stage, "detail": detail}));
                            let rb = revert_ladder(
                                store,
                                vec![(p.prev_blob.clone(), cur_committed, Some(p.prev_state_hash.clone()), "pending-previous".to_string())],
                                "rollback of pending commit failed",
                            );
                            // v1.0.2: terminal — clear the pending (same
                            // re-fire class as the expiry ladder).
                            let _ = store.clear_pending();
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
        // v1.0.1 (pentest finding): compare in u64 BEFORE any i64
        // cast. The old `hist.len() as i64 - 1 - n as i64` wrapped
        // for n >= 2^63, producing a POSITIVE out-of-bounds index
        // that sailed past the `< 0` guard and panicked the handler
        // thread (live-proven: rollback n=u64::MAX).
        //
        // v2.0: under feature `spark-core` the same invariant is a
        // PROVED Gold contract (Omnid.History.Rollback_Index: Some(i)
        // implies i = len-1-n and i < len, for every (len, n); the
        // wrap is unrepresentable). The Rust arithmetic below stays
        // as the reference/oracle for the default build.
        #[cfg(feature = "spark-core")]
        let target_idx = match crate::spark_glue::rollback_target_index(hist.len(), n) {
            Some(i) => i,
            None => {
                return json!({"ok": false, "stage": "rollback", "detail": format!("rollback {} predates history ({} entries)", n, hist.len())});
            }
        };
        #[cfg(not(feature = "spark-core"))]
        let target_idx: usize = {
            if n >= hist.len() as u64 {
                return json!({"ok": false, "stage": "rollback", "detail": format!("rollback {} predates history ({} entries)", n, hist.len())});
            }
            hist.len() - 1 - n as usize
        };
        let entry = hist[target_idx].clone();
        let blob = match store.history_blob(&entry.file) {
            Ok(b) => b,
            Err(e) => return errv("store", &e),
        };
        let cur_committed = store.read_committed().unwrap_or_default();
        let comment = format!("rollback {} to seq {}", n, entry.seq);
        match run_deploy(store, &blob, &cur_committed, &comment, None, true) {
            Ok(out) => {
                let _ = store.clear_pending();
                event::emit(Sev::Note, "ROLLBACK_OK",
                    &format!("rollback {} applied; box is at seq {}", n, entry.seq),
                    json!({"seq": out.seq, "rolled_back_to_seq": entry.seq, "state_hash": out.post_hash}));
                json!({"ok": true, "rolled_back_to_seq": entry.seq, "revert_verified": true, "seq": out.seq, "txn_id": out.txn_id, "state_hash": out.post_hash})
            }
            Err((stage, detail)) => {
                event::emit(Sev::Err, "ROLLBACK_FAIL",
                    &format!("rollback {} failed at stage {}", n, stage),
                    json!({"stage": stage, "detail": detail}));
                let rb = revert_ladder(
                    store,
                    vec![(cur_committed.clone(), cur_committed, None, "LKG".to_string())],
                    "rollback failed",
                );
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
            event::emit(Sev::Warn, "CONFIRM_EXPIRED",
                &format!("commit-confirm {} expired without 'omnid confirm'; reverting to the pre-commit state", p.txn_id),
                json!({"txn_id": p.txn_id}));
            // old_blob = current committed (what the unconfirmed commit
            // made true): everything it manages and prev doesn't is removed.
            let cur_committed = store.read_committed().unwrap_or_default();
            match run_deploy(store, &p.prev_blob, &cur_committed, "commit-confirm expiry", Some(&p.prev_state_hash), true) {
                Ok(out) => {
                    let _ = store.clear_pending();
                    event::emit(Sev::Note, "EXPIRY_REVERT_OK",
                        "expiry revert applied and verified; box is at the pre-commit state",
                        json!({"seq": out.seq, "state_hash": out.post_hash}));
                    json!({"ok": true, "revert_verified": true, "seq": out.seq, "txn_id": out.txn_id, "state_hash": out.post_hash})
                }
                Err((stage, detail)) => {
                    event::emit(Sev::Err, "EXPIRY_REVERT_FAILED",
                        &format!("expiry revert failed at stage {}", stage),
                        json!({"stage": stage, "detail": detail}));
                    let rb = revert_ladder(
                        store,
                        vec![(p.prev_blob.clone(), cur_committed, Some(p.prev_state_hash.clone()), "pending-previous".to_string())],
                        "expiry revert failure",
                    );
                    // v1.0.2 (pentest finding): the ladder is TERMINAL —
                    // this pending will never deploy. Leaving it armed
                    // re-fires the expiry (and its rescue deploys) at
                    // every timer tick forever (live-proven with a
                    // hostile pending: rescue-vs-committed tug-of-war).
                    // Clear it; the box sits at the best verified rung
                    // and the watcher converges to committed.
                    let _ = store.clear_pending();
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
/// and the kernel may hold unrecorded state. Re-deploy committed.
pub fn crash_recovery(store: &Store) -> Value {
    let mut leftovers: Vec<std::path::PathBuf> = Vec::new();
    if let Ok(rd) = fs::read_dir(&store.wal) {
        for e in rd.flatten() {
            let p = e.path();
            // v0.13.3: only REGULAR FILES count as crash evidence — a
            // planted *.json DIRECTORY was never removable by the
            // recovery sweep and triggered a full LKG re-deploy at
            // EVERY daemon start (pentest-proven noisy false
            // recovery).
            if p.extension().map(|x| x == "json").unwrap_or(false)
                && p.is_file()
            {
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
    event::emit(Sev::Warn, "CRASH_RECOVERY",
        &format!("startup crash recovery: {} leftover WAL entries - re-deploying the committed config", leftovers.len()),
        json!({"wal_entries": leftovers.len()}));
    // A child that died mid-apply may have left wg(8) key/PSK handoff
    // files in tmp — they are 0600 but must not outlive the deploy.
    adapters::wg::sweep_secrets(&store.tmp);
    let committed = store.read_committed().unwrap_or_default();
    let v = revert_ladder(
        store,
        vec![(committed.clone(), committed, None, "LKG".to_string())],
        "crash recovery",
    );
    json!({"ok": true, "recovered": true, "revert": v})
}

/// Parse + validate the candidate against all adapters WITHOUT applying.
pub fn check(store: &Store) -> Value {
    match store.read_candidate() {
        Err(e) => errv("candidate", &e),
        Ok(cand) => match parse_cfg(&cand) {
            Err(e) => json!({"ok": false, "stage": "parse", "detail": e}),
            Ok(cfg) => match adapters::validate(&cfg, &store.tmp) {
                Err(e) => json!({"ok": false, "stage": "validate", "detail": e}),
                Ok(()) => {
                    let committed = store.read_committed().ok();
                    let changed = match committed {
                        Some(c) => parse_cfg(&c).map(|cc| cc.normalized() != cfg.normalized()).unwrap_or(true),
                        None => true,
                    };
                    json!({"ok": true, "candidate_valid": true, "differs_from_committed": changed})
                }
            },
        },
    }
}

/// Redact EMBEDDED secret values from a config diff (audit v0.9.1
/// I-2): `private_key`, `preshared_key` and `wpakey` lines get their
/// value replaced with `<redacted>`. The `_file` reference forms are
/// NOT redacted (they are paths, not secrets). The `changed` flag is
/// computed by the caller BEFORE redaction, so a key rotation still
/// shows as a change — the value just never reaches the terminal.
pub fn redact_secrets(text: &str) -> String {
    #[cfg(feature = "spark-core")]
    {
        // Proved path (v2.0 / L3): fall through to the audited Rust
        // implementation on any boundary error — the proven core only
        // widens guarantees, never narrows them.
        if let Some(out) = crate::spark_glue::redact(text) {
            return out;
        }
    }
    redact_secrets_rust(text)
}

/// v1.x reference implementation, retained VERBATIM: the default
/// implementation and the live oracle for the spark-core differential
/// (see the feature-gated tests below and spark-core/README.md).
fn redact_secrets_rust(text: &str) -> String {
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

/// Unified diff of candidate vs committed over normalized TOML,
/// with embedded secret values redacted.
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
    // Redact AFTER computing `changed` so the value never reaches any
    // terminal or log, while rotations still surface as changes.
    let d = redact_secrets(&d);
    json!({"ok": true, "changed": changed, "detail": d})
}

pub fn status(store: &Store) -> Value {
    let committed = store.read_committed().ok();
    let cand = store.read_candidate().ok();
    let hist = store.history().ok().unwrap_or_default();
    let st = store.read_state().ok().flatten();
    let pending = store.read_pending().ok().flatten();
    let sp = store_paths(store);
    // Compare against the recorded universe so the hash matches exactly.
    let matches = match &st {
        Some(s) => adapters::combined_hash_universe(
            &s.universe_ifaces,
            &s.universe_wg,
            &s.universe_prefixes,
            &sp,
        )
        .map(|h| h == s.state_hash)
        .unwrap_or(false),
        None => false,
    };
    let drift = committed
        .as_deref()
        .and_then(|c| parse_cfg(c).ok())
        .map(|cfg| {
            let old = parse_cfg(&committed.clone().unwrap_or_default()).unwrap_or_else(|_| Config::empty());
            let d = adapters::drift_report(&cfg, &old, &sp);
            let arr_nonempty = |k: &str| d.get(k).and_then(|v| v.as_array()).map(|a| !a.is_empty()).unwrap_or(false);
            (
                arr_nonempty("interfaces"),
                arr_nonempty("wireguard"),
                arr_nonempty("routes"),
                arr_nonempty("sysctl"),
                arr_nonempty("dhcpd"),
                arr_nonempty("unbound"),
                arr_nonempty("bgpd"),
                arr_nonempty("iked"),
                arr_nonempty("resolver"),
            )
        });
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
        "iface_drift": drift.as_ref().map(|(i, _, _, _, _, _, _, _, _)| *i).unwrap_or(false),
        "wg_drift": drift.as_ref().map(|(_, w, _, _, _, _, _, _, _)| *w).unwrap_or(false),
        "route_drift": drift.as_ref().map(|(_, _, r, _, _, _, _, _, _)| *r).unwrap_or(false),
        "sysctl_drift": drift.as_ref().map(|(_, _, _, s, _, _, _, _, _)| *s).unwrap_or(false),
        "dhcpd_drift": drift.as_ref().map(|(_, _, _, _, d, _, _, _, _)| *d).unwrap_or(false),
        "unbound_drift": drift.as_ref().map(|(_, _, _, _, _, u, _, _, _)| *u).unwrap_or(false),
        "bgpd_drift": drift.as_ref().map(|(_, _, _, _, _, _, b, _, _)| *b).unwrap_or(false),
        "iked_drift": drift.as_ref().map(|(_, _, _, _, _, _, _, k, _)| *k).unwrap_or(false),
        "resolver_drift": drift.as_ref().map(|(_, _, _, _, _, _, _, _, r)| *r).unwrap_or(false),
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

/// Drift audit, every layer:
///  - pf file drift (artifact vs regeneration) and running drift
///    (live ruleset hash vs commit-time hash)
///  - interface drift (desired vs parsed live state)
///  - wireguard drift (key/port/peer set vs parsed live state)
///  - route drift (desired gateways vs route gets)
///  - dhcpd drift (service state + artifact vs config)
///  - unbound drift (service state + artifact vs config)
/// `--fix` re-deploys the committed config (diff-apply = no-op where
/// state is already correct).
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
        let old = parse_cfg(&committed).unwrap_or_else(|_| Config::empty());
        let st = store.read_state().ok().flatten();
        let txn_id = st.as_ref().map(|s| s.txn_id.clone()).unwrap_or_else(new_txn_id);
        let sp = store_paths(store);
        let expected_artifact = pf::generate(&cfg, &txn_id);
        // Read the boot artifact directly: the unprivileged child cannot
        // read /etc (the artifact is what /etc/pf.conf symlinks to).
        let current_artifact = crate::sys::read_file_or_default(boot_artifact(store));
        let file_drift = current_artifact != expected_artifact;

        let live = store.read_state().ok().flatten().and_then(|s| {
            adapters::combined_hash_universe(&s.universe_ifaces, &s.universe_wg, &s.universe_prefixes, &sp)
                .ok()
                .map(|h| (s.state_hash, h))
        });
        let running_drift = match live {
            Some((recorded, current)) => recorded != current,
            None => false,
        };
        let adapter_drift = adapters::drift_report(&cfg, &old, &sp);
        let drift_flag = |k: &str| {
            adapter_drift
                .get(k)
                .and_then(|v| v.as_array())
                .map(|a| !a.is_empty())
                .unwrap_or(false)
        };
        let iface_drift = drift_flag("interfaces");
        let wg_drift = drift_flag("wireguard");
        let route_drift = drift_flag("routes");
        let sysctl_drift = drift_flag("sysctl");
        let dhcpd_drift = drift_flag("dhcpd");
        let unbound_drift = drift_flag("unbound");
        let bgpd_drift = drift_flag("bgpd");
        let iked_drift = drift_flag("iked");
        let resolver_drift = drift_flag("resolver");

        let any_drift = file_drift
            || running_drift
            || iface_drift
            || wg_drift
            || route_drift
            || sysctl_drift
            || dhcpd_drift
            || unbound_drift
            || bgpd_drift
            || iked_drift
            || resolver_drift;
        if fix && any_drift {
            event::emit(Sev::Warn, "AUDIT_FIX",
                "audit --fix: live state drifted from committed; re-deploying the committed config",
                json!({"file_drift": file_drift, "running_drift": running_drift, "iface_drift": iface_drift,
                       "wg_drift": wg_drift, "route_drift": route_drift, "sysctl_drift": sysctl_drift,
                       "dhcpd_drift": dhcpd_drift, "unbound_drift": unbound_drift, "bgpd_drift": bgpd_drift,
                       "iked_drift": iked_drift, "resolver_drift": resolver_drift}));
            return match repair_locked(store) {
                Ok(v) => json!({"ok": true, "file_drift": file_drift, "running_drift": running_drift,
                                "iface_drift": iface_drift, "wg_drift": wg_drift,
                                "route_drift": route_drift, "sysctl_drift": sysctl_drift,
                                "dhcpd_drift": dhcpd_drift, "unbound_drift": unbound_drift,
                                "bgpd_drift": bgpd_drift,
               "iked_drift": iked_drift,
                                "resolver_drift": resolver_drift,
                                "adapters": adapter_drift, "fixed": v}),
                Err(e) => {
                    event::emit(Sev::Err, "AUDIT_FIX_FAILED",
                        &format!("audit --fix re-deploy failed: {}", e),
                        json!({"detail": e}));
                    errv("repair", &e)
                }
            };
        }
        json!({"ok": true, "file_drift": file_drift, "running_drift": running_drift,
               "iface_drift": iface_drift, "wg_drift": wg_drift,
               "route_drift": route_drift, "sysctl_drift": sysctl_drift,
               "dhcpd_drift": dhcpd_drift, "unbound_drift": unbound_drift,
               "bgpd_drift": bgpd_drift,
               "resolver_drift": resolver_drift,
               "adapters": adapter_drift, "fixed": false})
    });
    match inner {
        Ok(v) => v,
        Err(e) => errv("lock", &e),
    }
}

/// Re-deploy the committed config through the adapter pipeline (lock is
/// already held by the caller). Diff-apply means no-op where state is
/// already correct; the pf reload preserves the recorded txn marker;
/// dhcpd is only restarted if its artifact content changed or the
/// service is in the wrong state.
/// iked_show through the ops registry (txn keeps no direct ops import).
fn ops_get_iked_show() -> Result<Option<String>, String> {
    crate::ops::get().iked_show()
}

fn repair_locked(store: &Store) -> Result<Value, String> {
    let committed = store.read_committed()?;
    let cfg = parse_cfg(&committed)?;
    let old = Config::parse(&committed).unwrap_or_else(|_| Config::empty());
    let txn_id = store
        .read_state()
        .ok()
        .flatten()
        .map(|s| s.txn_id)
        .unwrap_or_else(new_txn_id);
    // Reuse the recorded universe when present so the repaired state
    // hash stays comparable; fall back to the config's own universe.
    let (ui, uw, up) = match store.read_state().ok().flatten() {
        Some(s) if !s.universe_ifaces.is_empty()
            || !s.universe_prefixes.is_empty()
            || !s.universe_wg.is_empty() =>
        {
            (s.universe_ifaces, s.universe_wg, s.universe_prefixes)
        }
        _ => {
            let (i, w, p) = adapters::universe(&cfg, &old);
            (i, w, p)
        }
    };
    let sp = store_paths(store);
    adapters::apply(&cfg, &old, &txn_id, &sp)?;
    adapters::verify(&cfg, &txn_id, &sp)?;
    let post = adapters::combined_hash_universe(&ui, &uw, &up, &sp)?;
    store.write_state(&StateFile {
        txn_id,
        state_hash: post.clone(),
        blob_sha: sys::sha256_hex(&committed),
        ts: sys::now(),
        universe_ifaces: ui,
        universe_prefixes: up,
        universe_wg: uw,
    })?;
    event::emit(Sev::Note, "REPAIR_OK",
        "committed config re-deployed and verified; live state matches committed",
        json!({"live_hash_after_fix": post}));
    Ok(json!({"fixed": true, "live_hash_after_fix": post}))
}

/// Watcher entry point: repair only if a managed artifact drifted
/// (pf boot artifact or dhcpd.conf artifact vs a fresh regeneration
/// of the committed config).
pub fn repair_if_drift(store: &Store) -> Value {
    let inner = store.with_lock(|| {
        let committed = match store.read_committed() {
            Ok(c) => c,
            Err(e) => return errv("store", &e),
        };
        let cfg = match parse_cfg(&committed) {
            Ok(c) => c,
            Err(e) => return errv("store", &format!("committed config corrupt: {}", e)),
        };
        let txn_id = store
            .read_state()
            .ok()
            .flatten()
            .map(|s| s.txn_id)
            .unwrap_or_else(new_txn_id);
        let expected = pf::generate(&cfg, &txn_id);
        // Read the artifact directly (child cannot read /etc).
        let actual = crate::sys::read_file_or_default(boot_artifact(store));
        // WHICH artifact drifted — the first 3am question. The event
        // carries NAMES and sha256 prefixes, never contents: managed
        // artifacts embed PSK/MD5 literals.
        let mut drifted: Vec<&str> = Vec::new();
        let mut want_sha = String::new();
        let mut have_sha = String::new();
        if actual != expected {
            drifted.push("pf");
            want_sha = sys::sha256_hex(&expected)[..12].to_string();
            have_sha = sys::sha256_hex(&actual)[..12].to_string();
        }
        if drifted.is_empty() {
            // The dhcpd and unbound artifacts are equally managed,
            // watched artifacts — but only while their sections are
            // actually managed. An unmanaged daemon's config (seeded
            // at install time from the operator's file) must NOT be
            // clobbered by regeneration of a config that doesn't
            // own it.
            let artifacts_match =
                |managed: bool, expected: Result<String, String>, actual_path: &std::path::Path| -> Result<bool, String> {
                    if !managed {
                        return Ok(true); // not ours to watch
                    }
                    let e = expected?;
                    let a = crate::sys::read_file_or_default(actual_path);
                    Ok(a == e)
                };
            let dhcpd_ok = artifacts_match(
                cfg.dhcpd.is_some(),
                adapters::dhcpd::generate(&cfg),
                &dhcpd_boot_artifact(store),
            );
            let unbound_ok = artifacts_match(
                cfg.unbound.is_some(),
                adapters::unbound::generate(&cfg),
                &unbound_boot_artifact(store),
            );
            let bgpd_ok = artifacts_match(
                cfg.bgpd.is_some(),
                adapters::bgpd::generate(&cfg),
                &store.artifacts.join(adapters::bgpd::ARTIFACT_NAME),
            );
            // iked artifact: root-owned (check_secrecy) — the child
            // cannot read it; compare through the parent RPC instead.
            let iked_ok = match (&cfg.iked, adapters::iked::generate(&cfg)) {
                (None, _) => Ok(true),
                (Some(_), Ok(want)) => match ops_get_iked_show() {
                    Ok(Some(have)) => Ok(have == want),
                    Ok(None) => Ok(false),
                    Err(e) => Err(e),
                },
                (Some(_), Err(e)) => Err(e),
            };
            let checks: Vec<(&str, Result<bool, String>)> = vec![
                ("dhcpd", dhcpd_ok),
                ("unbound", unbound_ok),
                ("bgpd", bgpd_ok),
                ("iked", iked_ok),
            ];
            for (name, r) in checks {
                match r {
                    Ok(true) => {}
                    Ok(false) => drifted.push(name),
                    Err(e) => return errv("store", &format!("{} regeneration failed: {}", name, e)),
                }
            }
            if drifted.is_empty() {
                return json!({"ok": true, "action": "none"});
            }
        }
        let mut data = json!({"artifacts": drifted});
        if !want_sha.is_empty() {
            data["want_sha"] = json!(want_sha);
            data["have_sha"] = json!(have_sha);
        }
        event::emit(Sev::Warn, "DRIFT_DETECTED",
            &format!("managed artifact drift: {}; auto-repairing to committed", drifted.join("+")),
            data);
        match repair_locked(store) {
            Ok(v) => json!({"ok": true, "action": "repair", "result": v}),
            Err(e) => {
                event::emit(Sev::Err, "DRIFT_REPAIR_FAILED",
                    &format!("drift auto-repair failed: {}", e),
                    json!({"detail": e}));
                json!({"ok": false, "action": "repair", "detail": e})
            }
        }
    });
    match inner {
        Ok(v) => v,
        Err(e) => errv("lock", &e),
    }
}

/// Watcher entry point: if the canonical config file was hand-modified,
/// stash the hand-edited copy and restore the committed blob. Nothing
/// reaches the running system without a verified commit.
pub fn quarantine_canonical(store: &Store) -> Value {
    let inner = store.with_lock(|| {
        let canonical = match crate::sys::read_regfile(&store.conf) {
            Ok(Some(c)) => c,
            _ => return json!({"ok": true, "action": "none"}),
        };
        let committed = match store.read_committed() {
            Ok(c) => c,
            Err(_) => return json!({"ok": true, "action": "none"}),
        };
        if canonical == committed {
            return json!({"ok": true, "action": "none"});
        }
        let qpath = store.quarantine_dir().join(format!("{}.conf", sys::now()));
        if let Err(e) = sys::atomic_write(&qpath, &canonical, 0o600) {
            sys::syslog(3, &format!("quarantine: stash failed: {}", e));
            return json!({"ok": false, "detail": e});
        }
        if let Err(e) = sys::atomic_write(&store.conf, &committed, 0o600) {
            return json!({"ok": false, "detail": e});
        }
        event::emit(Sev::Warn, "QUARANTINE",
            &format!("canonical config was hand-modified; committed version restored; your edits are stashed at {}", qpath.display()),
            json!({"stash": qpath.display().to_string()}));
        json!({"ok": true, "action": "quarantine", "stashed": qpath.display().to_string()})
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
    fn redact_secrets_hides_embedded_values_only() {
        // audit v0.9.1 I-2: embedded secret VALUES never reach a
        // terminal; the _file reference forms are paths and stay.
        let d = "\
-private_key = \"dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=\"
+private_key = \"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\"
 preshared_key = \"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\"
+private_key_file = \"/var/omnid/secrets/wg0.key\"
 wpakey = \"OldSecretValue1\"
+wpakey = \"NewSecretValue2\"
";
        let r = redact_secrets(d);
        assert!(r.contains("-private_key = \"<redacted>\""));
        assert!(r.contains("+private_key = \"<redacted>\""));
        assert!(r.contains("preshared_key = \"<redacted>\""));
        assert!(r.contains("wpakey = \"<redacted>\""));
        // the _file reference (a path, not a secret) survives intact
        assert!(r.contains("private_key_file = \"/var/omnid/secrets/wg0.key\""));
        // and no actual value leaked
        assert!(!r.contains("dwdtCnMYpX08"));
        assert!(!r.contains("OldSecretValue1"));
        assert!(!r.contains("NewSecretValue2"));
    }

    #[test]
    fn rescue_blob_is_default_deny_with_mgmt() {
        let cfg = Config::parse(&rescue_blob()).unwrap();
        assert!(cfg.management.protect);
        assert!(cfg.firewall.rules.contains(&"block log all".to_string()));
        assert!(cfg.interfaces.is_empty());
        assert!(cfg.routing.static_routes.is_empty());
        assert!(cfg.wireguard.is_empty());
        assert!(cfg.dhcpd.is_none());
    }

    #[test]
    fn txn_id_is_table_safe() {
        let id = new_txn_id();
        assert!(id.chars().all(|c| c.is_ascii_alphanumeric()));
        assert!(id.len() <= 63);
    }

    /// v1.0.1 (pentest finding): rollback bounds must hold for the
    /// full u64 range. `hist.len() as i64 - 1 - n as i64` wrapped
    /// for n >= 2^63 into a POSITIVE out-of-bounds index that sailed
    /// past the `< 0` guard and panicked (live-proven on r1 with
    /// n = u64::MAX: empty response, handler thread death). The
    /// fix compares in u64 before any cast.
    #[test]
    fn rollback_bounds_hold_across_the_full_u64_range() {
        let dir = std::env::temp_dir().join(format!(
            "omnid-rollback-bounds-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let s = crate::store::Store::at(dir.clone());
        s.ensure();
        for i in 0..2u64 {
            let e = crate::store::HistEntry {
                seq: i + 1,
                ts: 1,
                txn_id: format!("t{i}"),
                comment: "bounds test".into(),
                file: format!("blob{i}"),
                sha256: "x".into(),
            };
            s.append_history(&e, "# empty test blob\n").unwrap();
        }
        for hostile_n in [u64::MAX, 2u64.pow(63), 5u64, 2u64] {
            let r = rollback(&s, Some(hostile_n));
            assert!(
                !r.get("ok").and_then(|v| v.as_bool()).unwrap_or(true),
                "rollback n={hostile_n} must fail cleanly, got: {r}"
            );
            assert!(
                r.get("detail")
                    .and_then(|v| v.as_str())
                    .map(|d| d.contains("predates history"))
                    .unwrap_or(false),
                "rollback n={hostile_n} must name the error, got: {r}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- spark-core differential (feature-gated) ------------------------
    //
    // Under the feature, `redact_secrets` IS the proved SPARK path and
    // `redact_secrets_rust` is the retained v1.x reference. The tests
    // assert: byte-parity on the shared corpus, the checked-in v2.0
    // goldens (deliberate L3 divergences), and the proved rollback
    // bounds — including the v1.0.1 attack values.
    #[cfg(feature = "spark-core")]
    mod spark_core {
        use super::*;
        use std::path::PathBuf;

        fn dir(sub: &str) -> PathBuf {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("spark-core/tests")
                .join(sub)
        }

        #[test]
        fn redact_parity_on_shared_corpus() {
            let mut n = 0;
            for entry in std::fs::read_dir(dir("corpus")).unwrap() {
                let p = entry.unwrap().path();
                let text = std::fs::read_to_string(&p).unwrap();
                assert_eq!(
                    redact_secrets(&text),
                    redact_secrets_rust(&text),
                    "parity failed on {}",
                    p.display()
                );
                n += 1;
            }
            assert!(n >= 15, "corpus missing?");
        }

        #[test]
        fn redact_goldens_are_the_v2_spec() {
            let mut n = 0;
            for entry in std::fs::read_dir(dir("corpus-diverge")).unwrap() {
                let p = entry.unwrap().path();
                let name = p.file_stem().unwrap().to_str().unwrap().to_string();
                let text = std::fs::read_to_string(&p).unwrap();
                let golden =
                    std::fs::read_to_string(dir("expected").join(format!("{name}.out")))
                        .unwrap();
                assert_eq!(
                    redact_secrets(&text),
                    golden,
                    "v2 golden mismatch on {name} (L3 divergence)"
                );
                // the divergence is real: the reference impl must NOT
                // produce the golden (else the case isn't a divergence)
                assert_ne!(
                    redact_secrets_rust(&text),
                    golden,
                    "{name} is not actually divergent"
                );
                n += 1;
            }
            assert!(n >= 2, "divergence corpus missing?");
        }

        #[test]
        fn rollback_bounds_proved_path() {
            // proved contract, exercised: Some(i) => i = len-1-n and
            // i < len; None for n >= len. v1.0.1 attack values included.
            for (len, n) in [
                (0usize, 0u64),
                (5, 0),
                (5, 4),
                (5, 5),
                (5, 6),
                (1000, 999),
                (1000, 1000),
                (5, 9223372036854775807),
                (5, 9223372036854775808),
                (5, u64::MAX),
            ] {
                let r = crate::spark_glue::rollback_target_index(len, n);
                if n >= len as u64 {
                    assert!(r.is_none(), "len={len} n={n}: must reject");
                } else {
                    let i = r.unwrap_or_else(|| panic!("len={len} n={n}: must accept"));
                    assert_eq!(i, len - 1 - n as usize, "len={len} n={n}: exact index");
                    assert!(i < len);
                }
            }
        }
    }
}
