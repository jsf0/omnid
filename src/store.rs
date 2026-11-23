//! The datastore: canonical committed config, candidate, history,
//! pending commit-confirm state, WAL, and the global flock that
//! serializes all mutations.

use serde::{Deserialize, Serialize};
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistEntry {
    pub seq: u64,
    pub ts: u64,
    pub txn_id: String,
    pub comment: String,
    pub file: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Pending {
    pub txn_id: String,
    pub deadline: u64,
    pub prev_state_hash: String,
    pub prev_blob: String,
    pub ts: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateFile {
    pub txn_id: String,
    pub state_hash: String,
    pub blob_sha: String,
    pub ts: u64,
    /// The exact universe the state_hash covers (persisted so status
    /// and audit can reproduce the hash comparison).
    #[serde(default)]
    pub universe_ifaces: Vec<String>,
    #[serde(default)]
    pub universe_prefixes: Vec<String>,
    #[serde(default)]
    pub universe_wg: Vec<String>,
}

#[derive(Clone)]
pub struct Store {
    pub conf: PathBuf,
    pub candidate: PathBuf,
    /// The daemon-owned committed blob — the authoritative copy. The
    /// user-facing `conf` mirror is published from this; the watcher
    /// reverts hand edits of the mirror against it. (Keeping the
    /// committed config only at `conf` made hand-edit detection
    /// impossible: the comparison was the file against itself.)
    pub committed: PathBuf,
    pub hist_dir: PathBuf,
    pub artifacts: PathBuf,
    pub pending: PathBuf,
    pub state: PathBuf,
    pub wal: PathBuf,
    pub tmp: PathBuf,
    pub sock: PathBuf,
    pub lock: PathBuf,
    /// v0.9.0: the managed secret store — 0600 files referenced by
    /// config (private_key_file / preshared_key_file / wpakey_file).
    pub secrets: PathBuf,
}

impl Store {
    pub fn new() -> Store {
        Store::at(PathBuf::from("/"))
    }

    pub fn at(root: PathBuf) -> Store {
        let etc = root.join("etc/omnid");
        let var = root.join("var/omnid");
        Store {
            conf: etc.join("omnid.conf"),
            candidate: etc.join("omnid.conf.candidate"),
            committed: var.join("committed.conf"),
            hist_dir: var.join("history"),
            artifacts: var.join("artifacts"),
            pending: var.join("pending.json"),
            state: var.join("state.json"),
            wal: var.join("wal"),
            tmp: var.join("tmp"),
            sock: var.join("sock"),
            lock: var.join("lock"),
            secrets: var.join("secrets"),
        }
    }

    pub fn ensure(&self) {
        let _ = fs::create_dir_all(self.conf.parent().unwrap());
        let _ = fs::create_dir_all(&self.hist_dir);
        let _ = fs::create_dir_all(&self.artifacts);
        let _ = fs::create_dir_all(&self.tmp);
        let _ = fs::create_dir_all(&self.wal);
        let _ = fs::create_dir_all(self.hist_dir.parent().unwrap().join("quarantine"));
        // v0.9.0: secret store. umask 0o077 (set by the supervisor
        // before any fork) makes this 0700.
        let _ = fs::create_dir_all(&self.secrets);
        // Audit v0.9.1 I-4: tighten directory modes. /var/omnid,
        // artifacts and the /etc/omnid mirror dir drop from 0755 to
        // 0750 so local users can no longer LIST filenames (interface
        // and peer names) — every consumer (netstart, pfctl, dhcpd,
        // unbound, the parent) opens as root or is the owner, and root
        // bypasses DAC, so 0750 changes nothing for function. Best
        // effort and idempotent.
        for d in [
            self.conf.parent().unwrap().to_path_buf(),
            self.secrets.parent().unwrap().to_path_buf(),
            self.artifacts.clone(),
        ] {
            let _ = fs::set_permissions(&d, fs::Permissions::from_mode(0o750));
        }
        let _ = fs::set_permissions(&self.secrets, fs::Permissions::from_mode(0o700));
    }

    /// Path of one secret file by name (validated).
    pub fn secret_path(&self, name: &str) -> Result<PathBuf, String> {
        crate::model::valid_secret_name(name)?;
        Ok(self.secrets.join(name))
    }

    pub fn quarantine_dir(&self) -> PathBuf {
        self.hist_dir.parent().unwrap().join("quarantine")
    }

    pub fn read_candidate(&self) -> Result<String, String> {
        match crate::sys::read_regfile(&self.candidate) {
            Ok(Some(c)) => Ok(c),
            Ok(None) => Err("read candidate: not found".to_string()),
            Err(e) => Err(format!("read candidate: {}", e)),
        }
    }

    pub fn read_committed(&self) -> Result<String, String> {
        match crate::sys::read_regfile(&self.committed) {
            Ok(Some(c)) => Ok(c),
            Ok(None) => Err("read committed: not found".to_string()),
            Err(e) => Err(format!("read committed: {}", e)),
        }
    }

    /// Write the authoritative committed blob (daemon-owned).
    pub fn write_committed(&self, text: &str) -> Result<(), String> {
        crate::sys::atomic_write(&self.committed, text, 0o600)
    }

    /// Publish the committed blob to the user-facing canonical mirror.
    pub fn publish(&self, text: &str) -> Result<(), String> {
        crate::sys::atomic_write(&self.conf, text, 0o600)
    }

    /// One-time migration from the v0.1 layout (committed config lived
    /// at the user-facing path).
    pub fn migrate(&self) -> bool {
        if !self.committed.exists() && self.conf.exists() {
            if let Ok(Some(c)) = crate::sys::read_regfile(&self.conf) {
                if crate::sys::atomic_write(&self.committed, &c, 0o600).is_ok() {
                    return true;
                }
            }
        }
        false
    }

    pub fn write_candidate(&self, text: &str) -> Result<(), String> {
        crate::sys::atomic_write(&self.candidate, text, 0o600)
    }

    pub fn history(&self) -> Result<Vec<HistEntry>, String> {
        let idx = self.hist_dir.join("index.json");
        match crate::sys::read_regfile(&idx) {
            Ok(None) => Ok(Vec::new()),
            Ok(Some(s)) => {
                let entries: Vec<HistEntry> = serde_json::from_str(&s)
                    .map_err(|e| format!("history index corrupt: {}", e))?;
                // v1.0.2 (pentest finding): the index is child-writable;
                // an entry.file outside the history dir made `rollback`
                // READ AND DEPLOY an attacker-chosen file (live-proven:
                // "../../etc/omnid/evil.toml" was rolled back as config).
                // Refuse the whole index when any file name is not a
                // plain, traversal-free token.
                for e in &entries {
                    if !Self::valid_hist_file(&e.file) {
                        return Err(format!(
                            "history index corrupt: bad blob file name {:?} (traversal refused)",
                            e.file
                        ));
                    }
                }
                Ok(entries)
            }
            Err(e) => Err(format!("history index: {}", e)),
        }
    }

    /// A history blob name is daemon-generated ("<seq>.conf") — a
    /// single path token, no separators, no "..", nothing else.
    fn valid_hist_file(name: &str) -> bool {
        !name.is_empty()
            && name.len() <= 128
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
            && name != "."
            && name != ".."
    }

    pub fn append_history(&self, entry: &HistEntry, blob: &str) -> Result<(), String> {
        let mut entries = self.history().unwrap_or_default();
        let blob_path = self.hist_dir.join(&entry.file);
        crate::sys::atomic_write(&blob_path, blob, 0o600)?;
        entries.push(entry.clone());
        let idx = serde_json::to_string_pretty(&entries)
            .map_err(|e| format!("serialize history: {}", e))?;
        crate::sys::atomic_write(&self.hist_dir.join("index.json"), &idx, 0o600)
    }

    pub fn history_blob(&self, file: &str) -> Result<String, String> {
        // v1.0.2: defense in depth — the same traversal-free name check
        // as the index parser, at the read site itself.
        if !Self::valid_hist_file(file) {
            return Err(format!("history blob name {:?} refused (traversal)", file));
        }
        match crate::sys::read_regfile(&self.hist_dir.join(file)) {
            Ok(Some(c)) => Ok(c),
            Ok(None) => Err(format!("read history blob {}: not found", file)),
            Err(e) => Err(format!("read history blob: {}", e)),
        }
    }

    pub fn next_seq(&self) -> u64 {
        self.history()
            .map(|h| h.last().map(|e| e.seq + 1).unwrap_or(1))
            .unwrap_or(1)
    }

    pub fn read_pending(&self) -> Result<Option<Pending>, String> {
        // v1.0.2: only a MISSING file is "no pending". A tampered
        // (non-regular) or corrupt pending must be LOUD — silently
        // treating it as absent would disarm the commit-confirm
        // safety net.
        match crate::sys::read_regfile(&self.pending) {
            Ok(None) => Ok(None),
            Ok(Some(s)) => serde_json::from_str(&s)
                .map(Some)
                .map_err(|e| format!("pending corrupt: {}", e)),
            Err(e) => Err(format!("read pending: {}", e)),
        }
    }

    pub fn write_pending(&self, p: &Pending) -> Result<(), String> {
        let s = serde_json::to_string_pretty(p).map_err(|e| format!("serialize pending: {}", e))?;
        crate::sys::atomic_write(&self.pending, &s, 0o600)
    }

    pub fn clear_pending(&self) -> Result<(), String> {
        let _ = fs::remove_file(&self.pending);
        Ok(())
    }

    pub fn read_state(&self) -> Result<Option<StateFile>, String> {
        match crate::sys::read_regfile(&self.state) {
            Ok(None) => Ok(None),
            Ok(Some(s)) => serde_json::from_str(&s)
                .map(Some)
                .map_err(|e| format!("state file corrupt: {}", e)),
            Err(e) => Err(format!("read state: {}", e)),
        }
    }

    pub fn write_state(&self, s: &StateFile) -> Result<(), String> {
        let t = serde_json::to_string_pretty(s).map_err(|e| format!("serialize state: {}", e))?;
        crate::sys::atomic_write(&self.state, &t, 0o600)
    }

    /// Serialized mutation critical section. Blocking flock(2) on the lock
    /// file; held for the whole commit/rollback so the daemon and any CLI
    /// process can never interleave transactions.
    pub fn with_lock<T>(&self, f: impl FnOnce() -> T) -> Result<T, String> {
        let cpath = std::ffi::CString::new(self.lock.as_os_str().as_bytes())
            .map_err(|_| "bad lock path".to_string())?;
        let fd = unsafe { libc::open(cpath.as_ptr(), libc::O_RDWR | libc::O_CREAT, 0o600) };
        if fd < 0 {
            return Err(format!("open lock file {}: errno", self.lock.display()));
        }
        // v0.13.3 (pentest finding): a DEADLINE, not an infinite retry
        // — an _omnid-level process holding flock() on the lock file
        // made every locking op spin forever (one leaked spinning
        // thread per client attempt). Fail with a clean, actionable
        // error inside the client's socket timeout instead.
        let deadline = std::time::Instant::now() + Duration::from_secs(25);
        let mut backoff = Duration::from_millis(50);
        loop {
            let r = unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) };
            if r == 0 {
                break;
            }
            // EWOULDBLOCK: someone else holds it; wait and retry.
            let e = std::io::Error::last_os_error();
            if e.kind() != std::io::ErrorKind::WouldBlock {
                unsafe { libc::close(fd) };
                return Err(format!("flock: {}", e));
            }
            if std::time::Instant::now() >= deadline {
                unsafe { libc::close(fd) };
                return Err(
                    "control-plane lock held for >25s by another operation — \
                     a hostile local flock is possible; retry, and if it \
                     persists check for a process holding /var/omnid/lock"
                        .to_string(),
                );
            }
            std::thread::sleep(backoff);
            backoff = (backoff * 2).min(Duration::from_secs(2));
        }
        // v1.0.1 (pentest finding): a PANIC inside the closure must
        // never leak the fd — and with it the flock. Live-proven on
        // r1: an out-of-bounds panic in rollback wedged every
        // mutating op with LOCK-HELD until daemon restart, while
        // lockless reads (status/diff/check) kept the box looking
        // healthy. catch_unwind both guarantees the unlock on the
        // unwind path and converts the panic into an actionable
        // error response instead of a silently closed connection.
        let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
        unsafe {
            libc::flock(fd, libc::LOCK_UN);
            libc::close(fd);
        }
        out.map_err(|_| {
            "operation panicked under the control-plane lock (lock released) — \
             this is a BUG in omnid: report the op that triggered it"
                .to_string()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_store(label: &str) -> Store {
        let dir = std::env::temp_dir().join(format!(
            "omnid-store-{}-{}-{}",
            label,
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        let s = Store::at(dir.clone());
        s.ensure();
        s
    }

    #[test]
    fn history_roundtrip() {
        let s = test_store("history");
        assert_eq!(s.next_seq(), 1);
        let e = HistEntry {
            seq: 1,
            ts: 1,
            txn_id: "deadbeef".into(),
            comment: "test".into(),
            file: "1.conf".into(),
            sha256: "x".into(),
        };
        s.append_history(&e, "blob1").unwrap();
        assert_eq!(s.history().unwrap().len(), 1);
        assert_eq!(s.history_blob("1.conf").unwrap(), "blob1");
        assert_eq!(s.next_seq(), 2);
        let _ = std::fs::remove_dir_all(s.hist_dir.parent().unwrap());
    }

    #[test]
    fn pending_roundtrip_and_clear() {
        let s = test_store("pending");
        assert!(s.read_pending().unwrap().is_none());
        let p = Pending {
            txn_id: "t".into(),
            deadline: 99,
            prev_state_hash: "h".into(),
            prev_blob: "b".into(),
            ts: 1,
        };
        s.write_pending(&p).unwrap();
        assert_eq!(s.read_pending().unwrap().unwrap().deadline, 99);
        s.clear_pending().unwrap();
        assert!(s.read_pending().unwrap().is_none());
        let _ = std::fs::remove_dir_all(s.hist_dir.parent().unwrap());
    }

    /// v1.0.2 (pentest finding): a child-writable history index with a
    /// traversal file name made `rollback` READ AND DEPLOY an
    /// attacker-chosen file (live-proven: "../../etc/omnid/evil.toml"
    /// was deployed as a rollback). The parser and the read site must
    /// both refuse such names.
    #[test]
    fn history_index_rejects_traversal_file_names() {
        let s = test_store("traversal");
        // a sane entry round-trips
        let e = HistEntry {
            seq: 1,
            ts: 1,
            txn_id: "t1".into(),
            comment: "ok".into(),
            file: "1.conf".into(),
            sha256: "x".into(),
        };
        s.append_history(&e, "blob1").unwrap();
        assert_eq!(s.history().unwrap().len(), 1);
        assert_eq!(s.history_blob("1.conf").unwrap(), "blob1");
        // traversal names are refused at the read site...
        assert!(s.history_blob("../../etc/omnid/evil.toml").is_err());
        assert!(s.history_blob("/etc/master.passwd").is_err());
        assert!(s.history_blob("..").is_err());
        // ...and poison the whole index at parse time
        let idx = s.hist_dir.join("index.json");
        let bad = r#"[{"seq":2,"ts":1,"txn_id":"t2","comment":"evil","file":"../../evil","sha256":"x"}]"#;
        std::fs::write(&idx, bad).unwrap();
        assert!(s.history().is_err());
        let _ = std::fs::remove_dir_all(s.hist_dir.parent().unwrap());
    }

    /// v1.0.1 (pentest finding): a panic inside a with_lock closure
    /// must (a) surface as Err — never an empty response — and
    /// (b) RELEASE the flock, or one panicking op wedges every
    /// mutating op with LOCK-HELD until daemon restart while
    /// lockless reads keep the box looking healthy.
    #[test]
    fn with_lock_panicking_closure_releases_the_lock() {
        let s = test_store("lockpanic");
        let first = s.with_lock(|| -> u64 { panic!("pentest: forced panic under lock") });
        assert!(first.is_err(), "panicking closure must surface as Err");
        // the regression this test guards: the SECOND op must
        // acquire the lock immediately, not hit the 25s deadline.
        let second = s.with_lock(|| 7u64);
        assert_eq!(second.expect("lock must be free after a panic"), 7);
        let _ = std::fs::remove_dir_all(s.hist_dir.parent().unwrap());
    }
}
