//! The kqueue watcher: continuous drift enforcement.
//!
//! Watches the pf boot artifact and the canonical config file. The
//! daemon's own writes never trigger action because the checks are
//! content comparisons against the committed config:
//!  - artifact drift  -> syslog WARN + auto-repair (regenerate + reload
//!    + verify the committed config)
//!  - canonical hand edits -> stash the hand copy to /var/omnid/quarantine
//!    and restore the committed blob (hand edits are never silently
//!    applied — they must go through `omnid load` + `commit`).

use crate::store::Store;
use crate::sys;
use crate::txn;
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;

pub fn spawn(store: Store) {
    std::thread::spawn(move || watcher_loop(store));
}

fn open_ro(path: &std::path::Path) -> i32 {
    let c = CString::new(path.as_os_str().as_bytes()).unwrap_or_default();
    unsafe { libc::open(c.as_ptr(), libc::O_RDONLY) }
}

fn add_vnode_watch(kq: i32, fd: i32) -> bool {
    if fd < 0 {
        return false;
    }
    let mut ev: libc::kevent = unsafe { std::mem::zeroed() };
    ev.ident = fd as usize;
    ev.filter = libc::EVFILT_VNODE;
    ev.flags = libc::EV_ADD | libc::EV_CLEAR;
    ev.fflags = libc::NOTE_WRITE
        | libc::NOTE_ATTRIB
        | libc::NOTE_DELETE
        | libc::NOTE_RENAME
        | libc::NOTE_EXTEND
        | libc::NOTE_REVOKE;
    unsafe { libc::kevent(kq, &ev, 1, std::ptr::null_mut(), 0, std::ptr::null()) == 0 }
}

fn watcher_loop(store: Store) {
    let kq = unsafe { libc::kqueue() };
    if kq < 0 {
        sys::syslog(3, "watcher: kqueue() failed; continuous drift enforcement disabled");
        return;
    }
    sys::syslog(6, "watcher: continuous drift enforcement armed");
    loop {
        // (Re)arm vnode watches. Fds live only for this cycle: closing
        // them detaches the watches, and we re-open next cycle. This
        // avoids stale handles after DELETE/RENAME events. Each file is
        // armed INDEPENDENTLY (v0.10.2): a missing canonical mirror
        // must not leave the pf boot artifact unwatched too (the old
        // &&-guard disarmed both when either open failed).
        let artifact_fd = open_ro(&store.artifacts.join("pf-boot.conf"));
        let canonical_fd = open_ro(&store.conf);
        if artifact_fd >= 0 {
            add_vnode_watch(kq, artifact_fd);
        }
        if canonical_fd >= 0 {
            add_vnode_watch(kq, canonical_fd);
        }

        // Block up to 3s. kqueue events make reaction snappy; the
        // timeout guarantees a content check at least every 3s, so an
        // event lost while watches were detached (the T10 race) is
        // caught by the next poll. Content comparison is the real
        // drift detector — the daemon's own writes compare equal and
        // never trigger action.
        let mut evs: [libc::kevent; 4] = unsafe { std::mem::zeroed() };
        let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
        ts.tv_sec = 3;
        let n = unsafe { libc::kevent(kq, std::ptr::null(), 0, evs.as_mut_ptr(), 4, &ts) };
        unsafe {
            if artifact_fd >= 0 {
                libc::close(artifact_fd);
            }
            if canonical_fd >= 0 {
                libc::close(canonical_fd);
            }
        }
        if n > 0 {
            std::thread::sleep(std::time::Duration::from_millis(500));
        }

        let ra = txn::repair_if_drift(&store);
        let rc = txn::quarantine_canonical(&store);
        if ra.get("action").and_then(|a| a.as_str()) == Some("repair") {
            sys::syslog(6, &format!("watcher: repair result: {}", ra));
        }
        if rc.get("action").and_then(|a| a.as_str()) == Some("quarantine") {
            sys::syslog(6, &format!("watcher: quarantine result: {}", rc));
        }
    }
}
