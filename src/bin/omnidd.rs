//! omnidd — the resident control-plane daemon.
//!
//! Owns the commit-confirm timer (survives SSH loss and daemon restarts
//! because the deadline lives in /var/omnid/pending.json), crash recovery,
//! and dispatches CLI/API operations over a root-only Unix socket.

use omnid::proto;
use omnid::store::Store;
use omnid::sys;
use omnid::txn;
use serde_json::{json, Value};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::process::exit;

fn main() {
    let store = Store::new();
    store.ensure();

    // Refuse to double-start.
    if store.sock.exists() {
        if UnixStream::connect(&store.sock).is_ok() {
            eprintln!("omnidd: already listening on {}", store.sock.display());
            exit(1);
        }
        let _ = fs::remove_file(&store.sock);
    }

    if let Err(e) = sys::harden() {
        // Best-effort in v0.1; the v0.2 privsep split will make this fatal.
        sys::syslog(4, &format!("harden skipped: {}", e));
    }

    // Migrate from the v0.1 layout if needed (committed config used to
    // live only at the user-facing path).
    if store.migrate() {
        sys::syslog(6, "migrated committed config to /var/omnid/committed.conf");
    }

    // Crash recovery: leftover WAL = interrupted commit.
    let rec = txn::crash_recovery(&store);
    sys::syslog(6, &format!("omnidd up; recovery: {}", rec));

    // Continuous drift enforcement (kqueue watcher).
    omnid::watcher::spawn(store.clone());

    // Confirm-timer thread: pending.json is the source of truth.
    {
        let s = store.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(std::time::Duration::from_secs(1));
            if let Ok(Some(p)) = s.read_pending() {
                if p.deadline <= sys::now() {
                    let r = txn::expiry_revert(&s);
                    sys::syslog(6, &format!("expiry handling: {}", r));
                }
            }
        });
    }

    let listener = match UnixListener::bind(&store.sock) {
        Ok(l) => l,
        Err(e) => {
            sys::syslog(3, &format!("bind {}: {}", store.sock.display(), e));
            exit(1);
        }
    };
    let _ = fs::set_permissions(&store.sock, fs::Permissions::from_mode(0o600));

    for conn in &listener {
        match conn {
            Ok(stream) => handle(stream, &store),
            Err(e) => sys::syslog(4, &format!("accept: {}", e)),
        }
    }
}

fn handle(mut stream: UnixStream, store: &Store) {
    let resp = match proto::read_msg(&stream) {
        Ok(req) => dispatch(req, store),
        Err(e) => json!({"ok": false, "stage": "protocol", "detail": e}),
    };
    let _ = proto::write_msg(&mut stream, &resp);
}

fn dispatch(req: Value, store: &Store) -> Value {
    let op = req.get("op").and_then(|o| o.as_str()).unwrap_or("").to_string();
    match op.as_str() {
        "commit" => txn::commit(
            store,
            req.get("confirm_secs").and_then(|v| v.as_u64()),
            req.get("comment").and_then(|v| v.as_str()).unwrap_or(""),
        ),
        "confirm" => txn::confirm(store),
        "rollback" => txn::rollback(store, req.get("n").and_then(|v| v.as_u64())),
        "check" => txn::check(store),
        "diff" => txn::diff(store),
        "status" => txn::status(store),
        "history" => txn::history(store),
        "audit" => txn::audit(store, req.get("fix").and_then(|v| v.as_bool()).unwrap_or(false)),
        "load" => txn::load(store, req.get("content").and_then(|v| v.as_str()).unwrap_or("")),
        _ => json!({"ok": false, "stage": "dispatch", "detail": format!("unknown op {:?}", op)}),
    }
}
