//! omnidd — the resident control-plane daemon, a three-process tree
//! (OpenSSH-style privilege separation, arranged per OpenBSD pledge
//! semantics — pledge and unveil are INHERITED across fork, so every
//! generation must be forked from a clean process before its parent
//! pledges):
//!
//!   supervisor (root, unpledged)         — forks/respawns, waitpid
//!   └─ server-parent (root, pledged      — typed imsg dispatch,
//!        "stdio rpath wpath cpath        execs pfctl/ifconfig/route/
//!        exec proc inet route unix       dhcpd/pgrep/pkill,
//!        ps sendfd id getpw",            unveil: /dev/pf, /var/db,
//!        unveil: those + /var/empty      /var/empty only writable)
//!      └─ child (_omnid user, pledged    — UDS listener + client
//!           "stdio rpath wpath cpath      protocol, TOML + tool-output
//!           unix flock fattr" — NO exec,  parsing, store, watcher,
//!           NO inet, NO route)            timer; forked from clean
//!                                         server-parent, then drops
//!                                         privileges and hardens
//!
//! Lifecycle: the child exits when the server-parent dies (liveness
//! ping), the server-parent exits when the child dies (EOF on the
//! socketpair), and the supervisor forks a fresh server-parent — which
//! is unpledged, so the next child gets a clean slate again. Crash-rate
//! limiting lives in the supervisor. A child crash is survivable
//! because all transaction state is on disk (pending deadlines, crash
//! recovery converge the box to known-good automatically).

use omnid::ops::{self, RpcOps};
use omnid::privsep::{self, PrivRsp};
use omnid::proto;
use omnid::store::Store;
use omnid::sys;
use omnid::txn;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::ffi::CString;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::{FromRawFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::process::exit;
use std::sync::atomic::{AtomicI32, Ordering};

const CHILD_USER: &str = "_omnid";
const RESPAWN_WINDOW_SECS: u64 = 300;
const MAX_RESPAWNS_IN_WINDOW: usize = 5;

static SERVER_PID: AtomicI32 = AtomicI32::new(0);

/// The supervisor stays unpledged (it only forks and reaps — the same
/// compromise OpenSSH makes for its listener); it must not strand its
/// tree when rcctl sends SIGTERM: forward the signal down, then exit.
extern "C" fn on_sigterm(_sig: libc::c_int) {
    let p = SERVER_PID.load(Ordering::SeqCst);
    if p > 0 {
        unsafe {
            libc::kill(p, libc::SIGTERM);
        }
    }
    // _exit is async-signal-safe; exit(3) is not (stdio flush).
    unsafe {
        libc::_exit(0);
    }
}

fn main() {
    let store = Store::new();
    store.ensure();

    let (uid, gid) = match lookup_child_creds() {
        Some(c) => c,
        None => {
            sys::syslog(3, &format!("supervisor: user {} not found; run install.sh", CHILD_USER));
            eprintln!("omnidd: user {} not found; run install.sh", CHILD_USER);
            exit(1);
        }
    };
    unsafe {
        libc::signal(libc::SIGTERM, on_sigterm as *const () as libc::sighandler_t);
    }

    let mut crashes: VecDeque<u64> = VecDeque::new();
    loop {
        // Self-heal data ownership each cycle (child runs as _omnid).
        let _ = sys::run(
            "/usr/sbin/chown",
            &[
                "-R",
                &format!("{}:{}", CHILD_USER, CHILD_USER),
                "/var/omnid",
                "/etc/omnid",
            ],
        );

        let pid = unsafe { libc::fork() };
        if pid < 0 {
            sys::syslog(3, "supervisor: fork failed");
            exit(1);
        }
        if pid == 0 {
            // server-parent: fresh process from the unpledged supervisor
            // — its own pledge/unveil start clean. Never returns.
            server_parent_main(uid, gid);
            exit(1);
        }
        SERVER_PID.store(pid, Ordering::SeqCst);
        let mut status: i32 = 0;
        unsafe {
            libc::waitpid(pid, &mut status, 0);
        }
        SERVER_PID.store(0, Ordering::SeqCst);

        let now = sys::now();
        crashes.push_back(now);
        while let Some(&t) = crashes.front() {
            if now.saturating_sub(t) > RESPAWN_WINDOW_SECS {
                crashes.pop_front();
            } else {
                break;
            }
        }
        if crashes.len() > MAX_RESPAWNS_IN_WINDOW {
            sys::syslog(2, "supervisor: child keeps crashing; giving up (MANUAL attention required)");
            exit(1);
        }
        sys::syslog(4, &format!("supervisor: respawning (crash {} in window)", crashes.len()));
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
}

fn lookup_child_creds() -> Option<(u32, u32)> {
    let cname = CString::new(CHILD_USER).ok()?;
    let pw = unsafe { libc::getpwnam(cname.as_ptr()) };
    if pw.is_null() {
        return None;
    }
    unsafe { Some(((*pw).pw_uid, (*pw).pw_gid)) }
}

/// The server-parent (root): fork the child from a CLEAN (this) process
/// FIRST, then pledge itself, then serve RPC. On child exit, exit(0) —
/// the supervisor forks a fresh server-parent (which can fork a clean
/// child again).
fn server_parent_main(uid: u32, gid: u32) {
    let mut fds: [RawFd; 2] = [0, 0];
    if unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
            fds.as_mut_ptr(),
        )
    } != 0
    {
        sys::syslog(3, "server-parent: socketpair failed");
        exit(1);
    }
    let (parent_fd, child_fd) = (fds[0], fds[1]);
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        sys::syslog(3, "server-parent: fork failed");
        exit(1);
    }
    if pid == 0 {
        unsafe { libc::close(parent_fd) };
        run_child(child_fd);
        exit(0);
    }
    // This process hardens only AFTER the child was forked clean.
    unsafe { libc::close(child_fd) };
    if let Err(e) = sys::harden_parent() {
        sys::syslog(2, &format!("server-parent: harden failed: {}", e));
        unsafe {
            libc::kill(pid, libc::SIGTERM);
        }
        exit(1);
    }

    serve_parent(parent_fd, uid, gid);
    let mut status: i32 = 0;
    unsafe {
        libc::waitpid(pid, &mut status, 0);
    }
    // Child gone: exit so the supervisor respawns the whole pair from
    // clean processes (a fork from this pledged process could never
    // re-establish the child's wider unveil — pledge/unveil inherit).
    exit(0);
}

/// The privileged server: read one request line, validate, dispatch,
/// respond. Returns when the child goes away (EOF).
fn serve_parent(fd: RawFd, uid: u32, gid: u32) {
    let stream = unsafe { UnixStream::from_raw_fd(fd) };
    let mut writer = match stream.try_clone() {
        Ok(w) => w,
        Err(_) => return,
    };
    let reader = BufReader::new(stream);
    for line in reader.lines() {
        let line = match line {
            Ok(l) => l,
            Err(_) => break, // child died
        };
        let rsp: PrivRsp = match serde_json::from_str(line.trim()) {
            Ok(req) => privsep::dispatch(req, uid, gid),
            Err(e) => PrivRsp::Error {
                detail: format!("bad request: {}", e),
            },
        };
        let wire = match serde_json::to_string(&rsp) {
            Ok(w) => w,
            Err(_) => break,
        };
        if writer.write_all(format!("{}\n", wire).as_bytes()).is_err() {
            break;
        }
    }
}

/// The unprivileged process: bootstrap, drop privileges, then run the
/// whole control plane (this is everything the v0.1/v0.2 daemon was).
fn run_child(fd: RawFd) {
    let rpc = RpcOps::from_raw_fd(fd);

    // Bootstrap: the parent hands over the creds to drop to.
    let (uid, gid) = match rpc.bootstrap() {
        Ok(c) => c,
        Err(e) => {
            sys::syslog(3, &format!("child: bootstrap failed: {}", e));
            exit(1);
        }
    };
    // Drop privileges (OpenBSD order: groups, gid, uid; fatal on error).
    unsafe {
        if libc::setgroups(0, std::ptr::null()) != 0 || libc::setgid(gid) != 0 || libc::setuid(uid) != 0 {
            sys::syslog(2, "child: privilege drop failed");
            exit(1);
        }
    }
    // Install the RPC ops, then lock down. From here on this process
    // can never exec anything or touch the kernel's network state
    // directly — everything goes through the parent.
    ops::init(Box::new(rpc));
    if let Err(e) = sys::harden_child() {
        sys::syslog(2, &format!("child: harden failed: {}", e));
        exit(1);
    }
    sys::syslog(
        6,
        &format!("child: running as uid {} (no exec / no inet / no route)", uid),
    );

    let store = Store::new();
    store.ensure();

    // Refuse to double-start.
    if store.sock.exists() {
        if UnixStream::connect(&store.sock).is_ok() {
            sys::syslog(3, "child: another daemon already listening; exiting");
            exit(1);
        }
        let _ = fs::remove_file(&store.sock);
    }

    // v0.1 layout migration.
    if store.migrate() {
        sys::syslog(6, "child: migrated committed config to /var/omnid/committed.conf");
    }

    // Crash recovery: leftover WAL = interrupted commit.
    let rec = txn::crash_recovery(&store);
    sys::syslog(6, &format!("child: up; recovery: {}", rec));

    // Continuous drift enforcement (kqueue watcher).
    omnid::watcher::spawn(store.clone());

    // Confirm-timer thread: pending.json is the source of truth. Also
    // the parent liveness watchdog: if the parent dies, this process
    // must not linger as an orphan.
    {
        let s = store.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(std::time::Duration::from_secs(1));
            if let Ok(Some(p)) = s.read_pending() {
                if p.deadline <= sys::now() {
                    let r = txn::expiry_revert(&s);
                    sys::syslog(6, &format!("child: expiry handling: {}", r));
                }
            }
            if ops::get().ping().is_err() {
                sys::syslog(4, "child: parent unreachable; exiting (no orphan)");
                exit(0);
            }
        });
    }

    let listener = match UnixListener::bind(&store.sock) {
        Ok(l) => l,
        Err(e) => {
            sys::syslog(3, &format!("child: bind {}: {}", store.sock.display(), e));
            exit(1);
        }
    };
    let _ = fs::set_permissions(&store.sock, fs::Permissions::from_mode(0o600));

    for conn in &listener {
        match conn {
            Ok(stream) => handle(stream, &store),
            Err(e) => sys::syslog(4, &format!("child: accept: {}", e)),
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
