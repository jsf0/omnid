//! omnidd — the resident control-plane daemon, a three-process tree
//! (OpenSSH-style privilege separation, arranged per OpenBSD pledge
//! semantics — pledge and unveil are INHERITED across fork, so every
//! generation must be forked from a clean process before its parent
//! pledges):
//!
//!   supervisor (root, unpledged)         — forks/respawns, waitpid
//!   ├─ server-parent (root, pledged      — typed imsg dispatch,
//!   │    "stdio rpath wpath cpath        execs pfctl/ifconfig/route/
//!   │    exec proc inet route unix        dhcpd/unbound/pgrep/pkill/
//!   │    ps sendfd id getpw dns",        wg(8) — WireGuard secrets
//!   │    unveil: those + /var/empty      travel as 0600 FILES it
//!   │    + /var/unbound + resolv.conf    reads, never as argv)
//!   │   └─ child (_omnid user, pledged   — UDS listener + client
//!   │        "stdio rpath wpath cpath      protocol, TOML + tool-output
//!   │        unix flock fattr" — NO exec,  parsing, store, watcher,
//!   │        NO inet, NO route)            timer; forked from clean
//!   │                                       server-parent, then drops
//!   │                                       privileges and hardens
//!   └─ sysctl-setter (root, unpledged)  — serves sysctl get/set for
//!        ANY lexically-valid knob (v0.6.1), forked from the clean
//!        supervisor alongside the server-parent. Unpledged by
//!        NECESSITY: kern_pledge.c pledge_sysctl() rejects every
//!        sysctl(2) write and every read outside a few kern/vm mibs,
//!        and sysctl(8) cannot be exec'd from the veiled parent (it
//!        self-unveils /dev "r"). The setter re-validates every
//!        request with the SAME lexical rules as the model and the
//!        parent, then execs sysctl(8) — the authoritative name
//!        resolver and type parser — with a single `name=value`
//!        argv. Its surface is bounded by those lexical rules, which
//!        is the argv-injection discipline, not a knob whitelist.
//!
//! Lifecycle: the child exits when the server-parent dies (liveness
//! ping), the server-parent exits when the child dies (EOF on the
//! socketpair), and the setter exits when its peer (the parent) goes
//! away; the supervisor kills any survivor and forks a fresh
//! generation. Crash-rate limiting lives in the supervisor. A child
//! crash is survivable because all transaction state is on disk
//! (pending deadlines, crash recovery converge the box to known-good
//! automatically).

use omnid::ops::{self, RpcOps};
use omnid::privsep::{self, PrivReq, PrivRsp};
use omnid::proto;
use omnid::store::Store;
use omnid::event::{self, Sev};
use omnid::sys;
use omnid::txn;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::ffi::CString;
use std::fs;
use std::io::{BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::{FromRawFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::process::exit;
use std::sync::atomic::{AtomicI32, Ordering};

const CHILD_USER: &str = "_omnid";
const RESPAWN_WINDOW_SECS: u64 = 300;
const MAX_RESPAWNS_IN_WINDOW: usize = 5;
/// Audit M4: cap on one protocol line over the internal privileged
/// channels (child->parent, parent->setter). Requests are small; a
/// compromised child must not be able to OOM the root parent with an
/// endless line.
const MAX_PRIV_LINE: usize = 1 << 20; // 1 MiB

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
    // v2.0 spark-core: elaborate the proved Ada runtime BEFORE privilege
    // separation and pledge (idempotent; wrappers also self-initialize).
    #[cfg(feature = "spark-core")]
    omnid::spark_glue::ensure_init();

    // Security-audit fix (H2/H3): tighten the umask BEFORE any fork or
    // bind so every child inherits it. This closes the world-readable
    // windows on (a) UnixListener::bind, which takes no mode argument
    // (the socket would sit at 0666&~umask until the explicit chmod),
    // and (b) any file created before its explicit chmod. Combined
    // with atomic_write's create-with-mode, no daemon file is ever
    // observable with group/other permission bits.
    unsafe {
        libc::umask(0o077);
    }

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
        // v0.12: the iked artifact must stay root:wheel — iked's
        // parser (check_secrecy) refuses configs owned by anyone
        // else, and the child owns everything under /var/omnid by
        // the line above. Restore it right after (unpledged
        // supervisor; the file exists after the first iked manage).
        let _ = sys::run(
            "/usr/sbin/chown",
            &["root:wheel", "/var/omnid/artifacts/iked.conf"],
        );
        // v0.14.0: the gNMI gateway token is the same class of
        // root-ownership island inside the _omnid tree — the gateway
        // (root process) refuses to serve from a non-root-owned
        // token file, and the recursive chown above would hand the
        // root control plane's key to the unprivileged uid.
        let _ = sys::run(
            "/usr/sbin/chown",
            &["root:wheel", "/var/omnid/gnmi-token"],
        );

        // The parent<->setter socketpair is created BEFORE either fork
        // so both ends are born in clean (unpledged) processes.
        let mut sp_fds: [RawFd; 2] = [0, 0];
        if unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                0,
                sp_fds.as_mut_ptr(),
            )
        } != 0
        {
            sys::syslog(3, "supervisor: socketpair (setter) failed");
            exit(1);
        }
        let (setter_peer_fd, setter_fd) = (sp_fds[0], sp_fds[1]);

        let pid = unsafe { libc::fork() };
        if pid < 0 {
            sys::syslog(3, "supervisor: fork failed");
            exit(1);
        }
        if pid == 0 {
            // server-parent: fresh process from the unpledged supervisor
            // — its own pledge/unveil start clean. Never returns.
            unsafe { libc::close(setter_fd) };
            server_parent_main(uid, gid, setter_peer_fd);
            exit(1);
        }
        // The sysctl-setter: sibling of the server-parent, also forked
        // from the clean supervisor, wired to the parent's socket.
        let setter_pid = unsafe { libc::fork() };
        if setter_pid < 0 {
            sys::syslog(3, "supervisor: fork (setter) failed");
            unsafe {
                libc::kill(pid, libc::SIGTERM);
            }
            exit(1);
        }
        if setter_pid == 0 {
            unsafe { libc::close(setter_peer_fd) };
            sysctl_setter_main(setter_fd);
            exit(0);
        }
        SERVER_PID.store(pid, Ordering::SeqCst);
        unsafe {
            libc::close(setter_peer_fd);
            libc::close(setter_fd);
        }
        let mut status: i32 = 0;
        unsafe {
            libc::waitpid(pid, &mut status, 0);
        }
        // Generation over: tear the setter down with it.
        unsafe {
            libc::kill(setter_pid, libc::SIGTERM);
            libc::waitpid(setter_pid, &mut std::mem::zeroed(), 0);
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
        // Audit M5: NEVER give up permanently. A dead supervisor is a
        // dead router (rc.d does not respawn it), so a 5-crash window
        // used to turn a transient child bug into console-only
        // intervention. The window still bounds the restart rate (the
        // DoS protection the limit existed for) via exponential
        // backoff, and recovery without a human is guaranteed.
        if crashes.len() > MAX_RESPAWNS_IN_WINDOW {
            sys::syslog(
                4,
                &format!("supervisor: {} crashes in window; backing off before respawn", crashes.len()),
            );
        }
        let backoff = std::cmp::min(crashes.len().saturating_sub(1), 6);
        let delay = 1u64 << backoff; // 1s .. 64s
        sys::syslog(4, &format!("supervisor: respawning in {}s (crash {} in window)", delay, crashes.len()));
        std::thread::sleep(std::time::Duration::from_secs(delay));
    }
}

/// The sysctl-setter (v0.6): root, unpledged, deaf except for
/// sysctl requests. Exists because kern_pledge.c pledge_sysctl()
/// rejects EVERY sysctl(2) write (and every read outside a few
/// kern/vm mibs) from any pledged process — the privileged parent
/// cannot set net.inet.ip.forwarding itself — and exec'ing sysctl(8)
/// from the parent is no better: sysctl(8) self-unveils /dev "r",
/// which would grant the parent raw-device reads.
///
/// Protocol: one PrivReq line in, one PrivRsp line out — reusing the
/// existing typed protocol. ONLY SysctlShow/SysctlSet are honored
/// (everything else is rejected), and both are re-validated here:
/// the setter trusts nothing, not even the pledged parent. v0.6.1:
/// names and values are checked against the LEXICAL rules
/// (privsep::valid_sysctl_name/value — shared with the model and
/// the parent's validator), then applied by exec'ing sysctl(8),
/// which resolves any knob name and parses every value type
/// authoritatively; existence is judged from stderr (sysctl(8)
/// exits 0 even on unknown names).
///
/// Exit: EOF on the socket (the parent is gone) — rcctl stop never
/// orphans it.
fn sysctl_setter_main(fd: RawFd) {
    let stream = unsafe { UnixStream::from_raw_fd(fd) };
    let mut writer = match stream.try_clone() {
        Ok(w) => w,
        Err(_) => exit(1),
    };
    let mut reader = BufReader::new(stream);
    loop {
        // Audit M4: cap request lines even on this trusted channel —
        // the line arrives from the parent, which forwards child input.
        let line = match sys::read_line_capped(&mut reader, MAX_PRIV_LINE) {
            Ok(l) => l,
            Err(_) => break, // oversized or unreadable: drop the connection
        };
        let line = match line.trim().to_string() {
            l if l.is_empty() => break, // parent died
            l => l,
        };
        let rsp: PrivRsp = match serde_json::from_str(&line) {
            Ok(PrivReq::SysctlShow { name }) => match privsep::validate(&PrivReq::SysctlShow {
                name: name.clone(),
            }) {
                Ok(()) => match sys::sysctl_get(&name) {
                    Ok(Some(v)) => PrivRsp::Output {
                        code: 0,
                        stdout: v,
                        stderr: String::new(),
                    },
                    Ok(None) => PrivRsp::Output {
                        code: 1,
                        stdout: String::new(),
                        stderr: format!("sysctl: {}: no such knob (or not readable)", name),
                    },
                    Err(e) => PrivRsp::Output {
                        code: 1,
                        stdout: String::new(),
                        stderr: e,
                    },
                },
                Err(e) => PrivRsp::Error { detail: e },
            },
            Ok(PrivReq::SysctlSet { name, value }) => {
                match privsep::validate(&PrivReq::SysctlSet {
                    name: name.clone(),
                    value: value.clone(),
                }) {
                    Ok(()) => match sys::sysctl_set(&name, &value) {
                        Ok(()) => PrivRsp::Output {
                            code: 0,
                            stdout: String::new(),
                            stderr: String::new(),
                        },
                        Err(e) => PrivRsp::Output {
                            code: 1,
                            stdout: String::new(),
                            stderr: e,
                        },
                    },
                    Err(e) => PrivRsp::Error { detail: e },
                }
            }
            Ok(_) => PrivRsp::Error {
                detail: "setter: only sysctl requests are served".to_string(),
            },
            Err(e) => PrivRsp::Error {
                detail: format!("setter: bad request: {}", e),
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
    // Parent gone: exit so rcctl stop never leaves an orphan.
    exit(0);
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
/// child again). `setter_fd` is the privileged sysctl-setter's socket
/// (v0.6) — inherited from the unpledged supervisor; the CHILD never
/// sees it (closed in the child branch of the fork below).
fn server_parent_main(uid: u32, gid: u32, setter_fd: RawFd) {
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
        unsafe {
            libc::close(parent_fd);
            // The child must NEVER hold a direct channel to the
            // privileged setter — it goes through the parent like
            // every other privileged operation.
            libc::close(setter_fd);
        }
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

    serve_parent(parent_fd, setter_fd, uid, gid);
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
/// respond. Returns when the child goes away (EOF). Sysctl requests
/// are forwarded verbatim to the sysctl-setter over `setter_fd` (the
/// setter re-validates them — it trusts nothing, not even this
/// process).
fn serve_parent(fd: RawFd, setter_fd: RawFd, uid: u32, gid: u32) {
    let stream = unsafe { UnixStream::from_raw_fd(fd) };
    let mut writer = match stream.try_clone() {
        Ok(w) => w,
        Err(_) => return,
    };
    let mut reader = BufReader::new(stream);
    let setter = unsafe { UnixStream::from_raw_fd(setter_fd) };
    let mut setter_writer = match setter.try_clone() {
        Ok(w) => w,
        Err(_) => return,
    };
    loop {
        // Audit M4: cap child->parent request lines AT THE READ so an
        // oversized line can never be allocated in the root parent.
        let line = match sys::read_line_capped(&mut reader, MAX_PRIV_LINE) {
            Ok(l) => l,
            Err(_) => break, // oversized or connection error: drop it
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break; // child died
        }
        // Audit M6: route by the TYPED request, never by substring
        // matching the wire line (contains("SysctlSet") misrouted any
        // request whose fields merely contained that text). Sysctl
        // variants are re-serialized for the setter so the forwarded
        // bytes are exactly the parsed, validated request.
        let parsed: PrivReq = match serde_json::from_str(trimmed) {
            Ok(req) => req,
            Err(e) => {
                let rsp = PrivRsp::Error {
                    detail: format!("bad request: {}", e),
                };
                let wire = serde_json::to_string(&rsp).unwrap_or_default();
                if writer.write_all(format!("{}\n", wire).as_bytes()).is_err() {
                    break;
                }
                continue;
            }
        };
        let rsp: PrivRsp = match parsed {
            req @ (PrivReq::SysctlShow { .. } | PrivReq::SysctlSet { .. }) => {
                let wire = match serde_json::to_string(&req) {
                    Ok(w) => w,
                    Err(_) => break,
                };
                let fwd = setter_writer
                    .write_all(format!("{}\n", wire).as_bytes())
                    .and_then(|_| {
                        let mut sr = BufReader::new(setter.try_clone()?);
                        match sys::read_line_capped(&mut sr, MAX_PRIV_LINE) {
                            Ok(n) if !n.trim().is_empty() => Ok(n),
                            _ => Err(std::io::Error::new(
                                std::io::ErrorKind::UnexpectedEof,
                                "setter closed",
                            )),
                        }
                    });
                match fwd {
                    Ok(sline) => serde_json::from_str(sline.trim()).unwrap_or(PrivRsp::Error {
                        detail: "setter: undecodable response".to_string(),
                    }),
                    Err(e) => {
                        sys::syslog(3, &format!("parent: sysctl-setter unreachable: {}", e));
                        break;
                    }
                }
            }
            req => privsep::dispatch(req, uid, gid),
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

    // Audit v0.9.1 I-1: sweep stale atomic-write tmp files left by a
    // crash mid-write (they are 0600, so this is hygiene; run before
    // any writer exists). The wg secret handoff sweep runs at deploy.
    sys::sweep_tmpnew(&store.secrets);
    sys::sweep_tmpnew(&store.artifacts);
    sys::sweep_tmpnew(&store.wal);
    sys::sweep_tmpnew(&store.tmp);
    sys::sweep_tmpnew(&store.conf.parent().unwrap());

    // Refuse to double-start.
    if store.sock.exists() {
        if UnixStream::connect(&store.sock).is_ok() {
            event::emit(Sev::Warn, "DAEMON_DUPLICATE",
                "another daemon is already listening; exiting",
                json!({}));
            exit(1);
        }
        let _ = fs::remove_file(&store.sock);
    }

    // v0.1 layout migration.
    if store.migrate() {
        event::emit(Sev::Info, "MIGRATED",
                "migrated the committed config to /var/omnid/committed.conf",
                json!({}));
    }

    // Crash recovery: leftover WAL = interrupted commit.
    let rec = txn::crash_recovery(&store);
    // v0.13.1 (boot-cycle finding): STARTUP CONVERGE. On a clean boot
    // nothing re-applies the committed config's LIVE state — artifacts
    // persist (pf boot parity via symlinks) but managed interfaces,
    // routes, and daemons do not come back on their own, and the
    // watcher only compares artifact CONTENTS. A power-cycled edge
    // box would sit half-configured (verified live on r1). One full
    // drift sweep with repair at startup closes the gap; idempotent
    // (no events) when the box is already converged.
    let conv = txn::audit(&store, true);
    // Compact the converge result for the event line: drift flags +
    // whether a repair ran (the full JSON is an audit op away).
    let flag = |k: &str| conv.get(k).and_then(|v| v.as_bool()).unwrap_or(false);
    let fixed = conv.get("fixed").and_then(|f| f.get("fixed")).and_then(|v| v.as_bool()).unwrap_or(false);
    let drifted = [
        ("iface", flag("iface_drift")), ("wg", flag("wg_drift")),
        ("route", flag("route_drift")), ("sysctl", flag("sysctl_drift")),
        ("dhcpd", flag("dhcpd_drift")), ("unbound", flag("unbound_drift")),
        ("bgpd", flag("bgpd_drift")), ("iked", flag("iked_drift")),
        ("resolver", flag("resolver_drift")),
    ].iter().filter(|(_, d)| *d).map(|(n, _)| *n).collect::<Vec<&str>>();
    event::emit(Sev::Info, "DAEMON_UP",
        &format!("daemon up; startup recovery: {}; {}", rec,
            if fixed { format!("startup converge repaired drift in: {}", drifted.join("+")) }
            else { "startup converge: already clean".to_string() }),
        json!({"recovered": rec.get("recovered").cloned().unwrap_or(json!(false)),
               "converge_repaired": fixed, "drifted": drifted}));

    // Continuous drift enforcement (kqueue watcher).
    omnid::watcher::spawn(store.clone());

    // Confirm-timer thread: pending.json is the source of truth. Also
    // the parent liveness watchdog: if the parent dies, this process
    // must not linger as an orphan.
    {
        let s = store.clone();
        std::thread::spawn(move || {
            let mut ticks: u64 = 0;
            loop {
                std::thread::sleep(std::time::Duration::from_secs(1));
                ticks += 1;
                match s.read_pending() {
                    Ok(Some(p)) => {
                        if p.deadline <= sys::now() {
                            let r = txn::expiry_revert(&s);
                            sys::syslog(6, &format!("child: expiry handling: {}", r));
                        }
                    }
                    // v1.0.2 (pentest finding): a tampered (non-regular)
                    // or corrupt pending.json DISARMS the commit-confirm
                    // safety net — the 3am contract says that must be
                    // loud, not silent. Rate-limited to once a minute.
                    Err(e) => {
                        if ticks % 60 == 1 {
                            event::emit(Sev::Warn, "PENDING_UNREADABLE",
                                &format!("pending.json unreadable — the commit-confirm safety net is DISABLED until the file is fixed or removed: {}", e),
                                json!({"detail": e}));
                        }
                    }
                    Ok(None) => {}
                }
                if ops::get().ping().is_err() {
                    sys::syslog(4, "child: parent unreachable; exiting (no orphan)");
                    exit(0);
                }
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
    // Audit H2: the socket mode is the primary access control (0600
    // _omnid; root connects via DAC bypass). A chmod failure must be
    // FATAL, not ignored — an unguarded socket hands the full
    // root-equivalent control plane to every local user.
    if let Err(e) = fs::set_permissions(&store.sock, fs::Permissions::from_mode(0o600)) {
        sys::syslog(2, &format!("child: chmod {} 0600 failed: {} — REFUSING to serve", store.sock.display(), e));
        exit(1);
    }
    // Audit M10: prune per-transaction artifact archives left by older
    // versions (they duplicated history blobs and grew unboundedly).
    // The wg key/PSK handoff sweep covers a child that died mid-apply.
    omnid::adapters::prune_txn_archives(&store.artifacts);
    omnid::adapters::wg::sweep_secrets(&store.tmp);

    for conn in &listener {
        match conn {
            Ok(stream) => {
                // Audit M4: serve each client on its own thread so a
                // connected-but-silent client can never block the
                // accept loop (the confirm-timer and watcher threads
                // already prove threads work under the child's pledge).
                let s = store.clone();
                std::thread::spawn(move || handle(stream, &s));
            }
            Err(e) => sys::syslog(4, &format!("child: accept: {}", e)),
        }
    }
}

fn handle(mut stream: UnixStream, store: &Store) {
    // Audit H2: the socket mode gates access via DAC, but DAC alone
    // must not be the whole story — verify the connected uid is root
    // and reject anyone else explicitly.
    if !sys::peer_is_root(&stream) {
        sys::syslog(3, "child: rejecting client (getpeereid: not root)");
        return;
    }
    // Audit M4: bounded patience with a client that connects and then
    // goes silent (killed CLI, network-lost session, hostile local).
    sys::set_socket_timeouts(&stream, 30);
    let resp = match proto::read_msg(&stream) {
        Ok(req) => dispatch(req, store),
        Err(e) => json!({"ok": false, "stage": "protocol", "detail": e}),
    };
    let _ = proto::write_msg(&mut stream, &resp);
}

fn dispatch(req: Value, store: &Store) -> Value {
    let op = req.get("op").and_then(|o| o.as_str()).unwrap_or("").to_string();
    match op.as_str() {
        // v0.13.3 (pentest finding): a present-but-invalid
        // confirm_secs used to be silently treated as "no confirm" —
        // an operator asking for a safety timer got an UNARMED
        // commit instead of an error. Reject it explicitly.
        "commit" => {
            let confirm = match req.get("confirm_secs") {
                None | Some(Value::Null) => None,
                Some(v) => match v.as_u64() {
                    Some(n) => Some(n),
                    None => {
                        return json!({"ok": false, "stage": "confirm",
                            "detail": "confirm_secs must be a non-negative integer (seconds)"});
                    }
                },
            };
            txn::commit(store, confirm, req.get("comment").and_then(|v| v.as_str()).unwrap_or(""))
        }
        "confirm" => txn::confirm(store),
        // v1.0.1 (pentest finding): the same presence-vs-invalid
        // discipline as confirm_secs (v0.13.3). A present-but-
        // invalid n used to silently become the None path — i.e.
        // "revert the pending commit" — instead of failing loud.
        "rollback" => {
            let n = match req.get("n") {
                None | Some(Value::Null) => None,
                Some(v) => match v.as_u64() {
                    Some(n) => Some(n),
                    None => {
                        return json!({"ok": false, "stage": "rollback",
                            "detail": "n must be a non-negative integer (commits to revert)"});
                    }
                },
            };
            txn::rollback(store, n)
        }
        "check" => txn::check(store),
        // v0.13.5 (gNMI northbound): the committed + candidate blobs
        // for the gateway's Get(/config) surface — EMBEDDED secret
        // values are redacted (same rules as diff): reads must never
        // disclose values; pushes carry them through the root-only
        // transport into `load`, which never echoes content.
        "config" => {
            let committed = store.read_committed().unwrap_or_default();
            let candidate = store.read_candidate().unwrap_or_default();
            json!({"ok": true,
                   "committed": txn::redact_secrets(&committed),
                   "candidate": txn::redact_secrets(&candidate)})
        }
        "diff" => txn::diff(store),
        "status" => txn::status(store),
        "history" => txn::history(store),
        "audit" => txn::audit(store, req.get("fix").and_then(|v| v.as_bool()).unwrap_or(false)),
        "load" => txn::load(store, req.get("content").and_then(|v| v.as_str()).unwrap_or("")),
        // v0.9.0: managed secret store. Values arrive over the
        // root-only socket (two-gate auth, same trust as `load`) and
        // are written 0600 by the child; content is never echoed
        // back by any op.
        "secret_set" => {
            let name = req.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let content = req.get("content").and_then(|v| v.as_str()).unwrap_or("");
            match store.secret_path(name) {
                Ok(path) => {
                    if content.trim().is_empty() {
                        json!({"ok": false, "stage": "secret", "detail": "refusing to store an empty secret"})
                    } else if content.len() > 4096 {
                        json!({"ok": false, "stage": "secret", "detail": "secret too large (max 4096 bytes)"})
                    } else {
                        match sys::atomic_write(&path, content, 0o600) {
                            Ok(()) => {
                                event::emit(Sev::Info, "SECRET_SET",
                                    &format!("secret '{}' stored ({} bytes); rotate-dependent configs re-resolve at next commit or repair", name, content.trim().len()),
                                    json!({"name": name, "bytes": content.trim().len()}));
                                json!({"ok": true, "name": name, "bytes": content.trim().len()})
                            }
                            Err(e) => json!({"ok": false, "stage": "secret", "detail": e}),
                        }
                    }
                }
                Err(e) => json!({"ok": false, "stage": "secret", "detail": e}),
            }
        }
        "secret_ls" => {
            let mut names = Vec::new();
            if let Ok(rd) = std::fs::read_dir(&store.secrets) {
                for e in rd.flatten() {
                    let n = e.file_name().to_string_lossy().to_string();
                    let bytes = e.metadata().map(|m| m.len()).unwrap_or(0);
                    names.push(json!({"name": n, "bytes": bytes}));
                }
            }
            names.sort_by_key(|v| v["name"].as_str().unwrap_or("").to_string());
            json!({"ok": true, "secrets": names})
        }
        "secret_rm" => {
            let name = req.get("name").and_then(|v| v.as_str()).unwrap_or("");
            match store.secret_path(name) {
                Ok(path) => match std::fs::remove_file(&path) {
                    Ok(()) => {
                        event::emit(Sev::Info, "SECRET_RM",
                            &format!("secret '{}' removed; configs referencing it will fail closed at next generate", name),
                            json!({"name": name}));
                        json!({"ok": true, "removed": name})
                    }
                    Err(e) => json!({"ok": false, "stage": "secret", "detail": format!("remove {}: {}", name, e)}),
                },
                Err(e) => json!({"ok": false, "stage": "secret", "detail": e}),
            }
        }
        // v0.13.1: diagnostic — dump the hash-universe preimage so
        // "status says live != committed" is answerable with evidence
        // instead of guesswork (all components are secret-free).
        // v0.13.1: diagnostic — dump the hash-universe preimage so
        // "status says live != committed" is answerable with evidence
        // instead of guesswork (all components are secret-free).
        "debug_hash" => {
            use omnid::adapters;
            let st = store.read_state().ok().flatten();
            let committed = store.read_committed().unwrap_or_default();
            let (ui, uw, up) = match &st {
                Some(s) if !s.universe_ifaces.is_empty()
                    || !s.universe_prefixes.is_empty()
                    || !s.universe_wg.is_empty() =>
                {
                    (s.universe_ifaces.clone(), s.universe_wg.clone(), s.universe_prefixes.clone())
                }
                _ => {
                    let cfg = omnid::txn::parse_cfg(&committed)
                        .unwrap_or_else(|_| omnid::model::Config::empty());
                    let old = omnid::model::Config::parse(&committed)
                        .unwrap_or_else(|_| omnid::model::Config::empty());
                    let (i, w, p) = adapters::universe(&cfg, &old);
                    (i, w, p)
                }
            };
            let sp = omnid::txn::store_paths(store);
            match adapters::hash_universe_preimage(&ui, &uw, &up, &sp) {
                Ok(pre) => json!({"ok": true, "preimage": pre,
                    "live_sha": omnid::sys::sha256_hex(&pre),
                    "recorded_sha": st.as_ref().map(|s| s.state_hash.clone())}),
                Err(e) => json!({"ok": false, "stage": "debug_hash", "detail": e}),
            }
        }
        // v0.13: read the structured event log (3am triage path).
        "log" => {
            let n = req.get("n").and_then(|v| v.as_u64()).unwrap_or(25) as usize;
            let min_sev = req.get("min_sev").and_then(|v| v.as_str()).and_then(event::Sev::from_name);
            let raw = req.get("json").and_then(|v| v.as_bool()).unwrap_or(false);
            match event::tail(n, min_sev, raw) {
                Ok(lines) => json!({"ok": true, "lines": lines}),
                Err(e) => json!({"ok": false, "stage": "log", "detail": e}),
            }
        }
        _ => json!({"ok": false, "stage": "dispatch", "detail": format!("unknown op {:?}", op)}),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_store() -> Store {
        let dir = std::env::temp_dir().join(format!(
            "omnid-dispatch-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let s = Store::at(dir.clone());
        s.ensure();
        s
    }

    /// v1.0.1 (pentest finding): the confirm_secs discipline (v0.13.3)
    /// applied to rollback — a present-but-invalid n must fail loud,
    /// not silently become the None path ("revert the pending commit").
    #[test]
    fn rollback_rejects_wrong_typed_n() {
        let s = test_store();
        for bad in [
            serde_json::json!("1"),
            serde_json::json!(-1),
            serde_json::json!(1e30),
            serde_json::json!(true),
        ] {
            let r = dispatch(serde_json::json!({"op": "rollback", "n": bad}), &s);
            assert_eq!(
                r.get("stage").and_then(|v| v.as_str()),
                Some("rollback"),
                "wrong-typed n={bad} must be rejected at dispatch, got: {r}"
            );
            assert!(!r.get("ok").and_then(|v| v.as_bool()).unwrap_or(true));
        }
        // absent n stays the legal "revert pending" form (clean error
        // when nothing is pending)
        let r = dispatch(serde_json::json!({"op": "rollback"}), &s);
        assert!(!r.get("ok").and_then(|v| v.as_bool()).unwrap_or(true));
        let _ = std::fs::remove_dir_all(s.hist_dir.parent().unwrap());
    }
}
