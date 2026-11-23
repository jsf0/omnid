//! System primitives: process execution, hashing, atomic file writes,
//! syslog, and best-effort OpenBSD hardening (unveil + pledge).

use std::fs;
use std::io::{BufRead, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

pub const PFCTL: &str = "/sbin/pfctl";

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

/// Run a command, capture (exit_code, stdout, stderr).
pub fn run(cmd: &str, args: &[&str]) -> Result<(i32, String, String), String> {
    let out = Command::new(cmd)
        .args(args)
        .output()
        .map_err(|e| format!("exec {}: {}", cmd, e))?;
    let code = out.status.code().unwrap_or(-1);
    Ok((
        code,
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    ))
}

pub fn sha256_hex(data: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(data.as_bytes());
    let d = h.finalize();
    let mut s = String::with_capacity(64);
    for b in d.iter() {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

/// Read one line, refusing to allocate beyond `cap` bytes (audit M4:
/// a hostile or hung peer must not be able to OOM the reader with an
/// endless line). A line truncated by the cap (no trailing newline at
/// exactly the limit) is a protocol violation, not a short read.
pub fn read_line_capped<R: std::io::BufRead>(r: &mut R, cap: usize) -> std::io::Result<String> {
    let mut line = String::new();
    let mut limited = std::io::Read::take(&mut *r, cap as u64);
    let n = limited.read_line(&mut line)?;
    if n as usize >= cap && !line.ends_with('\n') {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "request line exceeds the size cap",
        ));
    }
    Ok(line)
}

/// Best-effort SO_RCVTIMEO/SO_SNDTIMEO on an accepted client stream
/// (audit M4: a connected-but-silent client must not hold the daemon
/// forever). Failures are ignored: connection handling is threaded, so
/// a timeout is resilience, not correctness.
#[cfg(target_os = "openbsd")]
pub fn set_socket_timeouts(stream: &std::os::unix::net::UnixStream, secs: u64) {
    use std::os::unix::io::AsRawFd;
    let fd = stream.as_raw_fd();
    let tv = libc::timeval {
        tv_sec: secs as libc::time_t,
        tv_usec: 0,
    };
    unsafe {
        let p = &tv as *const libc::timeval as *const libc::c_void;
        let len = std::mem::size_of::<libc::timeval>() as libc::socklen_t;
        let _ = libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVTIMEO, p, len);
        let _ = libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_SNDTIMEO, p, len);
    }
}

#[cfg(not(target_os = "openbsd"))]
pub fn set_socket_timeouts(_stream: &std::os::unix::net::UnixStream, _secs: u64) {}

/// Audit H2: on OpenBSD, verify the peer of an accepted control-plane
/// connection is root. The 0600 socket already gates access via DAC,
/// but DAC is the ONLY gate today — this makes a chmod failure or a
/// future mode mistake non-exploitable instead of silently fatal.
#[cfg(target_os = "openbsd")]
pub fn peer_is_root(stream: &std::os::unix::net::UnixStream) -> bool {
    use std::os::unix::io::AsRawFd;
    let mut uid: libc::uid_t = 0;
    let mut gid: libc::gid_t = 0;
    unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) == 0 && uid == 0 }
}

/// v0.13.2 (self-audit): the non-OpenBSD fallback used to return
/// true unconditionally — a silent no-op auth gate on any port. Every
/// Unix we build for has a peer-credential lookup; use it instead of
/// weakening the gate to "trusted" outside OpenBSD.
#[cfg(not(target_os = "openbsd"))]
pub fn peer_is_root(stream: &std::os::unix::net::UnixStream) -> bool {
    use std::os::unix::io::AsRawFd;
    // Linux ucred (SO_PEERCRED); other Unices at least fail closed.
    #[cfg(target_os = "linux")]
    {
        #[repr(C)]
        struct Ucred {
            pid: i32,
            uid: libc::uid_t,
            gid: libc::gid_t,
        }
        let mut cred = Ucred { pid: 0, uid: 0, gid: 0 };
        let mut len = std::mem::size_of::<Ucred>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                &mut cred as *mut Ucred as *mut libc::c_void,
                &mut len,
            )
        };
        rc == 0 && cred.uid == 0
    }
    #[cfg(not(target_os = "linux"))]
    {
        false // unknown platform: fail closed
    }
}

/// Atomic durable write: temp file in the same directory, fsync, chmod,
/// rename. A reader (or a daemon loading the file) can never observe a
/// partial file.
///
/// SECURITY: the temp file is created with the FINAL mode from the
/// first syscall (OpenOptions mode is masked only by the process
/// umask, and the supervisor sets umask 077 before any fork), so a
/// secret-bearing artifact (wg key files, committed config with wg
/// private keys / wpakeys) is never observable world-readable in the
/// create→chmod window — the audit's H3 race.
///
/// Audit v0.9.1 M-1: the parent must never allocate unbounded memory
/// for a child-supplied file (a compromised child can plant an
/// arbitrarily large file in its own /var/omnid tree). Read at most
/// `cap` bytes, refusing the file if it is even one byte larger —
/// real artifacts and resolv.conf seeds are under 1 KiB.
pub fn read_file_capped(path: &Path, cap: usize) -> Result<String, String> {
    let mut f = fs::File::open(path).map_err(|e| format!("read {}: {}", path.display(), e))?;
    let mut buf = Vec::new();
    let mut limited = std::io::Read::take(&mut f, cap as u64 + 1);
    std::io::Read::read_to_end(&mut limited, &mut buf)
        .map_err(|e| format!("read {}: {}", path.display(), e))?;
    if buf.len() > cap {
        return Err(format!("read {}: file exceeds the {} byte cap", path.display(), cap));
    }
    String::from_utf8(buf).map_err(|e| format!("read {}: not UTF-8: {}", path.display(), e))
}

/// v1.0.2 (pentest finding): child-side reads of daemon-owned state
/// must never open a planted FIFO/socket — a plain open(O_RDONLY) on
/// a FIFO with no writer BLOCKS FOREVER. Live-proven on r1: planted
/// FIFOs at the pf artifact, pending.json and a wg secret file each
/// wedged the audit/confirm/commit handler thread while it HELD the
/// control-plane flock (write plane LOCK-HELD until restart), and
/// the confirm-timer and watcher threads die silently. The planted
/// files also survive restarts, so the wedge recurs at every boot.
///
/// O_NONBLOCK makes the open of a FIFO succeed instantly; fstat then
/// requires a REGULAR file, fail-closed for everything else (the
/// watcher/drift consumers then see drift and self-heal by
/// regenerating the artifact). Ok(None) = file absent (ENOENT).
pub fn read_regfile<P: AsRef<Path>>(path: P) -> Result<Option<String>, String> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::FromRawFd;
    let path = path.as_ref();
    let c = match std::ffi::CString::new(path.as_os_str().as_bytes()) {
        Ok(c) => c,
        Err(_) => return Err(format!("read {}: bad path", path.display())),
    };
    let fd = unsafe { libc::open(c.as_ptr(), libc::O_RDONLY | libc::O_NONBLOCK) };
    if fd < 0 {
        let e = std::io::Error::last_os_error();
        if e.kind() == std::io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(format!("open {}: {}", path.display(), e));
    }
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        unsafe { libc::close(fd) };
        return Err(format!("stat {}: {}", path.display(), std::io::Error::last_os_error()));
    }
    if st.st_mode & libc::S_IFMT != libc::S_IFREG {
        unsafe { libc::close(fd) };
        return Err(format!(
            "{}: not a regular file (planted FIFO/socket/directory refused)",
            path.display()
        ));
    }
    let mut f = unsafe { std::fs::File::from_raw_fd(fd) };
    let mut s = String::new();
    match std::io::Read::read_to_string(&mut f, &mut s) {
        Ok(_) => Ok(Some(s)),
        Err(e) => Err(format!("read {}: {}", path.display(), e)),
    }
}

/// Guarded drift-comparison read: the file content, or "" when it is
/// absent, non-regular (planted FIFO etc.) or unreadable. The empty
/// string reads as drift so the watcher/audit --fix REGENERATES the
/// artifact — the v0.13.3 self-heal pattern, now safe against the
/// block.
pub fn read_file_or_default<P: AsRef<Path>>(path: P) -> String {
    read_regfile(path).ok().flatten().unwrap_or_default()
}

/// One-time tmp counter for atomic_write: names must be unique per
/// PROCESS so two same-stem targets (a.key / a.conf — the old
/// with_extension("tmp.new") mapped both to a.tmp.new) and any
/// concurrent writers can never share a tmp file (audit v0.9.1 L-1).
static TMPNEW_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Sweep stale atomic-write tmp files (`*.tmpnew-*`) left by a crash
/// mid-write (audit v0.9.1 I-1). Called at child startup, before any
/// concurrent writer exists; files are 0600 so this is hygiene, not a
/// leak fix.
pub fn sweep_tmpnew(dir: &Path) {
    if let Ok(rd) = fs::read_dir(dir) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if name.contains(".tmpnew-") {
                let _ = fs::remove_file(e.path());
            }
        }
    }
}

/// Atomically replace `path` with `content` created at `mode`
/// (audits H3 + v0.9.1 L-1/L-2):
/// - tmp name is UNIQUE per process and call (`<name>.tmpnew-<pid>-<n>`)
///   — same-stem targets can never collide, concurrent writers never
///   share a tmp file;
/// - `create_new` (O_EXCL): a pre-existing or planted file at the tmp
///   path is REFUSED, not truncated — so the mode is always enforced
///   at creation and a symlink plant can never be followed. A stale
///   tmp from a crashed writer is unlinked and retried once;
/// - the tmp is fsynced BEFORE the rename, and the rename itself is
///   made durable by fsyncing the containing directory after it
///   (fsync(2): "should be used by programs that require a file to be
///   in a known state, for example, in building a simple transaction
///   facility" — omnid is one, and a rename that loses committed.conf
///   or the WAL across power loss would silently break crash
///   recovery);
/// - on any failure the tmp is removed (crash leftovers are covered
///   by sweep_tmpnew at startup).
///
/// NOTE: parent directories are NOT created here — all runtime parents
/// are pre-created by Store::ensure() (before pledge/unveil are applied).
/// Under a tight unveil set, mkdir of pre-existing system dirs is a
/// spurious EPERM, and we never need it at runtime anyway.
pub fn atomic_write(path: &Path, content: &str, mode: u32) -> Result<(), String> {
    use std::sync::atomic::Ordering;
    let fname = path
        .file_name()
        .ok_or_else(|| format!("bad path {}", path.display()))?
        .to_string_lossy()
        .to_string();
    let dir = path
        .parent()
        .ok_or_else(|| format!("bad path {}", path.display()))?
        .to_path_buf();
    let tmp = dir.join(format!(
        "{}.tmpnew-{}-{}",
        fname,
        std::process::id(),
        TMPNEW_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    match atomic_write_inner(&tmp, content, mode)
        .and_then(|()| fs::rename(&tmp, path).map_err(|e| format!("rename to {}: {}", path.display(), e)))
        .and_then(|()| fsync_dir(&dir))
    {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e)
        }
    }
}

/// fsync the containing directory so a completed rename(2) is itself
/// durable: the file fsync alone does not persist the directory
/// entry that the rename changed. Failure is fatal like any other
/// write error — a caller told "atomic durable write" must be able
/// to trust it.
fn fsync_dir(dir: &Path) -> Result<(), String> {
    fs::File::open(dir)
        .map_err(|e| format!("open dir {}: {}", dir.display(), e))?
        .sync_all()
        .map_err(|e| format!("fsync dir {}: {}", dir.display(), e))
}

fn atomic_write_inner(tmp: &Path, content: &str, mode: u32) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true).mode(mode);
    let mut f = match opts.open(tmp) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            // A stale tmp from a crashed writer (sweep usually removes
            // these at startup; this covers the rare live collision).
            let _ = fs::remove_file(tmp);
            opts.open(tmp).map_err(|e| format!("create {}: {}", tmp.display(), e))?
        }
        Err(e) => return Err(format!("create {}: {}", tmp.display(), e)),
    };
    f.write_all(content.as_bytes())
        .map_err(|e| format!("write {}: {}", tmp.display(), e))?;
    f.sync_all()
        .map_err(|e| format!("fsync {}: {}", tmp.display(), e))?;
    fs::set_permissions(tmp, fs::Permissions::from_mode(mode))
        .map_err(|e| format!("chmod {}: {}", tmp.display(), e))?;
    Ok(())
}

#[cfg(target_os = "openbsd")]
pub fn syslog(level: i32, msg: &str) {
    use std::ffi::CString;
    unsafe {
        let ident = CString::new("omnid").unwrap();
        libc::openlog(ident.as_ptr(), libc::LOG_PID, libc::LOG_DAEMON);
        let m = CString::new(msg.replace('\0', " ")).unwrap();
        libc::syslog(level, m.as_ptr());
        libc::closelog();
    }
}

#[cfg(not(target_os = "openbsd"))]
pub fn syslog(level: i32, msg: &str) {
    let tag = match level {
        l if l <= 2 => "CRIT",
        3 => "ERR",
        4 => "WARN",
        6 => "INFO",
        _ => "NOTE",
    };
    eprintln!("omnid[{}]: {}", tag, msg);
}

/// Path to sysctl(8) (OpenBSD base system).
pub const SYSCTL: &str = "/sbin/sysctl";

/// Path to wg(8) (wireguard-tools package — the ONE dependency omnid
/// takes, and the only file-based way to apply WireGuard secrets:
/// wg(8) reads private keys and PSKs from files so they never appear
/// in ps(1) argv, which ifconfig(8)'s wgkey/wgpsk verbs cannot avoid).
pub const WG: &str = "/usr/local/bin/wg";

/// Sysctl access via exec of sysctl(8) (v0.6.1).
///
/// OpenBSD has NO sysctlnametomib(3) (that is a FreeBSD interface) —
/// sysctl(8) resolves names via tables compiled in from the kernel
/// headers, so exec'ing it is the only authoritative name resolver,
/// and it applies the kernel's own parsing for non-integer knob types
/// (strings, lists) with the kernel's own errors for unknown names.
///
/// Where these helpers may run:
/// - NOT from any pledged process: kern_pledge.c pledge_sysctl()
///   rejects every sysctl(2) write, and exec is not available to the
///   unprivileged child at all.
/// - NOT from the privileged parent: sysctl(8) self-unveils /dev "r"
///   (and reads /var/run/dev.db), and an exec'd child inherits the
///   parent's locked veil — that raw-device grant is exactly what the
///   parent must never hold.
/// - ONLY from the sysctl-setter (root, unpledged), which re-validates
///   every request lexically before exec'ing (see
///   privsep::valid_sysctl_name / valid_sysctl_value — the same rules
///   the model and the parent's validator enforce). The boot path is
///   the semantic backstop: rc applies the /etc/sysctl.conf artifact
///   with `sysctl -f` unpledged before netstart, so live and boot
///   accept the same set of knobs.
///
/// Exit-code semantics (verified on 8.0): sysctl(8) exits 0 even for
/// UNKNOWN names — the error text goes to stderr — so existence and
/// success are judged from stderr, never from the exit code alone.
pub fn sysctl_get(name: &str) -> Result<Option<String>, String> {
    let (code, out, err) = run(SYSCTL, &["-n", name])?;
    if !err.trim().is_empty() {
        // Unknown name, or a knob whose value is not readable
        // (write-only): the authoritative error text is on stderr.
        return Ok(None);
    }
    if code != 0 {
        return Err(format!("sysctl -n {}: exit {}", name, code));
    }
    Ok(Some(out.trim_end_matches('\n').to_string()))
}

/// Set one knob: single argv element `name=value` (sysctl(8) syntax —
/// name and value are never separate argv, so no flag confusion is
/// possible; the value is additionally lexically validated upstream).
pub fn sysctl_set(name: &str, value: &str) -> Result<(), String> {
    let arg = format!("{}={}", name, value);
    let (code, _out, err) = run(SYSCTL, &[&arg])?;
    let err = err.trim();
    if code != 0 || !err.is_empty() {
        return Err(if err.is_empty() {
            format!("sysctl {}: exit {}", arg, code)
        } else {
            err.to_string()
        });
    }
    Ok(())
}

/// Read /etc/resolv.conf (parent side; file-level unveil is
/// name-matched so a resolvd-renamed file still matches).
#[cfg(target_os = "openbsd")]
pub fn resolv_read() -> Result<String, String> {
    std::fs::read_to_string("/etc/resolv.conf").map_err(|e| format!("read /etc/resolv.conf: {}", e))
}

/// Write /etc/resolv.conf in place (O_TRUNC, no rename: renaming into
/// /etc would require granting create on /etc — deliberately not
/// held; a torn read window of microseconds is acceptable for a file
/// consumed per res_init).
#[cfg(target_os = "openbsd")]
pub fn resolv_write(content: &str) -> Result<(), String> {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open("/etc/resolv.conf")
        .map_err(|e| format!("open /etc/resolv.conf: {}", e))?;
    f.write_all(content.as_bytes())
        .and_then(|_| f.sync_all())
        .map_err(|e| format!("write /etc/resolv.conf: {}", e))
}

#[cfg(not(target_os = "openbsd"))]
pub fn resolv_read() -> Result<String, String> {
    Err("resolv requires OpenBSD".to_string())
}

#[cfg(not(target_os = "openbsd"))]
pub fn resolv_write(_content: &str) -> Result<(), String> {
    Err("resolv requires OpenBSD".to_string())
}

/// iked artifact paths — PARENT-owned end to end (v0.12). iked's
/// parser (parse.y check_secrecy) refuses config files not owned by
/// root or the parsing user, and the parser runs as root at start AND
/// on every ikectl reload, so the artifact must be root:wheel 0600
/// forever — the _omnid child can neither write nor read it. The
/// parent therefore owns the artifact (in-place write, the
/// /etc/resolv.conf pattern — no tmp+rename, which would re-own the
/// file to the writer) and the validate tmp file the same way.
pub const IKED_ARTIFACT: &str = "/var/omnid/artifacts/iked.conf";
pub const IKED_VALIDATE_TMP: &str = "/var/omnid/tmp/iked-validate.conf";

/// Write the parent-owned iked validate file (0600 root) and return
/// its path for `iked -n -f`.
pub fn iked_validate_write(content: &str) -> Result<String, String> {
    iked_root_write(IKED_VALIDATE_TMP, content)?;
    Ok(IKED_VALIDATE_TMP.to_string())
}

/// Install the artifact content in place (root:wheel 0600 — the
/// file already exists root-owned from install.sh; O_TRUNC + fsync).
pub fn iked_artifact_write(content: &str) -> Result<(), String> {
    iked_root_write(IKED_ARTIFACT, content)
}

/// Read the installed artifact back (for drift/verify in the child).
/// v0.13.3: refuse non-regular files — the artifact lives in an
/// _omnid-writable directory, and a planted FIFO blocks open(2)
/// forever (pentest-proven parent wedge).
pub fn iked_artifact_read() -> Result<String, String> {
    let md = std::fs::symlink_metadata(IKED_ARTIFACT)
        .map_err(|e| format!("stat {}: {}", IKED_ARTIFACT, e))?;
    if !md.is_file() {
        return Err(format!(
            "{} is not a regular file (refusing to open: a FIFO here would block the parent forever)",
            IKED_ARTIFACT
        ));
    }
    match crate::sys::read_regfile(std::path::Path::new(IKED_ARTIFACT)) {
        Ok(Some(c)) => Ok(c),
        Ok(None) => Err(format!("read {}: not found", IKED_ARTIFACT)),
        Err(e) => Err(e),
    }
}

fn iked_root_write(path: &str, content: &str) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let p = std::path::Path::new(path);
    // check_secrecy contract: the file must stay owned by root. If a
    // previous version of the file is owned by someone else (e.g. a
    // _omnid-owned leftover from an older omnid), recreate it so the
    // parent — its creator — owns it. Unlink is not veil-gated (the
    // bgpd control socket is unlinked by exec'd bgpd with no
    // /var/run unveil, harness-proven), and the recreate window is
    // microseconds against operator-rare reloads.
    // v0.13.3: ALSO refuse non-regular files (FIFOs/dirs/symlinks —
    // a FIFO would block open(2); a symlink would write through).
    let wrong_owner = std::fs::symlink_metadata(p)
        .map(|m| m.uid() != 0 || !m.is_file())
        .unwrap_or(false);
    if wrong_owner {
        let _ = std::fs::remove_file(p);
    }
    let mut f = if wrong_owner || !p.exists() {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true).mode(0o600);
        match opts.open(p) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                // raced; the owner is right by now — truncate in place
                std::fs::OpenOptions::new()
                    .write(true)
                    .truncate(true)
                    .open(p)
                    .map_err(|e| format!("open {}: {}", path, e))?
            }
            Err(e) => return Err(format!("open {}: {}", path, e)),
        }
    } else {
        std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(p)
            .map_err(|e| format!("open {}: {}", path, e))?
    };
    f.write_all(content.as_bytes())
        .and_then(|_| f.sync_all())
        .map_err(|e| format!("write {}: {}", path, e))
}

/// Privsep: hardening for the unprivileged CHILD process. It parses
/// all untrusted input (TOML, client JSON, tool output) but can NEVER
/// exec anything (no `exec` promise), cannot touch network config (no
/// `inet`/`route`), and only sees its own data directories via unveil.
#[cfg(target_os = "openbsd")]
pub fn harden_child() -> Result<(), String> {
    use std::ffi::CString;
    unsafe {
        let paths: &[(&str, &str)] = &[
            ("/etc/omnid", "rwc"),
            ("/var/omnid", "rwc"),
            ("/dev/null", "rw"),
            ("/dev/log", "rw"),
        ];
        for (p, perm) in paths {
            let cp = CString::new(*p).unwrap();
            let cp2 = CString::new(*perm).unwrap();
            if libc::unveil(cp.as_ptr(), cp2.as_ptr()) != 0 {
                return Err(format!("unveil {} failed", p));
            }
        }
        libc::unveil(std::ptr::null(), std::ptr::null());
        let promises = CString::new("stdio rpath wpath cpath unix flock fattr").unwrap();
        if libc::pledge(promises.as_ptr(), std::ptr::null()) != 0 {
            return Err("pledge failed".into());
        }
    }
    Ok(())
}

/// Privsep: hardening for the privileged PARENT process. It execs the
/// network-control helpers (proc+exec) whose children need `inet`
/// (ifconfig control sockets) and `route` (routing socket), and opens
/// /dev/pf for writes — but its unveil set keeps /dev/pf, /dev/null,
/// /var/db (dhcpd lease database) and the runtime dirs as the only
/// writable paths. The artifacts it loads are read-only to it: a
/// compromised parent cannot rewrite them.
///
/// v0.4 additions and why (all needed by exec'd dhcpd(8), which
/// inherits this pledge/unveil set and can only tighten it):
/// - `ps`: pgrep/pkill (dhcpd service control) read the process
///   table via KERN_PROC sysctl, which pledge gates on "ps".
/// - `sendfd`: dhcpd itself pledges "stdio inet route sendfd".
/// - `id`: dhcpd drops privileges via setgroups/setresgid/setresuid
///   BEFORE its own pledge call — those syscalls are gated on the
///   promise named "id" (PLEDGE_ID in kern_pledge.c).
/// - `getpw`: dhcpd's getpwnam("_dhcp") opens /etc/pwd.db, which is
///   gated on "getpw" (kern_pledge.c PLEDGEPATH_PWD special case).
/// - `cpath`: dhcpd's db_startup() opens the lease database with
///   O_CREAT (ktrace-verified kill without it). Unveil confines
///   what can be created to /var/db only, so the extra promise is
///   contained; the parent itself never creates anything.
/// - `dns`: unbound-checkconf(8) self-pledges "stdio rpath dns
///   getpw" — and pledge can only tighten, so an exec'd checkconf
///   dies at its own pledge call without it (the unbound daemon
///   itself does not self-pledge; it runs on this set directly).
/// - /usr/sbin/dhcpd, /usr/bin/pgrep, /usr/bin/pkill,
///   /usr/sbin/unbound, /usr/sbin/unbound-checkconf rx: the helpers.
/// - /var/db rwc: dhcpd's lease database, created/rewritten by dhcpd
///   itself before its chroot to /var/empty.
/// - /var/empty r: dhcpd chroots to _dhcp's home; the chroot(2) path
///   lookup must survive unveil. chroot(2) itself carries no pledge
///   promise in OpenBSD 8.0, and all dhcpd file opens happen before
///   the chroot, so nothing under the chroot needs unveiling.
/// - dhcpd's config read is /etc/dhcpd.conf -> /var/omnid/artifacts/
///   dhcpd.conf, already covered by /var/omnid r (the pfctl pattern).
#[cfg(target_os = "openbsd")]
pub fn harden_parent() -> Result<(), String> {
    use std::ffi::CString;
    unsafe {
        let paths: &[(&str, &str)] = &[
            ("/sbin/pfctl", "rx"),
            ("/sbin/ifconfig", "rx"),
            ("/sbin/route", "rx"),
            ("/usr/sbin/dhcpd", "rx"),
            ("/usr/sbin/unbound", "rx"),
            ("/usr/sbin/unbound-checkconf", "rx"),
            // v0.10: bgpd — self-manages its own privsep (root main +
            // SE + RDE + RTR as _bgpd, chroot /var/bgpd). Harness-
            // verified under this exact set: start, SIGHUP reload and
            // the /var/run/bgpd.sock.0 control socket all work with
            // just these two entries; unix-socket bind needs no
            // /var/run unveil.
            ("/usr/sbin/bgpd", "rx"),
            // v0.11.1: bgpctl (neighbor session reset after md5
            // rotation) plus the bgpd control socket it connects to
            // (file-level, name-matched like resolv.conf — connect(2)
            // to a unix socket resolves the path through the veil;
            // the socket is recreated by bgpd on every start, and a
            // stale node from an unclean stop is unlinked then).
            ("/usr/sbin/bgpctl", "rx"),
            ("/var/run/bgpd.sock.0", "rw"),
            // v0.12: iked (IKEv2) + ikectl (reload — SIGHUP is NOT
            // usable here: only iked's privileged parent handles it,
            // its children would die) + the control socket ikectl
            // connects to (file-level, name-matched like resolv.conf).
            ("/sbin/iked", "rx"),
            ("/usr/sbin/ikectl", "rx"),
            ("/var/run/iked.sock", "rw"),
            // The parent-owned iked artifact + validate file
            // (check_secrecy requires root ownership; the child can
            // neither read nor write them — more-specific rwc
            // unveils replace /var/omnid r for these two names,
            // resolv.conf-style).
            ("/var/omnid/artifacts/iked.conf", "rwc"),
            ("/var/omnid/tmp/iked-validate.conf", "rwc"),
            ("/var/bgpd", "r"),
            ("/usr/bin/pgrep", "rx"),
            ("/usr/bin/pkill", "rx"),
            ("/usr/local/bin/wg", "rx"), // wg(8): WireGuard secrets via files, never argv
            ("/var/omnid", "r"), // helpers read artifacts; parent never writes them
            ("/var/db", "rwc"),  // dhcpd lease database
            ("/var/empty", "r"), // dhcpd chroot target
            ("/var/unbound", "r"), // unbound chroot target + config symlink dir
            // v0.10.1: unbound.conf(5) requires the RFC5011 anchor
            // file AND ITS DIRECTORY to be writable by the unbound
            // user (it creates a temp file and replaces the anchor on
            // every probe). A more-specific lower-level unveil fully
            // replaces the parent's permissions for this subtree
            // (unveil(2): "if and only if no more specific matching
            // unveil exists at a lower level") — harness-verified
            // live: create+write under /var/unbound/db works with
            // exactly this nesting. install.sh chowns db/ and
            // root.key to _unbound for the DAC side.
            ("/var/unbound/db", "rwc"),
            // resolv.conf: file-level unveil. kern_unveil.c matches the
            // terminal component BY NAME within the parent directory
            // (unveil_namelookup), so this keeps working even after
            // resolvd(8) renames a fresh file over the path — which is
            // the whole reason resolv.conf is managed in-place by the
            // parent instead of via a symlink like pf/dhcpd/unbound.
            ("/etc/resolv.conf", "rwc"),
            // v0.8.0: wg(8) resolves hostname-configured peer
            // endpoints via getaddrinfo at apply time; hosts-file
            // lookups are part of the default search order on
            // operator boxes (ktrace-verified not to be read when
            // resolv.conf has no `lookup` directive, unveiled anyway
            // for boxes that set `lookup file ...`). Non-secret.
            ("/etc/hosts", "r"),
            // v0.8.0: unbound reads the CA bundle before chrooting
            // when tls_upstream (DoT) is configured — it runs on this
            // process's veil. Public certificates only.
            ("/etc/ssl/cert.pem", "r"),
            ("/dev/pf", "rw"),
            ("/dev/null", "rw"),
            ("/dev/log", "rw"),
            ("/usr/lib", "r"),
            ("/usr/libexec", "rx"),
        ];
        for (p, perm) in paths {
            let cp = CString::new(*p).unwrap();
            let cp2 = CString::new(*perm).unwrap();
            if libc::unveil(cp.as_ptr(), cp2.as_ptr()) != 0 {
                return Err(format!("unveil {} failed", p));
            }
        }
        libc::unveil(std::ptr::null(), std::ptr::null());
        // "unix" is needed by the parent's own socketpair on respawn;
        // the v0.4 additions are documented above. v0.12 adds "wroute":
        // iked's privileged parent self-pledges "stdio rpath proc dns
        // inet route wroute sendfd" (iked.c) — SADB/flow writes via
        // PF_KEY are gated on wroute, and pledge can only tighten, so
        // an exec'd iked would die at its own pledge call without it.
        // Widening note: wroute lets a compromised parent write to
        // the routing socket (addresses/SAs/flows) directly. Contained
        // by the fact that the exec'd iked operates the same kernel
        // surface anyway; every other helper only ever needed reads.
        let promises = CString::new("stdio rpath wpath cpath exec proc inet route wroute unix ps sendfd id getpw dns").unwrap();
        if libc::pledge(promises.as_ptr(), std::ptr::null()) != 0 {
            return Err("pledge failed".into());
        }
    }
    Ok(())
}

#[cfg(not(target_os = "openbsd"))]
pub fn harden_child() -> Result<(), String> {
    Ok(())
}

#[cfg(not(target_os = "openbsd"))]
pub fn harden_parent() -> Result<(), String> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_write_replaces_content() {
        let dir = std::env::temp_dir().join(format!("omnid-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join("f.conf");
        atomic_write(&p, "first", 0o600).unwrap();
        atomic_write(&p, "second", 0o600).unwrap();
        assert_eq!(fs::read_to_string(&p).unwrap(), "second");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn read_file_capped_bounds() {
        // audit v0.9.1 M-1: the read must refuse a file even one byte
        // over the cap, and never allocate beyond cap+1.
        let dir = std::env::temp_dir().join(format!("omnid-cap-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join("big");
        fs::write(&p, "x".repeat(100)).unwrap();
        assert_eq!(read_file_capped(&p, 100).unwrap(), "x".repeat(100));
        assert!(read_file_capped(&p, 99).is_err());
        assert!(read_file_capped(&p, 10).is_err());
        let small = dir.join("small");
        fs::write(&small, "hi").unwrap();
        assert_eq!(read_file_capped(&small, 64 * 1024).unwrap(), "hi");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn atomic_write_same_stem_targets_never_collide() {
        // audit v0.9.1 L-1: a.key and a.conf used to share one tmp
        // name (with_extension) — unique tmp names + threads must keep
        // both files intact under concurrent writes.
        let dir = std::env::temp_dir().join(format!("omnid-coll-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let key = dir.join("a.key");
        let conf = dir.join("a.conf");
        let k2 = key.clone();
        let c2 = conf.clone();
        let h1 = std::thread::spawn(move || {
            for i in 0..50 {
                atomic_write(&k2, &format!("key{}", i), 0o600).unwrap();
            }
        });
        let h2 = std::thread::spawn(move || {
            for i in 0..50 {
                atomic_write(&c2, &format!("conf{}", i), 0o600).unwrap();
            }
        });
        h1.join().unwrap();
        h2.join().unwrap();
        assert!(fs::read_to_string(&key).unwrap().starts_with("key"));
        assert!(fs::read_to_string(&conf).unwrap().starts_with("conf"));
        // and no tmp leftovers after successful writes
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".tmpnew-"))
            .collect();
        assert!(leftovers.is_empty(), "{} tmp leftovers", leftovers.len());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn sweep_tmpnew_removes_only_stale_tmps() {
        let dir = std::env::temp_dir().join(format!("omnid-sweep-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("stale.tmpnew-123-4"), "x").unwrap();
        fs::write(dir.join("real.key"), "k").unwrap();
        sweep_tmpnew(&dir);
        assert!(!dir.join("stale.tmpnew-123-4").exists());
        assert!(dir.join("real.key").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn sha256_known_vector() {
        // echo -n abc | cksum -a sha256
        assert_eq!(
            sha256_hex("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    /// v1.0.2 (pentest finding): child-side reads must never block on
    /// a planted FIFO (live-proven wedges: pf artifact, pending.json,
    /// a wg secret). O_NONBLOCK + fstat must refuse non-regular files
    /// instantly, ENOENT reads as absent, regular files read fine.
    #[test]
    fn read_regfile_refuses_nonregular_files_without_blocking() {
        let dir = std::env::temp_dir().join(format!(
            "omnid-regfile-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let reg = dir.join("regular.conf");
        std::fs::write(&reg, "hello").unwrap();
        assert_eq!(read_regfile(&reg).unwrap(), Some("hello".to_string()));
        assert_eq!(read_regfile(&dir.join("missing")).unwrap(), None);
        // a FIFO with NO writer: a plain open would block forever
        let fifo = dir.join("planted.fifo");
        use std::os::unix::ffi::OsStrExt;
        let c = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let t0 = std::time::Instant::now();
        let r = read_regfile(&fifo);
        assert!(r.is_err(), "FIFO must be refused, got {r:?}");
        assert!(t0.elapsed().as_secs() < 5, "FIFO open must not block");
        // a directory is also not a regular file
        assert!(read_regfile(&dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
