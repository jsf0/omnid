//! System primitives: process execution, hashing, atomic file writes,
//! syslog, and best-effort OpenBSD hardening (unveil + pledge).

use std::fs;
use std::io::{BufRead, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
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

#[cfg(not(target_os = "openbsd"))]
pub fn peer_is_root(_stream: &std::os::unix::net::UnixStream) -> bool {
    true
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
/// NOTE: parent directories are NOT created here — all runtime parents
/// are pre-created by Store::ensure() (before pledge/unveil are applied).
/// Under a tight unveil set, mkdir of pre-existing system dirs is a
/// spurious EPERM, and we never need it at runtime anyway.
pub fn atomic_write(path: &Path, content: &str, mode: u32) -> Result<(), String> {
    let tmp = path.with_extension("tmp.new");
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .open(&tmp)
        .map_err(|e| format!("create {}: {}", tmp.display(), e))?;
    f.write_all(content.as_bytes())
        .map_err(|e| format!("write {}: {}", tmp.display(), e))?;
    f.sync_all()
        .map_err(|e| format!("fsync {}: {}", tmp.display(), e))?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))
        .map_err(|e| format!("chmod {}: {}", tmp.display(), e))?;
    fs::rename(&tmp, path).map_err(|e| format!("rename to {}: {}", path.display(), e))?;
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
            ("/usr/bin/pgrep", "rx"),
            ("/usr/bin/pkill", "rx"),
            ("/usr/local/bin/wg", "rx"), // wg(8): WireGuard secrets via files, never argv
            ("/var/omnid", "r"), // helpers read artifacts; parent never writes them
            ("/var/db", "rwc"),  // dhcpd lease database
            ("/var/empty", "r"), // dhcpd chroot target
            ("/var/unbound", "r"), // unbound chroot target + config symlink dir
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
        // the v0.4 additions are documented above.
        let promises = CString::new("stdio rpath wpath cpath exec proc inet route unix ps sendfd id getpw dns").unwrap();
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
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sha256_known_vector() {
        // echo -n abc | cksum -a sha256
        assert_eq!(
            sha256_hex("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
