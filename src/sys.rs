//! System primitives: process execution, hashing, atomic file writes,
//! syslog, and best-effort OpenBSD hardening (unveil + pledge).

use std::fs;
use std::io::Write;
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

/// Atomic durable write: temp file in the same directory, fsync, chmod,
/// rename. A reader (or a daemon loading the file) can never observe a
/// partial file.
///
/// NOTE: parent directories are NOT created here — all runtime parents
/// are pre-created by Store::ensure() (before pledge/unveil are applied).
/// Under a tight unveil set, mkdir of pre-existing system dirs is a
/// spurious EPERM, and we never need it at runtime anyway.
pub fn atomic_write(path: &Path, content: &str, mode: u32) -> Result<(), String> {
    let tmp = path.with_extension("tmp.new");
    let mut f = fs::File::create(&tmp).map_err(|e| format!("create {}: {}", tmp.display(), e))?;
    f.write_all(content.as_bytes())
        .map_err(|e| format!("write {}: {}", tmp.display(), e))?;
    f.sync_all().map_err(|e| format!("fsync {}: {}", tmp.display(), e))?;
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

/// In-process sysctl(2) helpers for the privileged parent (v0.6).
///
/// Name resolution: OpenBSD has NO sysctlnametomib(3) (that is a
/// FreeBSD interface) — sysctl(8) resolves names via tables compiled
/// in from the kernel headers. And sysctl(8) cannot be exec'd from
/// the parent either: it self-unveils `/dev` "r" unconditionally, and
/// an exec'd binary inherits the parent's veil, so that would force
/// granting the parent raw device reads. The base-system practice
/// (everywhere in OpenBSD userland) is to hardcode the mib constants
/// — so omnid embeds a CURATED, documented whitelist of router knobs
/// with mibs taken from the 8.0 headers and verified against
/// sysctl(8) read-back on live hardware. Knobs outside the whitelist
/// are rejected by model::check and by the parent's request validator.
///
/// The sysctl(2) syscall itself carries NO pledge promise
/// (kern_pledge.c: [SYS_sysctl] = PLEDGE_STDIO) and needs no unveil,
/// so this is strictly tighter than any exec-based approach.
#[cfg(target_os = "openbsd")]
mod sysctl_ffi {
    use std::os::raw::{c_int, c_uint, c_void};

    extern "C" {
        fn sysctl(
            name: *const c_int,
            namelen: c_uint,
            oldp: *mut c_void,
            oldlenp: *mut usize,
            newp: *mut c_void,
            newlen: usize,
        ) -> c_int;
    }

    /// CTL_NET, PF_INET, IPPROTO_IP, IPPROTO_ICMP (sys/sysctl.h,
    /// sys/socket.h, netinet/in.h).
    const CTL_NET: c_int = 4;
    const PF_INET: c_int = 2;
    const IPPROTO_IP: c_int = 0;
    const IPPROTO_ICMP: c_int = 1;

    /// Supported router knobs: name -> mib. Values from OpenBSD 8.0
    /// headers (netinet/in.h IPCTL_*, netinet/icmp_var.h ICMPCTL_*),
    /// all cross-verified against sysctl(8) read-back on the target.
    pub const SUPPORTED: &[(&str, [c_int; 4])] = &[
        // net.inet.ip.* — netinet/in.h
        ("net.inet.ip.forwarding", [CTL_NET, PF_INET, IPPROTO_IP, 1]),  // IPCTL_FORWARDING
        ("net.inet.ip.redirect", [CTL_NET, PF_INET, IPPROTO_IP, 2]),    // IPCTL_SENDREDIRECTS
        // net.inet.icmp.* — netinet/icmp_var.h
        ("net.inet.icmp.bmcastecho", [CTL_NET, PF_INET, IPPROTO_ICMP, 2]),  // ICMPCTL_BMCASTECHO
        ("net.inet.icmp.errppslimit", [CTL_NET, PF_INET, IPPROTO_ICMP, 3]), // ICMPCTL_ERRPPSLIMIT
        ("net.inet.icmp.rediraccept", [CTL_NET, PF_INET, IPPROTO_ICMP, 4]), // ICMPCTL_REDIRACCEPT
        ("net.inet.icmp.tstamprepl", [CTL_NET, PF_INET, IPPROTO_ICMP, 6]),   // ICMPCTL_TSTAMPREPL
    ];

    pub fn mib_for(name: &str) -> Option<[c_int; 4]> {
        SUPPORTED
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, m)| *m)
    }

    /// Is this a supported knob name?
    pub fn is_supported(name: &str) -> bool {
        SUPPORTED.iter().any(|(n, _)| *n == name)
    }

    fn read_raw(name: &str, buf: &mut [u8; 8]) -> Result<usize, String> {
        let mib = mib_for(name).ok_or_else(|| format!("sysctl: {} not in omnid's supported router knob set", name))?;
        let mut len: usize = buf.len();
        let rc = unsafe {
            sysctl(
                mib.as_ptr(),
                mib.len() as c_uint,
                buf.as_mut_ptr() as *mut c_void,
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc != 0 {
            return Err(format!("sysctl: read {} failed", name));
        }
        Ok(len)
    }

    /// Read a supported integer knob as its decimal string value.
    pub fn sysctl_get(name: &str) -> Result<String, String> {
        let mut buf = [0u8; 8];
        let len = read_raw(name, &mut buf)?;
        if len == 0 || len > 8 {
            return Err(format!("sysctl: {}: unsupported non-integer value", name));
        }
        Ok(u64::from_le_bytes(buf).to_string())
    }

    /// Write a supported integer knob. The write size is taken from
    /// the knob's own read length (INT vs QUAD matters to the kernel).
    pub fn sysctl_set(name: &str, value: &str) -> Result<(), String> {
        let mut buf = [0u8; 8];
        let len = read_raw(name, &mut buf)?;
        if len == 0 || len > 8 {
            return Err(format!("sysctl: {}: unsupported non-integer value", name));
        }
        let v: u64 = value
            .parse()
            .map_err(|_| format!("sysctl: bad value {:?}", value))?;
        let mut out = [0u8; 8];
        out[..len].copy_from_slice(&v.to_le_bytes()[..len]);
        let mib = mib_for(name).unwrap();
        let rc = unsafe {
            sysctl(
                mib.as_ptr(),
                mib.len() as c_uint,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                out.as_ptr() as *mut c_void,
                len,
            )
        };
        if rc != 0 {
            return Err(format!("sysctl: write {} = {} failed", name, value));
        }
        Ok(())
    }
}

#[cfg(not(target_os = "openbsd"))]
mod sysctl_ffi {
    /// Mirror of the OpenBSD whitelist for validation on any target.
    pub const SUPPORTED: &[(&str, [i32; 4])] = &[
        ("net.inet.ip.forwarding", [4, 2, 0, 1]),
        ("net.inet.ip.redirect", [4, 2, 0, 2]),
        ("net.inet.icmp.bmcastecho", [4, 2, 1, 2]),
        ("net.inet.icmp.errppslimit", [4, 2, 1, 3]),
        ("net.inet.icmp.rediraccept", [4, 2, 1, 4]),
        ("net.inet.icmp.tstamprepl", [4, 2, 1, 6]),
    ];

    pub fn mib_for(name: &str) -> Option<[i32; 4]> {
        SUPPORTED.iter().find(|(n, _)| *n == name).map(|(_, m)| *m)
    }

    pub fn is_supported(name: &str) -> bool {
        SUPPORTED.iter().any(|(n, _)| *n == name)
    }

    pub fn sysctl_get(_name: &str) -> Result<String, String> {
        Err("sysctl requires OpenBSD".to_string())
    }

    pub fn sysctl_set(_name: &str, _value: &str) -> Result<(), String> {
        Err("sysctl requires OpenBSD".to_string())
    }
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

pub use sysctl_ffi::{is_supported, mib_for, sysctl_get, sysctl_set};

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
