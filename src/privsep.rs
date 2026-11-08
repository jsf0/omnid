//! The privsep layer: typed privileged-operation RPC between the
//! unprivileged child (all parsing, protocol, transaction logic) and
//! the privileged parent (helper exec only).
//!
//! OpenBSD-convention rules enforced here:
//! - The parent NEVER accepts raw argv. Every operation is a typed
//!   message, validated field-by-field before anything is exec'd.
//! - The parent parses nothing but these small fixed-format messages;
//!   all untrusted parsing (TOML, client JSON, tool output) happens in
//!   the child, which cannot exec anything.
//! - The parent's unveil set makes /dev/pf and /dev/null its only
//!   writable paths — artifacts are read-only to it.

use crate::model::{parse_addr_prefix, parse_ipv4};
use crate::sys;
use serde::{Deserialize, Serialize};
pub const PFCTL: &str = "/sbin/pfctl";
pub const IFCONFIG: &str = "/sbin/ifconfig";
pub const ROUTE: &str = "/sbin/route";

/// Privileged operations the child may request. Typed, closed set —
/// adding privileged surface requires adding a variant here, which is
/// the point.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum PrivReq {
    /// Child -> parent: ask for the credentials to drop to.
    Bootstrap,
    /// Liveness ping (the child exits if the parent dies).
    Ping,
    PfValidate { path: String },
    PfLoad { path: String },
    PfRules,
    PfInfo,
    IfShow { iface: String },
    IfCreate { iface: String },
    IfDestroy { iface: String },
    IfUp { iface: String },
    IfDown { iface: String },
    IfAlias { iface: String, addr: String, prefix: u8 },
    IfDelAddr { iface: String, addr: String },
    IfMtu { iface: String, mtu: u32 },
    IfDesc { iface: String, desc: String },
    RouteGet { prefix: String },
    RouteAdd { prefix: String, gw: String },
    RouteDelete { prefix: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum PrivRsp {
    Bootstrap { uid: u32, gid: u32 },
    Ok,
    Output { code: i32, stdout: String, stderr: String },
    Error { detail: String },
}

// ---------------- parent-side validation ----------------

pub fn valid_iface(s: &str) -> Result<(), String> {
    if s.is_empty() || s.len() > 15 || !s.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()) {
        return Err(format!("bad interface name {:?}", s));
    }
    Ok(())
}

pub fn valid_path(s: &str) -> Result<(), String> {
    if !s.starts_with("/var/omnid/") || s.len() >= 128 || s.contains("..") {
        return Err(format!("bad path {:?}", s));
    }
    if !s
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-'))
    {
        return Err(format!("bad path {:?}", s));
    }
    Ok(())
}

pub fn valid_addr(s: &str) -> Result<(), String> {
    if parse_ipv4(s).is_none() {
        return Err(format!("bad address {:?}", s));
    }
    Ok(())
}

pub fn valid_prefix(s: &str) -> Result<(), String> {
    match parse_addr_prefix(s) {
        Some(ap) if ap.prefix < 32 => Ok(()),
        _ => Err(format!("bad prefix {:?}", s)),
    }
}

pub fn valid_desc(s: &str) -> Result<(), String> {
    if s.is_empty() || s.len() > 128 || s.starts_with('-') {
        return Err("bad description".to_string());
    }
    if !s.chars().all(|c| c.is_ascii_graphic() || c == ' ') {
        return Err("bad description (non-printable byte)".to_string());
    }
    Ok(())
}

/// Validate every field of a request. The parent rejects anything that
/// is not exactly the shape it expects.
pub fn validate(req: &PrivReq) -> Result<(), String> {
    use PrivReq::*;
    match req {
        Bootstrap | Ping | PfRules | PfInfo => Ok(()),
        PfValidate { path } | PfLoad { path } => valid_path(path),
        IfShow { iface }
        | IfCreate { iface }
        | IfDestroy { iface }
        | IfUp { iface }
        | IfDown { iface } => valid_iface(iface),
        IfAlias { iface, addr, prefix } => {
            valid_iface(iface)?;
            valid_addr(addr)?;
            if *prefix > 32 {
                return Err(format!("bad prefix length {}", prefix));
            }
            Ok(())
        }
        IfDelAddr { iface, addr } => {
            valid_iface(iface)?;
            valid_addr(addr)
        }
        IfMtu { iface, mtu } => {
            valid_iface(iface)?;
            if *mtu == 0 || *mtu > 1_000_000 {
                return Err(format!("bad mtu {}", mtu));
            }
            Ok(())
        }
        IfDesc { iface, desc } => {
            valid_iface(iface)?;
            valid_desc(desc)
        }
        RouteGet { prefix } | RouteDelete { prefix } => valid_prefix(prefix),
        RouteAdd { prefix, gw } => {
            valid_prefix(prefix)?;
            valid_addr(gw)
        }
    }
}

/// Parent-side dispatch: map a validated request to helper argv and
/// run it. `creds` serves the Bootstrap response. This is the ONLY
/// code in the parent that touches the OS.
pub fn dispatch(req: PrivReq, uid: u32, gid: u32) -> PrivRsp {
    use PrivReq::*;
    if let Err(e) = validate(&req) {
        sys::syslog(4, &format!("parent: rejected request: {}", e));
        return PrivRsp::Error { detail: format!("rejected: {}", e) };
    }
    let run = |cmd: &str, args: Vec<String>| -> PrivRsp {
        let refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
        match sys::run(cmd, &refs) {
            Ok((code, stdout, stderr)) => PrivRsp::Output { code, stdout, stderr },
            Err(e) => PrivRsp::Error { detail: e },
        }
    };
    match req {
        Bootstrap => PrivRsp::Bootstrap { uid, gid },
        Ping => PrivRsp::Ok,
        PfValidate { path } => run(PFCTL, vec!["-n".into(), "-f".into(), path]),
        PfLoad { path } => {
            // Load, then ensure enabled (best-effort; "already enabled"
            // returns nonzero and is fine).
            let r = run(PFCTL, vec!["-f".into(), path]);
            if matches!(r, PrivRsp::Output { code: 0, .. }) {
                let _ = sys::run(PFCTL, &["-e"]);
            }
            r
        }
        PfRules => run(PFCTL, vec!["-sr".into()]),
        PfInfo => run(PFCTL, vec!["-si".into()]),
        IfShow { iface } => run(IFCONFIG, vec![iface]),
        IfCreate { iface } => run(IFCONFIG, vec![iface, "create".into()]),
        IfDestroy { iface } => run(IFCONFIG, vec![iface, "destroy".into()]),
        IfUp { iface } => run(IFCONFIG, vec![iface, "up".into()]),
        IfDown { iface } => run(IFCONFIG, vec![iface, "down".into()]),
        IfAlias { iface, addr, prefix } => run(
            IFCONFIG,
            vec![iface, "inet".into(), format!("{}/{}", addr, prefix), "alias".into()],
        ),
        IfDelAddr { iface, addr } => run(IFCONFIG, vec![iface, "inet".into(), addr, "delete".into()]),
        IfMtu { iface, mtu } => run(IFCONFIG, vec![iface, "mtu".into(), mtu.to_string()]),
        IfDesc { iface, desc } => run(IFCONFIG, vec![iface, "description".into(), desc]),
        RouteGet { prefix } => run(ROUTE, vec!["-n".into(), "get".into(), "-net".into(), prefix]),
        RouteAdd { prefix, gw } => {
            run(ROUTE, vec!["-n".into(), "add".into(), "-net".into(), prefix, gw])
        }
        RouteDelete { prefix } => run(ROUTE, vec!["-n".into(), "delete".into(), "-net".into(), prefix]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iface_names() {
        assert!(valid_iface("vio0").is_ok());
        assert!(valid_iface("lo1").is_ok());
        assert!(valid_iface("").is_err());
        assert!(valid_iface("Vio0").is_err());
        assert!(valid_iface("eth0;rm -rf").is_err());
        assert!(valid_iface("aaaaaaaaaaaaaaaa").is_err()); // >15
    }

    #[test]
    fn paths_must_stay_under_var() {
        assert!(valid_path("/var/omnid/artifacts/pf-boot.conf").is_ok());
        assert!(valid_path("/var/omnid/tmp/validate.conf").is_ok());
        assert!(valid_path("/etc/pf.conf").is_err());
        assert!(valid_path("/var/omnid/../../etc/passwd").is_err());
        assert!(valid_path("/var/omnid/x;ls").is_err());
    }

    #[test]
    fn descriptions_reject_injection() {
        assert!(valid_desc("uplink to dc1").is_ok());
        assert!(valid_desc("-F /etc/passwd").is_err()); // argv flag smuggling
        assert!(valid_desc("").is_err());
        assert!(valid_desc("x\ny").is_err()); // non-printable
    }

    #[test]
    fn routes_and_addrs() {
        assert!(valid_prefix("10.99.0.0/24").is_ok());
        assert!(valid_prefix("10.99.0.1/32").is_err()); // host routes rejected
        assert!(valid_addr("127.0.1.1").is_ok());
        assert!(valid_addr("127.0.1.1;reboot").is_err());
        assert!(valid_prefix("banana/24").is_err());
    }

    #[test]
    fn mtu_bounds() {
        assert!(validate(&PrivReq::IfMtu { iface: "lo1".into(), mtu: 8000 }).is_ok());
        assert!(validate(&PrivReq::IfMtu { iface: "lo1".into(), mtu: 0 }).is_err());
        assert!(validate(&PrivReq::IfMtu { iface: "lo1".into(), mtu: 9_999_999 }).is_err());
    }
}
