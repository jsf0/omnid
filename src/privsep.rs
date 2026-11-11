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
//! - The parent's unveil set keeps its writable paths to /dev/pf,
//!   /dev/null, /var/db (dhcpd lease database) and /var/empty
//!   (dhcpd chroot target) — artifacts are read-only to it.

use crate::model::{parse_addr_prefix, parse_ipv4};
use crate::sys;
use crate::sys::WG;
use serde::{Deserialize, Serialize};
pub const PFCTL: &str = "/sbin/pfctl";
pub const IFCONFIG: &str = "/sbin/ifconfig";
pub const ROUTE: &str = "/sbin/route";
pub const DHCPD: &str = "/usr/sbin/dhcpd";
pub const PGREP: &str = "/usr/bin/pgrep";
pub const PKILL: &str = "/usr/bin/pkill";
pub const UNBOUND: &str = "/usr/sbin/unbound";
pub const UNBOUNDCHECKCONF: &str = "/usr/sbin/unbound-checkconf";
pub const BGPD: &str = "/usr/sbin/bgpd";
pub const BGPCTL: &str = "/usr/sbin/bgpctl";
pub const IKED: &str = "/sbin/iked";
pub const IKECTL: &str = "/usr/sbin/ikectl";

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
    RouteAdd { prefix: String, gw: String, iface: bool },
    RouteDelete { prefix: String },
    // ---- v0.4: WireGuard. Since v0.7 all KEY-BEARING operations go
    // through wg(8) (wireguard-tools): private keys and PSKs are read
    // from 0600 files under /var/omnid/tmp, NEVER passed as argv —
    // OpenBSD exposes any process's argv to any local user via ps(1),
    // which made the old ifconfig wgkey/wgpsk verbs a live secret
    // leak. wg(8) reads the file itself as root, so the secret never
    // exists in a process table entry. Descriptions have no wg(8)
    // equivalent (an OpenBSD ifconfig extension) and are not secret —
    // they stay on ifconfig wgpeer/wgdescr. ----
    /// Set the interface private key: `wg set <if> private-key <file>`.
    WgSetKey { iface: String, path: String },
    /// Set the listen port: `wg set <if> listen-port <port>`.
    WgSetPort { iface: String, port: u16 },
    /// Add or fully replace one peer: `wg set <if> peer <pub>
    /// [preshared-key <file>] [endpoint <a:p>] [allowed-ips a,b]
    /// [persistent-keepalive <n>]`. Managed-subset semantics are the
    /// caller's business (peers not mentioned in this request are
    /// untouched by wg(8) — per-peer `set`, never setconf).
    WgSetPeer {
        iface: String,
        peer: String,
        psk_path: Option<String>,
        endpoint: Option<(String, u16)>,
        aips: Vec<String>,
        pka: Option<u32>,
    },
    /// Remove one peer: `wg set <if> peer <pub> remove`.
    WgPeerRemove { iface: String, peer: String },
    /// Set a peer description (OpenBSD ifconfig extension, not wg(8)):
    /// `ifconfig <if> wgpeer <pub> wgdescr <text>`. Not secret-bearing.
    WgSetDescr { iface: String, peer: String, descr: String },
    // ---- v0.4: DHCP server (dhcpd(8)) ----
    /// Configtest an artifact: `dhcpd -n -c <path>`.
    DhcpdTest { path: String },
    /// Is a dhcpd process running? (pgrep -x dhcpd)
    DhcpdRunning,
    /// Stop any running dhcpd and wait for it to die.
    DhcpdStop,
    /// Start dhcpd listening on the given interfaces (it daemonizes).
    DhcpdStart { ifaces: Vec<String> },
    // ---- v0.5: DNS forwarder (unbound(8)) ----
    /// Configtest an artifact: `unbound-checkconf <path>`. checkconf
    /// even resolves `interface:` names (getaddrinfo), so a
    /// nonexistent listen interface fails validate, pre-commit.
    UnboundTest { path: String },
    /// Is an unbound process running? (pgrep -x unbound)
    UnboundRunning,
    /// Stop any running unbound and wait for it to die.
    UnboundStop,
    /// Start unbound on the system config (fixed argv, like rc.d:
    /// `unbound -c /var/unbound/etc/unbound.conf` — the symlink to
    /// the managed artifact).
    UnboundStart,
    // ---- v0.10: bgpd ----
    /// `bgpd -n -f <artifact>` configtest (the semantic validation
    /// gate, like pfctl -n / dhcpd -n / unbound-checkconf).
    BgpdTest { path: String },
    /// Is a bgpd process running? (pgrep -x bgpd — matches all four
    /// privsep processes: main, SE, RDE, RTR engine.)
    BgpdRunning,
    /// Stop bgpd (pkill -x bgpd, bounded wait like the others).
    BgpdStop,
    /// Start bgpd on the system config (no argv: bgpd reads
    /// /etc/bgpd.conf — the symlink to the managed artifact).
    BgpdStart,
    /// Reload bgpd: SIGHUP — bgpd re-reads /etc/bgpd.conf and
    /// reconfigures WITHOUT dropping established sessions (VM-verified:
    /// all four processes survive the HUP). The artifact is already
    /// `bgpd -n`-validated at this point; a bad reload would leave
    /// bgpd running on the OLD config (its own fail-safe), which
    /// verify would then catch.
    BgpdReload,
    /// Reset one neighbor's session: `bgpctl neighbor <peer> clear`
    /// ("Stop and restart the BGP session", bgpctl(8)). Needed after
    /// a TCP-MD5 key change — bgpctl(8): "Changes to the following
    /// neighbor options in bgpd.conf(5) only take effect when the
    /// session is reset: ipsec and tcp md5sig." (v0.11.1)
    BgpdNeighborReset { peer: String },
    // ---- v0.12: IKEv2 daemon ----
    /// Configtest the given artifact CONTENT: the PARENT writes it to
    /// its own root-owned validate file and runs `iked -n -f` on it.
    /// iked's parser (parse.y check_secrecy) REFUSES configs not
    /// owned by root or the current user — the _omnid child cannot
    /// own any file iked reads — so the validate file is parent-owned
    /// end to end. The parser resolves PSK content at parse time, so
    /// the -n gate validates the real key.
    IkedTest { content: String },
    /// Install the artifact content: the PARENT writes
    /// /var/omnid/artifacts/iked.conf in place (root:wheel 0600 —
    /// check_secrecy again: iked re-reads the artifact through the
    /// /etc/iked.conf symlink at start AND on every reload). The
    /// child cannot write it (the file must stay root-owned and the
    /// child is not root); the resolv.conf pattern, not tmp+rename.
    IkedDeploy { content: String },
    /// Read the installed artifact back (the child cannot read a
    /// root-owned 0600 file; drift/verify go through here).
    IkedShow,
    /// Is an iked process running? (pgrep -x iked — matches the root
    /// parent and the _iked children.)
    IkedRunning,
    /// Stop iked (SIGTERM all processes, bounded wait; the parent
    /// tears down cleanly and removes its SAs/flows).
    IkedStop,
    /// Start iked on the system config (no argv: iked reads
    /// /etc/iked.conf — the symlink to the managed artifact).
    IkedStart,
    /// Reload: `ikectl reload` — NOT SIGHUP (only iked's privileged
    /// parent handles HUP; its children would take the default action
    /// and die). Established SAs survive; re-auth happens at rekey.
    IkedReload,
    // ---- v0.6: sysctl, dhcp ifaces, wireless, resolver ----
    /// Set a kernel sysctl. Served by the unpledged sysctl-setter,
    /// which execs sysctl(8) with a single `name=value` argv — see
    /// src/sys.rs for why no pledged or veiled process may do this.
    SysctlSet { name: String, value: String },
    /// Read a kernel sysctl back (`sysctl -n <name>`).
    SysctlShow { name: String },
    /// Arm/disarm IPv4 autoconf (dhcpleased) on an interface:
    /// `ifconfig <if> inet autoconf` / `inet -autoconf`.
    IfAutoconf { iface: String, on: bool },
    /// Apply the managed /etc/hostname.<if> artifact's ifconfig line
    /// live — the exact per-line action `sh /etc/netstart <if>` would
    /// perform (`eval ifconfig $if <line>`), executed directly from
    /// the artifact with every token re-validated (no shell; netstart
    /// itself cannot run under the parent's static unveil — it reads
    /// /etc/rc.conf and the dynamic /etc/hostname.<if> path, and its
    /// exit code does not reflect per-line ifconfig failures). Only
    /// requested when the target is a live wireless radio; the
    /// parent never sees the wpakey outside this apply window.
    IfWlanApply { iface: String, path: String },
    // v0.7.2 note: the former IfWlan request (whole wireless config
    // in the RPC) stays RETIRED — the wpakey crosses no wire here;
    // the parent reads it from the 0600 artifact only when applying.
    /// Is dhcpleased running? (It is a base daemon started
    /// unconditionally by rc before the network comes up; omnid
    /// manages its config artifact but never starts/stops it — that
    /// would require granting /dev/bpf to the parent.)
    DhcpLeasedRunning,
    /// Deploy an artifact's content to /etc/resolv.conf (in place).
    ResolvDeploy { path: String },
    /// Read /etc/resolv.conf back.
    ResolvShow,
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

/// v0.13.3 (pentest finding, live-proven): every path-bearing RPC the
/// parent will OPEN or feed to an exec'd tool must name a REGULAR
/// FILE. A compromised _omnid planting a FIFO at the path blocks the
/// root parent's open(2) forever (verified: one FIFO wedged the
/// whole privsep channel; the parent even survived SIGTERM in that
/// state). Symlinks are refused outright (lstat semantics) — a link
/// out of the confined tree must never become a parent-side read (or
/// write-through) primitive. A not-yet-existing path passes: the
/// consumer errors cleanly on it.
pub fn valid_regfile(s: &str) -> Result<(), String> {
    valid_path(s)?;
    if let Ok(md) = std::fs::symlink_metadata(s) {
        if !md.is_file() {
            return Err(format!(
                "path {} is not a regular file (FIFOs, sockets, directories and symlinks are refused)",
                s
            ));
        }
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
        Some(_) => Ok(()),
        None => Err(format!("bad prefix {:?}", s)),
    }
}

/// WireGuard aip: /32 IS allowed here (cryptokey-routing entries,
/// not kernel routes).
pub fn valid_aip(s: &str) -> Result<(), String> {
    match parse_addr_prefix(s) {
        Some(_) => Ok(()),
        None => Err(format!("bad allowed_ip {:?}", s)),
    }
}

pub fn valid_wg_b64_key(s: &str) -> Result<(), String> {
    if !crate::crypto::valid_wg_key(s) {
        let head: String = s.chars().take(8).collect();
        return Err(format!("bad wg key (want 44-char base64 of 32 bytes): {:?}...", head));
    }
    Ok(())
}

/// Kernel sysctl names (v0.6.1: arbitrary entries). Since the setter
/// execs sysctl(8) as the authoritative name resolver, there is no
/// name whitelist — but the lexical rules are strict so a name can
/// only ever be ONE argv element of a `name=value` pair:
/// [a-z0-9._], at least two non-empty dot-separated labels, 1..=64
/// chars. Existence is checked live at commit time (adapter
/// validate() reads the knob back through the setter).
pub fn valid_sysctl_name(s: &str) -> Result<(), String> {
    let bad = || format!("bad sysctl name {:?}", s);
    if s.is_empty() || s.len() > 64 {
        return Err(bad());
    }
    if !s
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_'))
    {
        return Err(bad());
    }
    let labels: Vec<&str> = s.split('.').collect();
    if labels.len() < 2 || labels.iter().any(|l| l.is_empty()) {
        return Err(bad());
    }
    Ok(())
}

/// Kernel sysctl values (v0.6.1: validated value strings, no longer
/// numeric-only — sysctl(8) applies the kernel's own type parsing).
/// Same argv-injection discipline as descriptions, plus two sysctl-
/// specific rules: no '=' (so the `name=value` split is unambiguous)
/// and no spaces (the /etc/sysctl.conf artifact must apply IDENTICALLY
/// via `sysctl -f` at boot and via `sysctl name=value` live — a value
/// that survives one path but not the other would break the boot-
/// parity contract).
pub fn valid_sysctl_value(s: &str) -> Result<(), String> {
    let bad = |why: &str| format!("bad sysctl value {:?} ({})", s, why);
    if s.is_empty() || s.len() > 128 {
        return Err(bad("want 1..=128 bytes"));
    }
    if s.starts_with('-') {
        return Err(bad("no leading dash"));
    }
    if s.contains('=') {
        return Err(bad("no '=' inside values"));
    }
    if !s.chars().all(|c| c.is_ascii_graphic()) {
        return Err(bad("printable ASCII only, no spaces"));
    }
    Ok(())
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
        PfValidate { path } | PfLoad { path } => valid_regfile(path),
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
        RouteAdd { prefix, gw, .. } => {
            valid_prefix(prefix)?;
            valid_addr(gw)
        }
        WgSetKey { iface, path } => {
            valid_iface(iface)?;
            valid_regfile(path)
        }
        WgSetPort { iface, port } => {
            valid_iface(iface)?;
            if *port == 0 {
                return Err(format!("bad wg port {}", port));
            }
            Ok(())
        }
        WgSetPeer { iface, peer, psk_path, endpoint, aips, pka } => {
            valid_iface(iface)?;
            valid_wg_b64_key(peer)?;
            if let Some(p) = psk_path {
                valid_path(p)?;
            }
            if let Some((host, port)) = endpoint {
                // v0.8.0: the endpoint host may be an IPv4 literal or
                // a resolvable hostname — wg(8) resolves it at apply
                // time (getaddrinfo under this process's pledge set,
                // `dns` included; no shell, so the charset bounds argv).
                if crate::model::parse_ipv4(host).is_none()
                    && !crate::model::valid_hostname(host)
                {
                    return Err(format!("bad endpoint host {:?}", host));
                }
                if *port == 0 {
                    return Err("bad endpoint port".to_string());
                }
            }
            if aips.is_empty() {
                return Err("peer needs at least one allowed_ip".to_string());
            }
            for a in aips {
                valid_aip(a)?;
            }
            if let Some(k) = pka {
                if *k == 0 || *k > 3600 {
                    return Err(format!("bad keepalive {}", k));
                }
            }
            Ok(())
        }
        WgPeerRemove { iface, peer } => {
            valid_iface(iface)?;
            valid_wg_b64_key(peer)
        }
        WgSetDescr { iface, peer, descr } => {
            valid_iface(iface)?;
            valid_wg_b64_key(peer)?;
            valid_desc(descr)
        }
        DhcpdTest { path } => valid_regfile(path),
        DhcpdRunning | DhcpdStop => Ok(()),
        DhcpdStart { ifaces } => {
            if ifaces.is_empty() {
                return Err("dhcpd start: no interfaces".to_string());
            }
            if ifaces.len() > 8 {
                return Err("dhcpd start: too many interfaces".to_string());
            }
            let mut seen = std::collections::BTreeSet::new();
            for i in ifaces {
                valid_iface(i)?;
                if !seen.insert(i) {
                    return Err(format!("dhcpd start: duplicate interface {:?}", i));
                }
            }
            Ok(())
        }
        UnboundTest { path } => valid_regfile(path),
        UnboundRunning | UnboundStop | UnboundStart => Ok(()),
        BgpdTest { path } => valid_regfile(path),
        BgpdRunning | BgpdStop | BgpdStart | BgpdReload => Ok(()),
        BgpdNeighborReset { peer } => {
            if !crate::model::valid_ip46(peer) {
                return Err(format!("bad peer address {:?}", peer));
            }
            Ok(())
        }
        IkedTest { content } | IkedDeploy { content } => {
            if content.len() > 64 * 1024 {
                return Err(format!("iked content too large ({} bytes)", content.len()));
            }
            Ok(())
        }
        IkedShow | IkedRunning | IkedStop | IkedStart | IkedReload => Ok(()),
        SysctlSet { name, value } => {
            valid_sysctl_name(name)?;
            valid_sysctl_value(value)
        }
        SysctlShow { name } => valid_sysctl_name(name),
        IfAutoconf { iface, .. } => valid_iface(iface),
        IfWlanApply { iface, path } => {
            valid_iface(iface)?;
            valid_regfile(path)
        }
        DhcpLeasedRunning => Ok(()),
        ResolvDeploy { path } => valid_regfile(path),
        ResolvShow => Ok(()),
    }
}

/// Build the ifconfig argv for the FIRST non-comment line of a
/// managed hostname.<if> artifact — netstart's per-line action
/// (`eval ifconfig $if <line>`), without the shell. Defense in depth:
/// every token is re-validated here even though omnid generated the
/// artifact (printable ASCII, no leading dash, bounded count) — the
/// parent trusts nothing, not even its own child. Returns Err for an
/// artifact with no applicable line (e.g. torn down to empty).
pub fn wlan_apply_argv(text: &str, iface: &str) -> Result<Vec<String>, String> {
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let toks: Vec<&str> = line.split_whitespace().collect();
        if toks.is_empty() || toks.len() > 32 {
            return Err("wlan artifact: bad line".to_string());
        }
        for t in &toks {
            if t.is_empty()
                || t.starts_with('-')
                || !t.chars().all(|c| c.is_ascii_graphic())
                || t.len() > 128
            {
                return Err(format!("wlan artifact: bad token {:?}", t));
            }
        }
        let mut argv = vec![iface.to_string()];
        argv.extend(toks.into_iter().map(|s| s.to_string()));
        return Ok(argv);
    }
    Err("wlan artifact: no ifconfig line".to_string())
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
        RouteGet { prefix } => run(ROUTE, route_argv("get", &prefix, None, false)),
        RouteAdd { prefix, gw, iface } => run(ROUTE, route_argv("add", &prefix, Some(&gw), iface)),
        RouteDelete { prefix } => run(ROUTE, route_argv("delete", &prefix, None, false)),
        // v0.7: WireGuard through wg(8) — argv carries only public
        // keys, paths and numbers; secrets travel in 0600 files that
        // wg(8) reads itself. The old ifconfig wgkey/wgpsk verbs put
        // the private key in ps(1)-visible argv (audit H1).
        WgSetKey { iface, path } => {
            run(WG, vec!["set".into(), iface, "private-key".into(), path])
        }
        WgSetPort { iface, port } => {
            run(WG, vec!["set".into(), iface, "listen-port".into(), port.to_string()])
        }
        WgSetPeer { iface, peer, psk_path, endpoint, aips, pka } => {
            let argv = wg_set_peer_argv(&iface, &peer, psk_path.as_deref(), endpoint, &aips, pka);
            run(WG, argv)
        }
        WgPeerRemove { iface, peer } => {
            run(WG, vec!["set".into(), iface, "peer".into(), peer, "remove".into()])
        }
        WgSetDescr { iface, peer, descr } => {
            run(IFCONFIG, vec![iface, "wgpeer".into(), peer, "wgdescr".into(), descr])
        }
        DhcpdTest { path } => run(DHCPD, vec!["-n".into(), "-c".into(), path]),
        DhcpdRunning => run(PGREP, vec!["-x".into(), "dhcpd".into()]),
        DhcpdStop => stop_service("dhcpd"),
        DhcpdStart { ifaces } => {
            // dhcpd(8) creates the lease database itself (db_startup:
            // open(path, O_WRONLY|O_CREAT) — the `cpath` promise it
            // needs is in the parent's set, and unveil confines any
            // creation to /var/db). The parent never touches the file.
            let argv: Vec<String> = ifaces.clone();
            run(DHCPD, argv)
        }
        UnboundTest { path } => run(UNBOUNDCHECKCONF, vec![path]),
        UnboundRunning => run(PGREP, vec!["-x".into(), "unbound".into()]),
        UnboundStop => stop_service("unbound"),
        UnboundStart => run(
            UNBOUND,
            vec!["-c".into(), "/var/unbound/etc/unbound.conf".into()],
        ),
        // v0.10: bgpd — start/reload semantics empirically verified
        // under the parent's exact pledge/unveil set (harness): bgpd
        // self-manages its 4-process privsep (root main + SE + RDE +
        // RTR engine as _bgpd), creates /var/run/bgpd.sock.0 without
        // needing any /var/run unveil from us (unix-socket bind is
        // not veil-gated, and a stale socket is unlinked at start),
        // and chroots to /var/bgpd (pre-created by install.sh).
        BgpdTest { path } => {
            // Fail closed on a missing chroot dir: bgpd would run with
            // its own sandbox silently degraded. This check lives HERE
            // (parent) — the child's veil cannot stat /var/bgpd.
            if !std::path::Path::new("/var/bgpd").is_dir() {
                return PrivRsp::Error {
                    detail: "bgpd: /var/bgpd is missing (run install.sh)".to_string(),
                };
            }
            run(BGPD, vec!["-n".into(), "-f".into(), path])
        }
        BgpdRunning => run(PGREP, vec!["-x".into(), "bgpd".into()]),
        BgpdStop => stop_service("bgpd"),
        BgpdStart => run(BGPD, Vec::new()),
        BgpdReload => {
            // pkill -HUP -x bgpd: exit 0 = signaled, 1 = no process
            // (died in between; verify catches the state mismatch).
            run(PKILL, vec!["-HUP".into(), "-x".into(), "bgpd".into()])
        }
        // bgpctl neighbor <peer> clear: "Stop and restart the BGP
        // session to the specified neighbor" (bgpctl(8)). bgpctl
        // self-pledges ("stdio rpath wpath cpath unix inet dns",
        // then tighter) — a subset of this process's set, so it runs
        // directly; the control socket is /var/run/bgpd.sock.0,
        // unveiled below (file-level, name-matched).
        BgpdNeighborReset { peer } => {
            run(BGPCTL, vec!["neighbor".into(), peer, "clear".into()])
        }
        // v0.12: iked. The PARENT owns the artifact and the validate
        // file (check_secrecy: root-or-current-user owned configs
        // only — the _omnid child cannot own them); both paths are
        // PARENT-chosen constants, never child input. Start: no argv
        // (reads /etc/iked.conf, the symlink). Reload: ikectl reload
        // over /var/run/iked.sock (unveiled rw, name-matched like
        // resolv.conf; ikectl self-pledges to a subset on connect).
        IkedTest { content } => match sys::iked_validate_write(&content) {
            Ok(path) => run(IKED, vec!["-n".into(), "-f".into(), path]),
            Err(e) => PrivRsp::Error { detail: e },
        },
        IkedDeploy { content } => match sys::iked_artifact_write(&content) {
            Ok(()) => PrivRsp::Output { code: 0, stdout: String::new(), stderr: String::new() },
            Err(e) => PrivRsp::Output { code: 1, stdout: String::new(), stderr: e },
        },
        IkedShow => match sys::iked_artifact_read() {
            Ok(c) => PrivRsp::Output { code: 0, stdout: c, stderr: String::new() },
            Err(e) => PrivRsp::Output { code: 1, stdout: String::new(), stderr: e },
        },
        IkedRunning => run(PGREP, vec!["-x".into(), "iked".into()]),
        IkedStop => stop_service("iked"),
        IkedStart => run(IKED, Vec::new()),
        IkedReload => run(IKECTL, vec!["reload".into()]),
        SysctlShow { .. } | SysctlSet { .. } => PrivRsp::Error {
            detail: "sysctl requests are served by the sysctl-setter, not this dispatch".to_string(),
        },
        IfAutoconf { iface, on } => run(
            IFCONFIG,
            vec![iface, "inet".into(), if on { "autoconf" } else { "-autoconf" }.into()],
        ),
        IfWlanApply { iface, path } => {
            // netstart's per-line action, applied live: read the
            // managed artifact (already valid_path-checked), re-validate
            // every token, exec ifconfig directly. No shell, no /etc
            // reads beyond the omnid-owned artifact.
            // Audit v0.9.1 M-1: CAP the read — a compromised child can
            // plant an arbitrarily large file in its own tree; the
            // parent must never allocate unbounded for it.
            match sys::read_file_capped(std::path::Path::new(&path), 64 * 1024) {
                Ok(text) => match wlan_apply_argv(&text, &iface) {
                    Ok(argv) => run(IFCONFIG, argv),
                    Err(e) => PrivRsp::Error { detail: e },
                },
                Err(e) => PrivRsp::Error { detail: e },
            }
        }
        DhcpLeasedRunning => run(PGREP, vec!["-x".into(), "dhcpleased".into()]),
        ResolvDeploy { path } => {
            // Read the artifact (validated under /var/omnid) and write
            // its content to /etc/resolv.conf in place.
            // Audit v0.9.1 M-1: capped read, same rationale as
            // IfWlanApply — never allocate unbounded for a
            // child-supplied file.
            let content = match sys::read_file_capped(std::path::Path::new(&path), 64 * 1024) {
                Ok(c) => c,
                Err(e) => {
                    return PrivRsp::Error { detail: e };
                }
            };
            match sys::resolv_write(&content) {
                Ok(()) => PrivRsp::Output { code: 0, stdout: String::new(), stderr: String::new() },
                Err(e) => PrivRsp::Output { code: 1, stdout: String::new(), stderr: e },
            }
        }
        ResolvShow => match sys::resolv_read() {
            Ok(c) => PrivRsp::Output { code: 0, stdout: c, stderr: String::new() },
            Err(e) => PrivRsp::Output { code: 1, stdout: String::new(), stderr: e },
        },
    }
}

/// Stop a named service: SIGTERM all its processes, then wait
/// (bounded) for them to die; SIGKILL as a last resort. `name` is a
/// parent-chosen constant ("dhcpd", "unbound"), never child input.
/// Runs in the parent, which can block for up to ~7s — acceptable
/// because the child serializes transactions anyway and its liveness
/// ping queues behind this call rather than failing.
fn stop_service(name: &str) -> PrivRsp {
    let name = name.to_string();
    // pkill exit 1 = "no processes matched" — the desired state.
    match sys::run(PKILL, &["-x", &name]) {
        Ok((0, _, _)) | Ok((1, _, _)) => {}
        Ok((code, out, err)) => {
            return PrivRsp::Output { code, stdout: out, stderr: err };
        }
        Err(e) => return PrivRsp::Error { detail: e },
    }
    // Wait up to 5s for a clean exit.
    for _ in 0..20 {
        match sys::run(PGREP, &["-x", &name]) {
            Ok((1, _, _)) => return PrivRsp::Output { code: 0, stdout: String::new(), stderr: String::new() },
            Ok((0, _, _)) => {
                // still alive; keep waiting
                std::thread::sleep(std::time::Duration::from_millis(250));
            }
            Ok((code, out, err)) => return PrivRsp::Output { code, stdout: out, stderr: err },
            Err(e) => return PrivRsp::Error { detail: e },
        }
    }
    // Escalate.
    let _ = sys::run(PKILL, &["-9", "-x", &name]);
    for _ in 0..8 {
        match sys::run(PGREP, &["-x", &name]) {
            Ok((1, _, _)) => return PrivRsp::Output { code: 0, stdout: String::new(), stderr: String::new() },
            Ok(_) => std::thread::sleep(std::time::Duration::from_millis(250)),
            Err(e) => return PrivRsp::Error { detail: e },
        }
    }
    PrivRsp::Output {
        code: 1,
        stdout: String::new(),
        stderr: format!("{} did not exit after SIGKILL", name),
    }
}

/// Build the wg(8) argv for one peer add/replace. ARGV-HYGIENE: this
/// must never carry a secret — the preshared key travels as a FILE
/// PATH (the child writes a 0600 file under /var/omnid/tmp, wg(8)
/// reads it as root), and the peer key is public. Endpoint is a single
/// "addr:port" token; allowed-ips is wg(8)'s comma-joined form.
pub fn wg_set_peer_argv(
    iface: &str,
    peer: &str,
    psk_path: Option<&str>,
    endpoint: Option<(String, u16)>,
    aips: &[String],
    pka: Option<u32>,
) -> Vec<String> {
    let mut argv = vec!["set".to_string(), iface.to_string(), "peer".to_string(), peer.to_string()];
    if let Some(p) = psk_path {
        argv.push("preshared-key".into());
        argv.push(p.to_string());
    }
    if let Some((addr, port)) = endpoint {
        argv.push("endpoint".into());
        argv.push(format!("{}:{}", addr, port));
    }
    if !aips.is_empty() {
        argv.push("allowed-ips".into());
        argv.push(aips.join(","));
    }
    if let Some(k) = pka {
        argv.push("persistent-keepalive".into());
        argv.push(k.to_string());
    }
    argv
}

/// Build route(8) argv for the net/host and iface forms.
///
/// route(8) facts (verified on OpenBSD 8.0): `-net X/32` fails with
/// "netmask missing" — /32 destinations MUST use the `-host` form
/// (e.g. `route -n add -host 10.0.0.5 127.0.1.1`). `-iface` is a FLAG
/// ("destination directly reachable", clears RTF_GATEWAY), not a
/// keyword: the gateway token is still an address, and it must be an
/// address ON the interface — `route add -net X/24 -iface wg0` dies
/// with "bad address" (the interface name is parsed as a hostname).
pub fn route_argv(cmd: &str, prefix: &str, gw: Option<&str>, iface: bool) -> Vec<String> {
    // prefix is validated to be "a.b.c.d/N" before this runs.
    let (form, dest) = if prefix.ends_with("/32") {
        ("-host", prefix.trim_end_matches("/32").to_string())
    } else {
        ("-net", prefix.to_string())
    };
    let mut argv = vec!["-n".to_string(), cmd.to_string()];
    if iface {
        argv.push("-iface".to_string());
    }
    argv.push(form.to_string());
    argv.push(dest);
    if let Some(g) = gw {
        argv.push(g.to_string());
    }
    argv
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_regfile_refuses_fifos_sockets_dirs_and_symlinks() {
        // v0.13.3 pentest regression: the parent must refuse to open
        // non-regular files at child-supplied paths — a planted FIFO
        // blocked open(2) forever (live parent wedge). Runs on the
        // target as root (tests live under cargo test on the VM).
        use std::os::unix::net::UnixListener;
        let sockp = "/var/omnid/tmp/pff-unit.sock";
        let _ = std::fs::remove_file(sockp);
        let _l = UnixListener::bind(sockp).unwrap(); // a socket is not a regular file
        assert!(validate(&PrivReq::PfValidate { path: sockp.to_string() })
            .unwrap_err()
            .contains("not a regular file"));
        let _ = std::fs::remove_file(sockp);

        assert!(validate(&PrivReq::PfValidate { path: "/var/omnid/tmp".to_string() })
            .unwrap_err()
            .contains("not a regular file"));

        // a symlink to a regular file is refused too (lstat semantics)
        let real = "/var/omnid/tmp/pff-unit-real";
        std::fs::write(real, "x").unwrap();
        let link = "/var/omnid/tmp/pff-unit-link";
        let _ = std::fs::remove_file(link);
        std::os::unix::fs::symlink(real, link).unwrap();
        assert!(validate(&PrivReq::PfValidate { path: link.to_string() })
            .unwrap_err()
            .contains("not a regular file"));
        let _ = std::fs::remove_file(real);
        let _ = std::fs::remove_file(link);

        // a regular file passes; a missing path passes (consumer
        // errors cleanly on ENOENT)
        std::fs::write(real, "x").unwrap();
        assert!(validate(&PrivReq::PfValidate { path: real.to_string() }).is_ok());
        let _ = std::fs::remove_file(real);
        assert!(validate(&PrivReq::PfValidate {
            path: "/var/omnid/tmp/pff-nonexistent".to_string()
        })
        .is_ok());
    }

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
        assert!(valid_prefix("10.99.0.1/32").is_ok()); // /32 host routes allowed (v0.4.1)
        assert!(valid_addr("127.0.1.1").is_ok());
        assert!(valid_addr("127.0.1.1;reboot").is_err());
        assert!(valid_prefix("banana/24").is_err());
    }

    #[test]
    fn route_argv_forms() {
        // net form
        assert_eq!(
            route_argv("add", "10.99.0.0/24", Some("127.0.1.1"), false),
            vec!["-n", "add", "-net", "10.99.0.0/24", "127.0.1.1"]
        );
        // /32 -> host form (route(8) rejects "-net X/32")
        assert_eq!(
            route_argv("add", "10.99.0.5/32", Some("127.0.1.1"), false),
            vec!["-n", "add", "-host", "10.99.0.5", "127.0.1.1"]
        );
        assert_eq!(
            route_argv("get", "10.99.0.5/32", None, false),
            vec!["-n", "get", "-host", "10.99.0.5"]
        );
        // interface route: -iface flag + address gateway
        assert_eq!(
            route_argv("add", "10.99.1.0/24", Some("10.99.9.1"), true),
            vec!["-n", "add", "-iface", "-net", "10.99.1.0/24", "10.99.9.1"]
        );
        // host iface route
        assert_eq!(
            route_argv("add", "10.99.3.7/32", Some("10.99.9.1"), true),
            vec!["-n", "add", "-iface", "-host", "10.99.3.7", "10.99.9.1"]
        );
        assert_eq!(
            route_argv("delete", "10.99.0.5/32", None, false),
            vec!["-n", "delete", "-host", "10.99.0.5"]
        );
    }

    #[test]
    fn route_request_validation() {
        assert!(validate(&PrivReq::RouteAdd { prefix: "10.99.0.0/24".into(), gw: "127.0.1.1".into(), iface: false }).is_ok());
        assert!(validate(&PrivReq::RouteAdd { prefix: "10.99.0.5/32".into(), gw: "127.0.1.1".into(), iface: false }).is_ok());
        assert!(validate(&PrivReq::RouteAdd { prefix: "10.99.0.5/32".into(), gw: "bogus".into(), iface: false }).is_err());
        assert!(validate(&PrivReq::RouteGet { prefix: "10.99.0.5/32".into() }).is_ok());
        assert!(validate(&PrivReq::RouteGet { prefix: "10.99.0.0/33".into() }).is_err());
        assert!(validate(&PrivReq::RouteDelete { prefix: "10.99.0.5/32".into() }).is_ok());
    }

    #[test]
    fn mtu_bounds() {
        assert!(validate(&PrivReq::IfMtu { iface: "lo1".into(), mtu: 8000 }).is_ok());
        assert!(validate(&PrivReq::IfMtu { iface: "lo1".into(), mtu: 0 }).is_err());
        assert!(validate(&PrivReq::IfMtu { iface: "lo1".into(), mtu: 9_999_999 }).is_err());
    }

    // ---- v0.4 ----

    const K: &str = "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXd7ulHbksK=";

    #[test]
    fn wg_key_requests() {
        // key FILE PATHS now, not key values — argv must never carry secrets
        assert!(validate(&PrivReq::WgSetKey { iface: "wg0".into(), path: "/var/omnid/tmp/wg-key-t123".into() }).is_ok());
        assert!(validate(&PrivReq::WgSetKey { iface: "wg0".into(), path: "/etc/wg0.key".into() }).is_err());
        assert!(validate(&PrivReq::WgSetKey { iface: "wg0".into(), path: "/var/omnid/tmp/../etc/master.passwd".into() }).is_err());
        assert!(validate(&PrivReq::WgSetKey { iface: "wg0;rm".into(), path: "/var/omnid/tmp/wg-key-t123".into() }).is_err());
        assert!(validate(&PrivReq::WgSetPort { iface: "wg0".into(), port: 51820 }).is_ok());
        assert!(validate(&PrivReq::WgSetPort { iface: "wg0".into(), port: 0 }).is_err());
    }

    #[test]
    fn wg_peer_requests() {
        let mk = |psk: bool, ep: Option<(&str, u16)>, aips: Vec<&str>, pka: Option<u32>| PrivReq::WgSetPeer {
            iface: "wg0".into(),
            peer: K.into(),
            psk_path: if psk { Some("/var/omnid/tmp/wg-psk-t123".into()) } else { None },
            endpoint: ep.map(|(a, p)| (a.to_string(), p)),
            aips: aips.into_iter().map(|s| s.to_string()).collect(),
            pka,
        };
        assert!(validate(&mk(true, Some(("203.0.113.9", 51820)), vec!["10.99.0.0/24", "10.99.9.9/32"], Some(25))).is_ok());
        // psk path must stay under /var/omnid
        let bad_psk = PrivReq::WgSetPeer {
            iface: "wg0".into(),
            peer: K.into(),
            psk_path: Some("/root/psk".into()),
            endpoint: None,
            aips: vec!["10.0.0.0/8".into()],
            pka: None,
        };
        assert!(validate(&bad_psk).is_err());
        // empty aips rejected
        assert!(validate(&mk(true, None, vec![], None)).is_err());
        // /32 aips ARE allowed (unlike routes)
        assert!(validate(&mk(true, None, vec!["10.99.1.1/32"], None)).is_ok());
        // bad endpoint (injection shapes still rejected; plain
        // hostnames are ALLOWED since v0.8.0 — see below)
        assert!(validate(&mk(true, Some(("vpn.example.com;rm", 51820)), vec!["10.0.0.0/8"], None)).is_err());
        // endpoint port 0
        assert!(validate(&mk(true, Some(("203.0.113.9", 0)), vec!["10.0.0.0/8"], None)).is_err());
        assert!(validate(&mk(false, None, vec!["10.0.0.0/8"], None)).is_ok()); // no psk is fine
        // v0.8.0: hostname endpoint hosts are accepted (wg(8)
        // resolves them under the parent's pledge set); injection
        // shapes are not hostnames and are rejected.
        assert!(validate(&mk(true, Some(("upstream.example.org", 51820)), vec!["10.0.0.0/8"], None)).is_ok());
        assert!(validate(&mk(true, Some(("example.org;rm -rf", 51820)), vec!["10.0.0.0/8"], None)).is_err());
        assert!(validate(&mk(true, Some(("-F", 51820)), vec!["10.0.0.0/8"], None)).is_err());
        // keepalive out of range
        assert!(validate(&mk(true, None, vec!["10.0.0.0/8"], Some(4000))).is_err());
        // malformed aip
        assert!(validate(&mk(true, None, vec!["banana/24"], None)).is_err());
        assert!(validate(&PrivReq::WgPeerRemove { iface: "wg0".into(), peer: K.into() }).is_ok());
        assert!(validate(&PrivReq::WgPeerRemove { iface: "wg0".into(), peer: "bogus".into() }).is_err());
        // descriptions (ifconfig path): injection-smuggling rejected
        assert!(validate(&PrivReq::WgSetDescr { iface: "wg0".into(), peer: K.into(), descr: "dc1 uplink".into() }).is_ok());
        assert!(validate(&PrivReq::WgSetDescr { iface: "wg0".into(), peer: K.into(), descr: "-F /etc/passwd".into() }).is_err());
        assert!(validate(&PrivReq::WgSetDescr { iface: "wg0".into(), peer: "bogus".into(), descr: "x".into() }).is_err());
    }

    #[test]
    fn wg_set_peer_argv_never_carries_secrets() {
        let aips = vec!["10.99.0.0/24".to_string(), "10.99.9.7/32".to_string()];
        let argv = wg_set_peer_argv(
            "wg0",
            K,
            Some("/var/omnid/tmp/wg-psk-t123"),
            Some(("203.0.113.10".to_string(), 51820)),
            &aips,
            Some(25),
        );
        assert_eq!(
            argv,
            vec![
                "set", "wg0", "peer", K,
                "preshared-key", "/var/omnid/tmp/wg-psk-t123",
                "endpoint", "203.0.113.10:51820",
                "allowed-ips", "10.99.0.0/24,10.99.9.7/32",
                "persistent-keepalive", "25",
            ]
        );
        // minimal peer: no secret-looking tokens at all
        let argv = wg_set_peer_argv("wg0", K, None, None, &["10.0.0.0/8".to_string()], None);
        assert_eq!(argv, vec!["set", "wg0", "peer", K, "allowed-ips", "10.0.0.0/8"]);
    }

    #[test]
    fn dhcpd_requests() {
        assert!(validate(&PrivReq::DhcpdTest { path: "/var/omnid/tmp/v.conf".into() }).is_ok());
        assert!(validate(&PrivReq::DhcpdTest { path: "/etc/dhcpd.conf".into() }).is_err());
        assert!(validate(&PrivReq::DhcpdRunning).is_ok());
        assert!(validate(&PrivReq::DhcpdStop).is_ok());
        assert!(validate(&PrivReq::DhcpdStart { ifaces: vec!["vether0".into()] }).is_ok());
        assert!(validate(&PrivReq::DhcpdStart { ifaces: vec![] }).is_err());
        assert!(validate(&PrivReq::DhcpdStart { ifaces: vec!["vether0".into(), "vether0".into()] }).is_err());
        assert!(validate(&PrivReq::DhcpdStart { ifaces: vec!["x;rm".into()] }).is_err());
    }

    #[test]
    fn unbound_requests() {
        assert!(validate(&PrivReq::UnboundTest { path: "/var/omnid/tmp/v.conf".into() }).is_ok());
        assert!(validate(&PrivReq::UnboundTest { path: "/var/unbound/etc/unbound.conf".into() }).is_err());
        assert!(validate(&PrivReq::UnboundTest { path: "/etc/unbound.conf".into() }).is_err());
        assert!(validate(&PrivReq::UnboundRunning).is_ok());
        assert!(validate(&PrivReq::UnboundStop).is_ok());
        assert!(validate(&PrivReq::UnboundStart).is_ok());
    }

    #[test]
    fn wlan_apply_argv_builds_and_rejects() {
        // netstart's per-line action, argv-validated:
        let art = "# GENERATED BY omnid -- DO NOT EDIT.\n# line two\n\
                   nwid AP wpakey 12345678 chan 6 media autoselect mode 11n mediaopt hostap up\n";
        let argv = wlan_apply_argv(art, "athn0").unwrap();
        assert_eq!(
            argv,
            vec![
                "athn0", "nwid", "AP", "wpakey", "12345678", "chan", "6",
                "media", "autoselect", "mode", "11n", "mediaopt", "hostap", "up",
            ]
        );
        // comments/blank-only artifact has nothing to apply
        assert!(wlan_apply_argv("# only comments\n\n", "athn0").is_err());
        // empty (torn-down) artifact
        assert!(wlan_apply_argv("", "athn0").is_err());
        // dash-prefixed token is rejected (ifconfig flag-lookalike)
        assert!(wlan_apply_argv("nwid -F /etc/passwd\n", "athn0").is_err());
        // non-graphic token is rejected
        assert!(wlan_apply_argv("nwid aéb\n", "athn0").is_err());
    }

    #[test]
    fn v06_requests() {
        // sysctl (v0.6.1: arbitrary lexically-valid knobs and value
        // strings — existence is checked live, not structurally)
        assert!(validate(&PrivReq::SysctlSet { name: "net.inet.ip.forwarding".into(), value: "1".into() }).is_ok());
        assert!(validate(&PrivReq::SysctlSet { name: "kern.somaxconn".into(), value: "512".into() }).is_ok());
        assert!(validate(&PrivReq::SysctlSet { name: "kern.hostname".into(), value: "r1.example.com".into() }).is_ok());
        assert!(validate(&PrivReq::SysctlSet { name: "net.inet.ip.forwarding".into(), value: "yes".into() }).is_ok());
        // injection-shaped name / value
        assert!(validate(&PrivReq::SysctlSet { name: "net.inet.ip.forwarding;reboot".into(), value: "1".into() }).is_err());
        assert!(validate(&PrivReq::SysctlSet { name: "net.inet.ip.forwarding".into(), value: "-1".into() }).is_err());
        assert!(validate(&PrivReq::SysctlSet { name: "net.inet.ip.forwarding".into(), value: "a=b".into() }).is_err());
        assert!(validate(&PrivReq::SysctlSet { name: "net.inet.ip.forwarding".into(), value: "a b".into() }).is_err());
        // structure: single label, empty label
        assert!(validate(&PrivReq::SysctlSet { name: "kern".into(), value: "1".into() }).is_err());
        assert!(validate(&PrivReq::SysctlSet { name: "net.inet..forwarding".into(), value: "1".into() }).is_err());
        assert!(validate(&PrivReq::SysctlShow { name: "net.inet.icmp.rediraccept".into() }).is_ok());
        assert!(validate(&PrivReq::SysctlShow { name: "hw.setperf".into() }).is_ok());
        // autoconf
        assert!(validate(&PrivReq::IfAutoconf { iface: "em0".into(), on: true }).is_ok());
        assert!(validate(&PrivReq::IfAutoconf { iface: "em0;rm".into(), on: true }).is_err());
        // wireless live-apply (v0.7.3): netstart's per-line action
        assert!(validate(&PrivReq::IfWlanApply {
            iface: "athn0".into(),
            path: "/var/omnid/artifacts/hostname.athn0".into()
        })
        .is_ok());
        assert!(validate(&PrivReq::IfWlanApply {
            iface: "athn0".into(),
            path: "/etc/hostname.athn0".into()
        })
        .is_err());
        // resolver
        assert!(validate(&PrivReq::DhcpLeasedRunning).is_ok());
        assert!(validate(&PrivReq::ResolvDeploy { path: "/var/omnid/artifacts/resolv.conf".into() }).is_ok());
        assert!(validate(&PrivReq::ResolvDeploy { path: "/etc/resolv.conf".into() }).is_err());
        assert!(validate(&PrivReq::ResolvShow).is_ok());
    }
}
