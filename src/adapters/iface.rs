//! Interface adapter — declarative diff-apply over ifconfig(8).
//!
//! Only interfaces named in the config are managed (managed-subset
//! semantics, `strict` makes ips authoritative). Verification re-parses
//! live state; hashing feeds the combined snapshot used for verified
//! reverts.
//!
//! v0.7.2: WIRELESS ([interfaces.X.wireless]) is applied at BOOT via
//! the managed /etc/hostname.<X> artifact — the pf.conf symlink
//! pattern, consumed by netstart(8). The wpakey therefore never
//! crosses the runtime RPC surface and never appears in any process
//! argv (OpenBSD exposes argv to every local user via ps(1) —
//! security-audit H1). The artifact is the only application path;
//! verification and drift compare it against a fresh regeneration,
//! exactly like the dhcpd/unbound artifacts. netstart facts, all
//! VM-verified: lines are split on RAW whitespace (no quote
//! processing — nwids may not contain spaces, enforced at model
//! check); comment lines are skipped; a non-inet line is applied as
//! `ifconfig <if> <line>` verbatim; netstart normalizes the file to
//! root:wheel (the _omnid-owned artifact draws a cosmetic WARNING and
//! a chown at each boot — the supervisor's chown loop restores
//! _omnid ownership at daemon start, and tmp+rename lets the child
//! replace the root-owned file regardless).

use crate::model::{parse_addr_prefix, Config, InterfaceCfg, WirelessCfg};
use crate::ops;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

/// Parsed live state of one interface (from `ifconfig <name>`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct IfaceState {
    pub addrs: Vec<(String, u8)>,
    pub mtu: Option<u32>,
    pub description: Option<String>,
    pub up: bool,
    /// IPv4 autoconf (dhcpleased) armed — the AUTOCONF4 flag.
    pub autoconf: bool,
}

/// "0xffffff00" -> 24 (None if non-contiguous).
fn netmask_hex_to_prefix(hex: &str) -> Option<u8> {
    let v = u32::from_str_radix(hex.trim_start_matches("0x"), 16).ok()?;
    if v == 0 {
        return Some(0);
    }
    let ones = v.count_ones();
    // Top-contiguous mask: all set bits are the high bits, i.e. the
    // number of set bits plus the number of trailing zeros is 32.
    if ones + v.trailing_zeros() == 32 {
        Some(ones as u8)
    } else {
        None
    }
}

pub fn parse_ifconfig_output(out: &str) -> IfaceState {
    let mut st = IfaceState::default();
    for (idx, line) in out.lines().enumerate() {
        let line = line.trim_start();
        // Audit M8: flags and mtu live ONLY on the first line (the
        // interface header). Scanning every line let a description
        // like "flags=<UP" corrupt the parsed link state.
        if idx == 0 {
            if let Some(rest) = line.split("flags=").nth(1) {
                if rest.contains("<UP") {
                    st.up = true;
                }
                if rest.contains("AUTOCONF4") {
                    st.autoconf = true;
                }
            }
            if let Some(pos) = line.find("mtu ") {
                let mtu_str: String = line[pos + 4..]
                    .chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect();
                if let Some(m) = mtu_str.parse().ok() {
                    st.mtu = Some(m);
                }
            }
        }
        if let Some(a) = line.strip_prefix("description: ") {
            st.description = Some(a.trim().to_string());
        } else if let Some(rest) = line.strip_prefix("inet ") {
            let mut it = rest.split_whitespace();
            if let (Some(addr), Some(_kw), Some(mask)) = (it.next(), it.next(), it.next()) {
                if let Some(p) = netmask_hex_to_prefix(mask) {
                    st.addrs.push((addr.to_string(), p));
                }
            }
        }
    }
    st
}

pub fn state(name: &str) -> Result<IfaceState, String> {
    let (code, out, err) = ops::get().if_show(name)?;
    if code != 0 {
        return Err(format!("ifconfig {}: {}", name, err.trim()));
    }
    Ok(parse_ifconfig_output(&out))
}

/// Deterministic one-line serialization for hashing. Interfaces with
/// IPv4 autoconf (dhcpleased) armed have VOLATILE addresses — a lease
/// renewal may legitimately change them — so only the address COUNT
/// is hashed there, not the values.
pub fn state_line(name: &str, artifacts: &Path) -> Result<String, String> {
    let mut line = match state(name) {
        Ok(s) => hash_line(&s),
        Err(_) => "<missing>".to_string(),
    };
    // v0.7.2: the boot-applied wireless artifact is part of this
    // interface's committed state — reverting a transaction restores
    // the previous artifact bytes, so it must feed the hash.
    let hp = hostname_artifact_path(artifacts, name);
    if let Ok(c) = std::fs::read_to_string(&hp) {
        line.push_str(&format!(",hostname-if:{}", crate::sys::sha256_hex(&c)));
    }
    Ok(line)
}

fn hash_line(s: &IfaceState) -> String {
    let addrs: String = if s.autoconf {
        format!("count:{}", s.addrs.len())
    } else {
        format!("{:?}", s.addrs)
    };
    format!(
        "addrs={},mtu={:?},desc={:?},up={},autoconf={}",
        addrs, s.mtu, s.description, s.up, s.autoconf
    )
}

/// Path of the managed /etc/hostname.<if> artifact (v0.7.2). At
/// install time /etc/hostname.<if> becomes a symlink to this file
/// (the pf.conf pattern), so netstart(8) applies it at boot.
pub fn hostname_artifact_path(artifacts: &Path, name: &str) -> PathBuf {
    artifacts.join(format!("hostname.{}", name))
}

/// Generate the managed hostname.<if> artifact content: a banner and
/// the single ifconfig(8) line netstart applies at boot. Keyword
/// order is the source-verified v0.6 sequence: nwid BEFORE wpakey
/// (wpakey hashes against the nwid), media BEFORE mode. The wpakey
/// lives here and nowhere else in any process's runtime.
pub fn generate_hostname(w: &WirelessCfg) -> String {
    let mut s = String::from(
        "# GENERATED BY omnid -- DO NOT EDIT. Hand edits are detected by\n\
         # `omnid audit` and reverted with `omnid audit --fix`.\n",
    );
    s.push_str(&format!(
        "nwid {} wpakey {} chan {} media autoselect",
        w.nwid, w.wpakey, w.chan
    ));
    if let Some(m) = &w.mode {
        s.push_str(&format!(" mode {}", m));
    }
    if w.hostap {
        s.push_str(" mediaopt hostap");
    }
    s.push_str(" up\n");
    s
}

/// Write the wireless artifact iff its content changes. `w == None`
/// is the managed-subset teardown: the iface stays (or leaves) the
/// config without a wireless section, and the artifact becomes empty
/// (netstart reads no commands from it).
fn sync_hostname_artifact(
    artifacts: &Path,
    name: &str,
    w: Option<&WirelessCfg>,
) -> Result<(), String> {
    let path = hostname_artifact_path(artifacts, name);
    let text = match w {
        Some(w) => generate_hostname(w),
        None => String::new(),
    };
    let current = std::fs::read_to_string(&path).unwrap_or_default();
    if current == text {
        return Ok(());
    }
    crate::sys::atomic_write(&path, &text, 0o600)
}

fn desired_addrs(icfg: &InterfaceCfg) -> Vec<(String, u8)> {
    icfg.ips
        .iter()
        .filter_map(|ip| parse_addr_prefix(ip))
        .map(|ap| (ap.addr, ap.prefix))
        .collect()
}

fn cfg_iface<'a>(cfg: &'a Config, name: &str) -> Option<&'a InterfaceCfg> {
    cfg.interfaces.get(name)
}

/// Validate: every managed interface exists (or is marked `create`,
/// which lets apply() bring it into existence).
pub fn validate(cfg: &Config) -> Result<(), String> {
    for (name, icfg) in &cfg.interfaces {
        match state(name) {
            Ok(_) => {}
            Err(e) => {
                if !icfg.create {
                    return Err(e);
                }
            }
        }
    }
    Ok(())
}

/// Diff-apply: ensure desired addrs present, remove previously-managed
/// addrs that are no longer desired (all addrs if strict), fix
/// mtu/description/link-state if configured. Interfaces marked
/// `create` are created when missing; interfaces omnid created are
/// destroyed when they leave the config.
pub fn apply(cfg: &Config, old: &Config, artifacts: &Path) -> Result<(), String> {
    for (name, icfg) in &cfg.interfaces {
        let mut cur = state(name);
        if cur.is_err() && icfg.create {
            let (code, _o, err) = ops::get().if_create(name)?;
            if code != 0 {
                return Err(format!("ifconfig {}: create: {}", name, err.trim()));
            }
            cur = state(name);
        }
        let cur = cur?;
        let desired = desired_addrs(icfg);
        let old_desired: Vec<(String, u8)> = cfg_iface(old, name)
            .map(desired_addrs)
            .unwrap_or_default();

        // Removals: managed-subset (in old set but not desired), or
        // everything not desired when strict.
        for (addr, _p) in &cur.addrs {
            let remove = if icfg.strict {
                !desired.iter().any(|(a, _)| a == addr)
            } else {
                old_desired.iter().any(|(a, _)| a == addr) && !desired.iter().any(|(a, _)| a == addr)
            };
            if remove {
                let (code, _o, err) = ops::get().if_del_addr(name, addr)?;
                if code != 0 {
                    return Err(format!("ifconfig {}: delete {}: {}", name, addr, err.trim()));
                }
            }
        }
        // Additions.
        for (addr, prefix) in &desired {
            if !cur.addrs.iter().any(|(a, p)| a == addr && p == prefix) {
                let (code, _o, err) = ops::get().if_alias(name, addr, *prefix)?;
                if code != 0 {
                    return Err(format!("ifconfig {}: add {}/{}: {}", name, addr, prefix, err.trim()));
                }
            }
        }
        // MTU.
        if let Some(m) = icfg.mtu {
            if cur.mtu != Some(m) {
                let (code, _o, err) = ops::get().if_mtu(name, m)?;
                if code != 0 {
                    return Err(format!("ifconfig {}: mtu {}: {}", name, m, err.trim()));
                }
            }
        }
        // Description.
        if let Some(d) = &icfg.description {
            if cur.description.as_deref() != Some(d.as_str()) {
                let (code, _o, err) = ops::get().if_desc(name, d)?;
                if code != 0 {
                    return Err(format!("ifconfig {}: description: {}", name, err.trim()));
                }
            }
        }
        // Link state.
        match icfg.up {
            Some(true) if !cur.up => {
                let (code, _o, err) = ops::get().if_up(name)?;
                if code != 0 {
                    return Err(format!("ifconfig {}: up: {}", name, err.trim()));
                }
            }
            Some(false) if cur.up => {
                let (code, _o, err) = ops::get().if_down(name)?;
                if code != 0 {
                    return Err(format!("ifconfig {}: down: {}", name, err.trim()));
                }
            }
            _ => {}
        }
        // DHCP (dhcpleased autoconf): arm if desired; disarm if the
        // previous config armed it and the new one does not manage
        // it (managed-subset — a manually-armed autoconf is left
        // alone).
        if icfg.dhcp && !cur.autoconf {
            let (code, _o, err) = ops::get().if_autoconf(name, true)?;
            if code != 0 {
                return Err(format!("ifconfig {}: inet autoconf: {}", name, err.trim()));
            }
        } else if !icfg.dhcp
            && cur.autoconf
            && cfg_iface(old, name).map(|o| o.dhcp).unwrap_or(false)
        {
            let (code, _o, err) = ops::get().if_autoconf(name, false)?;
            if code != 0 {
                return Err(format!("ifconfig {}: inet -autoconf: {}", name, err.trim()));
            }
        }
        // Wireless (v0.7.2): the hostname.<if> artifact IS the
        // application path — netstart applies it at boot. Nothing
        // live, nothing secret across the RPC, ever.
        sync_hostname_artifact(artifacts, name, icfg.wireless.as_ref())?;
        // Managed-subset teardown: the iface stays managed but its
        // wireless section was removed.
        if icfg.wireless.is_none()
            && cfg_iface(old, name).and_then(|o| o.wireless.as_ref()).is_some()
        {
            sync_hostname_artifact(artifacts, name, None)?;
        }
    }

    // Interfaces that leave the config: destroy if omnid created them;
    // otherwise remove addresses they used to manage (managed-subset).
    for (name, ocfg) in &old.interfaces {
        if cfg.interfaces.contains_key(name) {
            continue;
        }
        // Wireless teardown travels with the iface leaving the config.
        if ocfg.wireless.is_some() {
            sync_hostname_artifact(artifacts, name, None)?;
        }
        match state(name) {
            Err(_) => continue, // already gone
            Ok(cur) => {
                if ocfg.create {
                    let (code, _o, err) = ops::get().if_destroy(name)?;
                    if code != 0 {
                        return Err(format!("ifconfig {}: destroy: {}", name, err.trim()));
                    }
                } else {
                    // Disarm autoconf if this config armed it.
                    if ocfg.dhcp && cur.autoconf {
                        let (code, _o, err) = ops::get().if_autoconf(name, false)?;
                        if code != 0 {
                            return Err(format!("ifconfig {}: inet -autoconf: {}", name, err.trim()));
                        }
                    }
                    let old_desired = desired_addrs(ocfg);
                    for (addr, _p) in &cur.addrs {
                        if old_desired.iter().any(|(a, _)| a == addr) {
                            let (code, _o, err) = ops::get().if_del_addr(name, addr)?;
                            if code != 0 {
                                return Err(format!("ifconfig {}: delete {}: {}", name, addr, err.trim()));
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

/// Verify live state matches desired for every managed interface.
pub fn verify(cfg: &Config, artifacts: &Path) -> Result<(), String> {
    for (name, icfg) in &cfg.interfaces {
        let cur = state(name)?;
        let desired = desired_addrs(icfg);
        let old_desired: Vec<(String, u8)> = Vec::new(); // verification is vs desired only
        let _ = old_desired;
        for (addr, prefix) in &desired {
            if !cur.addrs.iter().any(|(a, p)| a == addr && p == prefix) {
                return Err(format!("verify iface {}: address {}/{} missing", name, addr, prefix));
            }
        }
        if icfg.strict {
            for (addr, _p) in &cur.addrs {
                if !desired.iter().any(|(a, _)| a == addr) {
                    return Err(format!("verify iface {}: unmanaged address {} present (strict)", name, addr));
                }
            }
        }
        if let Some(m) = icfg.mtu {
            if cur.mtu != Some(m) {
                return Err(format!("verify iface {}: mtu {:?} != {}", name, cur.mtu, m));
            }
        }
        if let Some(d) = &icfg.description {
            if cur.description.as_deref() != Some(d.as_str()) {
                return Err(format!("verify iface {}: description mismatch", name));
            }
        }
        if icfg.up == Some(true) && !cur.up {
            return Err(format!("verify iface {}: link should be up", name));
        }
        if icfg.up == Some(false) && cur.up {
            return Err(format!("verify iface {}: link should be down", name));
        }
        if icfg.dhcp && !cur.autoconf {
            return Err(format!("verify iface {}: dhcp autoconf should be armed", name));
        }
        // Wireless: verified against a fresh regeneration of the
        // boot artifact (the dhcpd/unbound pattern) — the live
        // ieee80211 report is boot-stale by design and not checked.
        if let Some(w) = &icfg.wireless {
            let path = hostname_artifact_path(artifacts, name);
            let disk = std::fs::read_to_string(&path).unwrap_or_default();
            if disk != generate_hostname(w) {
                return Err(format!("verify iface {}: wireless artifact mismatch", name));
            }
        }
    }
    Ok(())
}

/// Drift report (managed ifaces only) for audit/status. Wireless drift
/// is artifact drift (boot-applied config), reported through the
/// interfaces array like the rest.
pub fn drift(cfg: &Config, old: &Config, artifacts: &Path) -> Value {
    let mut out = Vec::new();
    for (name, icfg) in &cfg.interfaces {
        let cur = state(name);
        let desired = desired_addrs(icfg);
        match cur {
            Err(e) => out.push(json!({"iface": name, "error": e})),
            Ok(cur) => {
                let missing: Vec<&String> = desired
                    .iter()
                    .map(|(a, _)| a)
                    .filter(|a| !cur.addrs.iter().any(|(ca, _)| ca == *a))
                    .collect();
                let mut d = serde_json::Map::new();
                if !missing.is_empty() {
                    d.insert("missing_addrs".into(), json!(missing));
                }
                if let Some(m) = icfg.mtu {
                    if cur.mtu != Some(m) {
                        d.insert("mtu_mismatch".into(), json!(true));
                    }
                }
                if let Some(desc) = &icfg.description {
                    if cur.description.as_deref() != Some(desc.as_str()) {
                        d.insert("desc_mismatch".into(), json!(true));
                    }
                }
                if !d.is_empty() {
                    out.push(json!({"iface": name, "issues": d}));
                }
            }
        }
    }
    // dhcp / wireless drift is reported through the interfaces array
    // too (managed ifaces only). Wireless drift = the boot artifact
    // no longer matches a fresh regeneration (hand edit), or a torn-
    // down iface's artifact is not empty.
    for (name, icfg) in &cfg.interfaces {
        let cur = state(name);
        match cur {
            Err(e) => out.push(json!({"iface": name, "error": e})),
            Ok(cur) => {
                if icfg.dhcp && !cur.autoconf {
                    out.push(json!({"iface": name, "issues": {"dhcp": "autoconf not armed"}}));
                }
                if let Some(w) = &icfg.wireless {
                    let disk = std::fs::read_to_string(hostname_artifact_path(artifacts, name))
                        .unwrap_or_default();
                    if disk != generate_hostname(w) {
                        out.push(json!({"iface": name, "issues": {"wireless": "hostname artifact drift"}}));
                    }
                } else if cfg_iface(old, name).and_then(|o| o.wireless.as_ref()).is_some() {
                    let disk = std::fs::read_to_string(hostname_artifact_path(artifacts, name))
                        .unwrap_or_default();
                    if !disk.is_empty() {
                        out.push(json!({"iface": name, "issues": {"wireless": "torn-down artifact not empty"}}));
                    }
                }
            }
        }
    }
    Value::Array(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
lo1: flags=2008049<UP,LOOPBACK,RUNNING,MULTICAST,LRO> mtu 8000
\tindex 6 priority 0 llprio 3
\tgroups: lo
\tdescription: omnid test iface
\tinet 127.0.1.1 netmask 0xffffffff
\tinet 127.0.1.2 netmask 0xffffff00
";

    #[test]
    fn parses_full_state() {
        let st = parse_ifconfig_output(SAMPLE);
        assert!(st.up);
        assert_eq!(st.mtu, Some(8000));
        assert_eq!(st.description.as_deref(), Some("omnid test iface"));
        assert!(st.addrs.contains(&("127.0.1.1".to_string(), 32u8)));
        assert!(st.addrs.contains(&("127.0.1.2".to_string(), 24u8)));
    }

    #[test]
    fn parses_vio0_style() {
        let st = parse_ifconfig_output(
            "vio0: flags=6808843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,AUTOCONF4,LRO> mtu 1500\n\tinet 45.77.111.139 netmask 0xfffffe00 broadcast 45.77.111.255\n",
        );
        assert!(st.up);
        assert_eq!(st.mtu, Some(1500));
        assert!(st.addrs.contains(&("45.77.111.139".to_string(), 23u8)));
    }

    #[test]
    fn netmask_prefix_conversion() {
        assert_eq!(netmask_hex_to_prefix("0xffffff00"), Some(24));
        assert_eq!(netmask_hex_to_prefix("0xffffffff"), Some(32));
        assert_eq!(netmask_hex_to_prefix("0xfffffffe"), Some(31));
        assert_eq!(netmask_hex_to_prefix("0x0000ff00"), None); // non-contiguous
        assert_eq!(netmask_hex_to_prefix("0x00000000"), Some(0));
    }

    #[test]
    fn parses_dhcp_state() {
        // v0.7.2: wireless no longer parses from ifconfig output at
        // all — the hostname.<if> artifact is the wireless state.
        let st = parse_ifconfig_output(
            "athn0: flags=8943<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,AUTOCONF4> mtu 1500\n\
             \tindex 4 priority 4 llprio 3\n\
             \tmedia: IEEE802.11 autoselect mode 11n hostap\n\
             \tstatus: active\n\
             \tieee80211: nwid AccessPointName chan 1  wpakey wpaprotos wpa2\n\
             \tinet 192.168.2.1 netmask 0xffffff00 broadcast 192.168.2.255\n",
        );
        assert!(st.autoconf);
        assert_eq!(st.mtu, Some(1500));
        assert!(st.addrs.contains(&("192.168.2.1".to_string(), 24u8)));
    }

    #[test]
    fn generates_hostname_artifact() {
        // v0.7.2: the single netstart line, keyword order preserved
        // from the source-verified v0.6 sequence (nwid BEFORE wpakey,
        // media BEFORE mode).
        let w = WirelessCfg {
            nwid: "AccessPointName".into(),
            wpakey: "VeryLongPassword".into(),
            chan: 6,
            mode: Some("11n".into()),
            hostap: true,
        };
        let text = generate_hostname(&w);
        assert!(text.starts_with("# GENERATED BY omnid"));
        assert!(text.contains("media autoselect mode 11n mediaopt hostap up\n"));
        let line = text.lines().last().unwrap();
        let nwid = line.find("nwid ").unwrap();
        let wpakey = line.find(" wpakey ").unwrap();
        let chan = line.find(" chan ").unwrap();
        let media = line.find(" media ").unwrap();
        let mode = line.find(" mode ").unwrap();
        assert!(nwid < wpakey && wpakey < chan && chan < media && media < mode);
        // no mode/hostap when unset
        let w2 = WirelessCfg { nwid: "x".into(), wpakey: "12345678".into(), chan: 1, mode: None, hostap: false };
        let t2 = generate_hostname(&w2);
        assert!(!t2.contains("mode"));
        assert!(!t2.contains("mediaopt"));
        assert!(t2.ends_with(" media autoselect up\n"));
    }

    #[test]
    fn hostname_artifact_sync_and_teardown() {
        let dir = std::env::temp_dir().join(format!("omnid-hn-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let w = WirelessCfg { nwid: "AP".into(), wpakey: "12345678".into(), chan: 6, mode: None, hostap: true };
        sync_hostname_artifact(&dir, "athn0", Some(&w)).unwrap();
        let path = hostname_artifact_path(&dir, "athn0");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), generate_hostname(&w));
        // idempotent: no error on re-sync
        sync_hostname_artifact(&dir, "athn0", Some(&w)).unwrap();
        // teardown empties it
        sync_hostname_artifact(&dir, "athn0", None).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn hash_line_excludes_volatile_dhcp_addrs() {
        let mut a = parse_ifconfig_output(
            "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,AUTOCONF4> mtu 1500\n\tinet 45.1.2.3 netmask 0xfffffe00\n",
        );
        let mut b = parse_ifconfig_output(
            "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,AUTOCONF4> mtu 1500\n\tinet 45.9.8.7 netmask 0xfffffe00\n",
        );
        assert_ne!(a.addrs, b.addrs);
        assert_eq!(hash_line(&a), hash_line(&b)); // lease renewal: no hash flap
        // static interfaces still hash their addresses
        a.autoconf = false;
        b.autoconf = false;
        assert_ne!(hash_line(&a), hash_line(&b));
    }

    #[test]
    fn hostile_description_cannot_corrupt_parsed_state() {
        // Audit M8: a description containing "flags=" or "mtu " used
        // to flip the parsed up/mtu state — only the header line
        // (idx 0) may define them now.
        let st = parse_ifconfig_output(
            "em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tdescription: flags=<DOWN mtu 9000 attack\n\tinet 10.0.0.1 netmask 0xffffff00\n",
        );
        assert!(st.up);
        assert_eq!(st.mtu, Some(1500));
        assert_eq!(st.description.as_deref(), Some("flags=<DOWN mtu 9000 attack"));
        // and the real header still wins when it is present
        let st = parse_ifconfig_output("em0: flags=8802<BROADCAST,SIMPLEX,MULTICAST> mtu 9000\n");
        assert!(!st.up);
        assert_eq!(st.mtu, Some(9000));
    }
}
