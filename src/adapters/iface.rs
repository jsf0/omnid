//! Interface adapter — declarative diff-apply over ifconfig(8).
//!
//! Only interfaces named in the config are managed (managed-subset
//! semantics, `strict` makes ips authoritative). Verification re-parses
//! live state; hashing feeds the combined snapshot used for verified
//! reverts.

use super::IFCONFIG;
use crate::model::{parse_addr_prefix, Config, InterfaceCfg};
use crate::sys;
use serde_json::{json, Value};

/// Parsed live state of one interface (from `ifconfig <name>`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct IfaceState {
    pub addrs: Vec<(String, u8)>,
    pub mtu: Option<u32>,
    pub description: Option<String>,
    pub up: bool,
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
    for line in out.lines() {
        let line = line.trim_start();
        // Flags/mtu live on the first line, prefixed by the iface name:
        // "lo1: flags=2008049<UP,...> mtu 32768"
        if let Some(rest) = line.split("flags=").nth(1) {
            if rest.contains("<UP") {
                st.up = true;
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
    let (code, out, err) = sys::run(IFCONFIG, &[name])?;
    if code != 0 {
        return Err(format!("ifconfig {}: {}", name, err.trim()));
    }
    Ok(parse_ifconfig_output(&out))
}

/// One-line deterministic serialization for hashing.
pub fn state_line(name: &str) -> Result<String, String> {
    match state(name) {
        Ok(s) => Ok(format!("{:?}", s)),
        Err(_) => Ok("<missing>".to_string()),
    }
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
pub fn apply(cfg: &Config, old: &Config) -> Result<(), String> {
    for (name, icfg) in &cfg.interfaces {
        let mut cur = state(name);
        if cur.is_err() && icfg.create {
            let (code, _o, err) = sys::run(IFCONFIG, &[name, "create"])?;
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
                let (code, _o, err) = sys::run(IFCONFIG, &[name, "inet", addr, "delete"])?;
                if code != 0 {
                    return Err(format!("ifconfig {}: delete {}: {}", name, addr, err.trim()));
                }
            }
        }
        // Additions.
        for (addr, prefix) in &desired {
            if !cur.addrs.iter().any(|(a, p)| a == addr && p == prefix) {
                let spec = format!("{}/{}", addr, prefix);
                let (code, _o, err) = sys::run(IFCONFIG, &[name, "inet", &spec, "alias"])?;
                if code != 0 {
                    return Err(format!("ifconfig {}: add {}: {}", name, spec, err.trim()));
                }
            }
        }
        // MTU.
        if let Some(m) = icfg.mtu {
            if cur.mtu != Some(m) {
                let ms = m.to_string();
                let (code, _o, err) = sys::run(IFCONFIG, &[name, "mtu", &ms])?;
                if code != 0 {
                    return Err(format!("ifconfig {}: mtu {}: {}", name, ms, err.trim()));
                }
            }
        }
        // Description.
        if let Some(d) = &icfg.description {
            if cur.description.as_deref() != Some(d.as_str()) {
                let (code, _o, err) = sys::run(IFCONFIG, &[name, "description", d])?;
                if code != 0 {
                    return Err(format!("ifconfig {}: description: {}", name, err.trim()));
                }
            }
        }
        // Link state.
        match icfg.up {
            Some(true) if !cur.up => {
                let (code, _o, err) = sys::run(IFCONFIG, &[name, "up"])?;
                if code != 0 {
                    return Err(format!("ifconfig {}: up: {}", name, err.trim()));
                }
            }
            Some(false) if cur.up => {
                let (code, _o, err) = sys::run(IFCONFIG, &[name, "down"])?;
                if code != 0 {
                    return Err(format!("ifconfig {}: down: {}", name, err.trim()));
                }
            }
            _ => {}
        }
    }

    // Interfaces that leave the config: destroy if omnid created them;
    // otherwise remove addresses they used to manage (managed-subset).
    for (name, ocfg) in &old.interfaces {
        if cfg.interfaces.contains_key(name) {
            continue;
        }
        match state(name) {
            Err(_) => continue, // already gone
            Ok(cur) => {
                if ocfg.create {
                    let (code, _o, err) = sys::run(IFCONFIG, &[name, "destroy"])?;
                    if code != 0 {
                        return Err(format!("ifconfig {}: destroy: {}", name, err.trim()));
                    }
                } else {
                    let old_desired = desired_addrs(ocfg);
                    for (addr, _p) in &cur.addrs {
                        if old_desired.iter().any(|(a, _)| a == addr) {
                            let (code, _o, err) = sys::run(IFCONFIG, &[name, "inet", addr, "delete"])?;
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
pub fn verify(cfg: &Config) -> Result<(), String> {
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
    }
    Ok(())
}

/// Drift report (managed ifaces only) for audit/status.
pub fn drift(cfg: &Config, _old: &Config) -> Value {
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
}
