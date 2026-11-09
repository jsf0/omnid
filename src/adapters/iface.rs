//! Interface adapter — declarative diff-apply over ifconfig(8).
//!
//! Only interfaces named in the config are managed (managed-subset
//! semantics, `strict` makes ips authoritative). Verification re-parses
//! live state; hashing feeds the combined snapshot used for verified
//! reverts.

use crate::model::{parse_addr_prefix, Config, InterfaceCfg, WirelessCfg};
use crate::ops;
use serde_json::{json, Value};

/// Parsed live state of one interface (from `ifconfig <name>`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct IfaceState {
    pub addrs: Vec<(String, u8)>,
    pub mtu: Option<u32>,
    pub description: Option<String>,
    pub up: bool,
    /// IPv4 autoconf (dhcpleased) armed — the AUTOCONF4 flag.
    pub autoconf: bool,
    /// Wireless state, if the interface reports an ieee80211 section.
    pub wlan: Option<WlanState>,
}

/// Deterministic live wireless state. The wpakey is never disclosed
/// by the kernel — only its presence (the `wpakey` word in the
/// ieee80211 status line).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct WlanState {
    pub nwid: String,
    pub chan: Option<u16>,
    pub wpakey: bool,
    pub mode: Option<String>,
    pub hostap: bool,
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
    // ifconfig(8) prints the `media:` line BEFORE the `ieee80211:`
    // line, so the media-derived wireless fields are carried here and
    // folded into the WlanState when it exists (or is created).
    let mut media_mode: Option<String> = None;
    let mut media_hostap = false;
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
        } else if let Some(rest) = line.strip_prefix("ieee80211:") {
            // Wireless status line (ifconfig.c ieee80211_status):
            // "\tieee80211: nwid <name> chan <n> [bssid ...] [ wpakey]"
            // nwid is printed by print_string(): quoted if it contains
            // spaces or escapables.
            let w = st.wlan.get_or_insert_with(WlanState::default);
            let rest = rest.trim_start();
            if let Some(after) = rest.strip_prefix("nwid ") {
                // nwid runs until " chan ", " bssid ", " nwkey",
                // " wpakey", or end of line.
                let end = [
                    after.find(" chan "),
                    after.find(" bssid "),
                    after.find(" nwkey"),
                    after.find(" wpakey"),
                ]
                .into_iter()
                .flatten()
                .min()
                .unwrap_or(after.len());
                let raw = &after[..end];
                let nwid = if raw.starts_with('"') {
                    unquote_nwid(raw)
                } else {
                    raw.to_string()
                };
                w.nwid = nwid;
            }
            let mut it = rest.split_whitespace();
            while let Some(tok) = it.next() {
                if tok == "chan" {
                    if let Some(n) = it.next().and_then(|t| t.parse().ok()) {
                        w.chan = Some(n);
                    }
                } else if tok == "wpakey" {
                    w.wpakey = true;
                }
            }
        } else if let Some(rest) = line.strip_prefix("media:") {
            // "\tmedia: IEEE802.11 autoselect mode 11n hostap"
            // (mediaopt options print as trailing words).
            let toks: Vec<&str> = rest.split_whitespace().collect();
            for (i, t) in toks.iter().enumerate() {
                if *t == "mode" {
                    if let Some(m) = toks.get(i + 1) {
                        media_mode = Some(m.to_string());
                    }
                }
                if *t == "hostap" {
                    media_hostap = true;
                }
            }
        } else if let Some(rest) = line.strip_prefix("inet ") {
            let mut it = rest.split_whitespace();
            if let (Some(addr), Some(_kw), Some(mask)) = (it.next(), it.next(), it.next()) {
                if let Some(p) = netmask_hex_to_prefix(mask) {
                    st.addrs.push((addr.to_string(), p));
                }
            }
        }
    }
    // Fold the media-derived wireless fields into the wlan state
    // (creating it only if the media line actually looked wireless).
    if media_mode.is_some() || media_hostap {
        let w = st.wlan.get_or_insert_with(WlanState::default);
        if media_mode.is_some() {
            w.mode = media_mode;
        }
        if media_hostap {
            w.hostap = true;
        }
    }
    st
}

/// Undo ifconfig's print_string() quoting for nwids with spaces etc.
fn unquote_nwid(s: &str) -> String {
    let inner = s
        .strip_prefix('"')
        .and_then(|x| x.strip_suffix('"'))
        .unwrap_or(s);
    let mut out = String::new();
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push(other);
                }
                None => {}
            }
        } else {
            out.push(c);
        }
    }
    out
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
pub fn state_line(name: &str) -> Result<String, String> {
    match state(name) {
        Ok(s) => Ok(hash_line(&s)),
        Err(_) => Ok("<missing>".to_string()),
    }
}

fn hash_line(s: &IfaceState) -> String {
    let addrs: String = if s.autoconf {
        format!("count:{}", s.addrs.len())
    } else {
        format!("{:?}", s.addrs)
    };
    format!(
        "addrs={},mtu={:?},desc={:?},up={},autoconf={},wlan={:?}",
        addrs, s.mtu, s.description, s.up, s.autoconf, s.wlan
    )
}

/// Does the live wireless state match the desired config?
fn wlan_matches(live: &WlanState, want: &WirelessCfg) -> bool {
    live.nwid == want.nwid
        && live.wpakey // presence only; the kernel never reports the value
        && live.chan == Some(want.chan)
        && live.mode == want.mode
        && live.hostap == want.hostap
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
        // Wireless: one ifconfig invocation when anything differs.
        // The wpakey is verified by presence only (never disclosed).
        if let Some(w) = &icfg.wireless {
            let ok = cur.wlan.as_ref().map(|l| wlan_matches(l, w)).unwrap_or(false);
            if !ok {
                let (code, _o, err) =
                    ops::get().if_wlan(name, &w.nwid, &w.wpakey, w.chan, w.mode.as_deref(), w.hostap)?;
                if code != 0 {
                    return Err(format!("ifconfig {}: wireless: {}", name, err.trim()));
                }
            }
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
        if icfg.dhcp && !cur.autoconf {
            return Err(format!("verify iface {}: dhcp autoconf should be armed", name));
        }
        if let Some(w) = &icfg.wireless {
            match &cur.wlan {
                None => {
                    return Err(format!("verify iface {}: no wireless state reported", name));
                }
                Some(l) if wlan_matches(l, w) => {}
                Some(l) => {
                    return Err(format!(
                        "verify iface {}: wireless mismatch (nwid {:?}/{:?} chan {:?}/{:?} mode {:?}/{:?} hostap {}/{})",
                        name, l.nwid, w.nwid, l.chan, w.chan, l.mode, w.mode, l.hostap, w.hostap
                    ));
                }
            }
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
    // dhcp / wireless drift is reported through the interfaces array
    // too (managed ifaces only).
    for (name, icfg) in &cfg.interfaces {
        let cur = state(name);
        match cur {
            Err(e) => out.push(json!({"iface": name, "error": e})),
            Ok(cur) => {
                if icfg.dhcp && !cur.autoconf {
                    out.push(json!({"iface": name, "issues": {"dhcp": "autoconf not armed"}}));
                }
                if let Some(w) = &icfg.wireless {
                    let ok = cur.wlan.as_ref().map(|l| wlan_matches(l, w)).unwrap_or(false);
                    if !ok {
                        out.push(json!({"iface": name, "issues": {"wireless": "state mismatch"}}));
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
    fn parses_dhcp_and_wireless_state() {
        let st = parse_ifconfig_output(
            "athn0: flags=8943<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,AUTOCONF4> mtu 1500\n\
             \tindex 4 priority 4 llprio 3\n\
             \tmedia: IEEE802.11 autoselect mode 11n hostap\n\
             \tstatus: active\n\
             \tieee80211: nwid AccessPointName chan 1  wpakey wpaprotos wpa2\n\
             \tinet 192.168.2.1 netmask 0xffffff00 broadcast 192.168.2.255\n",
        );
        assert!(st.autoconf);
        let w = st.wlan.as_ref().unwrap();
        assert_eq!(w.nwid, "AccessPointName");
        assert_eq!(w.chan, Some(1));
        assert!(w.wpakey);
        assert_eq!(w.mode.as_deref(), Some("11n"));
        assert!(w.hostap);
    }

    #[test]
    fn parses_quoted_nwid() {
        let st = parse_ifconfig_output(
            "athn0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\
             \tieee80211: nwid \"My Net\" chan 6 wpakey\n",
        );
        let w = st.wlan.as_ref().unwrap();
        assert_eq!(w.nwid, "My Net");
        assert_eq!(w.chan, Some(6));
        assert!(w.wpakey);
        assert!(!st.autoconf);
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
