//! WireGuard adapter — declarative diff-apply over wg(8) (v0.7).
//!
//! WHY wg(8) AND NOT ifconfig(8): OpenBSD exposes any process's argv
//! to any local user via ps(1), and ifconfig's wgkey/wgpsk verbs take
//! the PRIVATE KEY and PSKs as argv values — a live secret leak
//! (security-audit H1, empirically confirmed). wg(8) reads secrets
//! from FILES (`wg set wgX private-key <file>`, `peer <pub>
//! preshared-key <file>`), so argv carries only public keys, paths
//! and numbers. The child writes each secret to a 0600 file under
//! /var/omnid/tmp (created 0600 from the first syscall; the
//! supervisor runs under umask 077), the root parent execs wg(8) with
//! the path, and the file is deleted the moment the call returns.
//! Peer descriptions are an OpenBSD ifconfig extension wg(8) does
//! not know — they are not secret and stay on ifconfig
//! (`wgpeer <pub> wgdescr <text>`).
//!
//! Read-back/verification is unchanged: `ifconfig wgX` output (the
//! kernel never discloses the private key or PSK values there — only
//! the derived wgpubkey and `wgpsk (present)`).
//!
//! OpenBSD has no wg(8) in base: this is the ONE package omnid
//! depends on (wireguard-tools), a deliberate trade against the
//! base-only doctrine, made because the alternative was a confirmed
//! secret exposure. wg(8) does not self-pledge and runs on the
//! parent's inherited set (VM-verified under the exact parent
//! pledge/unveil).
//!
//! Key facts that shape verification (from ifconfig.c wg_status()):
//! - the interface PRIVATE key is write-only; ifconfig displays only
//!   the derived public key (`wgpubkey`). The adapter derives the
//!   expected public key from the configured private key (X25519,
//!   src/crypto.rs) and compares — so a commit's verify() proves the
//!   key in the kernel matches the key in the config.
//! - a peer PSK is also write-only: ifconfig shows only
//!   `wgpsk (present)`. Verification checks presence (not value); a
//!   wrong PSK value surfaces as failed handshakes at runtime, which
//!   is outside ifconfig's visibility.
//! - `tx:`/`rx:`/`last handshake` lines are deliberately excluded
//!   from the hashed state — they change constantly.
//!
//! Managed-subset semantics (matching the iface/route adapters):
//! live peers not in the desired config are removed only if they were
//! in the previously-committed config (or `strict = true`); peers
//! omnid never mentioned are left alone. Per-peer `wg set` (never
//! setconf's full-replace) keeps this exact: a peer the request does
//! not mention is untouched by wg(8).
//!
//! VM-verified quirk: a peer whose public key equals the interface's
//! own public key is SILENTLY DROPPED by the kernel (wg(8) still
//! exits 0) — model::check rejects self-peers so this surfaces as a
//! clean load-time error instead of a verify-time mystery.
//!
//! Existence, addresses, MTU and link state of the wg interface are
//! NOT managed here — `[wireguard.X]` requires `[interfaces.X]`
//! (enforced in model::check), which owns them. Apply order:
//! interfaces -> wireguard -> routes -> pf -> dhcpd.

use crate::model::{parse_endpoint, Config, WgCfg, WgPeer};
use crate::ops;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Deterministic live state of one wg interface.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct WgIfaceState {
    pub port: Option<u16>,
    pub pubkey: Option<String>,
    pub peers: BTreeMap<String, WgPeerState>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct WgPeerState {
    pub descr: Option<String>,
    pub psk: bool,
    pub pka: Option<u32>,
    pub endpoint: Option<(String, u16)>,
    pub aips: Vec<String>,
}

/// Parse the wg portion of `ifconfig <iface>` output.
///
/// Peer-detail lines are indented two tabs (ifconfig.c wg_status()
/// prints them that way), so indentation — not keyword order — scopes
/// them to the current peer. One-tab keywords are interface-level.
pub fn parse_wg_output(out: &str) -> WgIfaceState {
    let mut st = WgIfaceState::default();
    let mut cur: Option<String> = None;
    for line in out.lines() {
        if line.starts_with("\t\t") {
            // peer-scoped detail lines
            let t = line.trim();
            let peer = cur.as_deref().and_then(|k| st.peers.get_mut(k));
            if let Some(p) = peer {
                if let Some(v) = t.strip_prefix("wgdescr: ") {
                    p.descr = Some(v.trim().to_string());
                } else if t == "wgpsk (present)" {
                    p.psk = true;
                } else if let Some(v) = t.strip_prefix("wgpka ") {
                    if let Some(n) = v.trim_end_matches(" (sec)").trim().parse().ok() {
                        p.pka = Some(n);
                    }
                } else if let Some(v) = t.strip_prefix("wgendpoint ") {
                    let mut it = v.trim().split_whitespace();
                    if let (Some(h), Some(pt)) = (it.next(), it.next()) {
                        if let Ok(port) = pt.parse::<u16>() {
                            p.endpoint = Some((h.to_string(), port));
                        }
                    }
                } else if let Some(v) = t.strip_prefix("wgaip ") {
                    p.aips.push(v.trim().to_string());
                }
                // "tx:", "rx:", "last handshake", "wgendpoint unable to
                // print": ignored (non-deterministic or unparseable).
            }
        } else {
            // interface-level lines
            let t = line.trim_start();
            if let Some(v) = t.strip_prefix("wgport ") {
                if let Ok(p) = v.trim().parse() {
                    st.port = Some(p);
                }
            } else if let Some(v) = t.strip_prefix("wgpubkey ") {
                st.pubkey = Some(v.trim().to_string());
            } else if let Some(v) = t.strip_prefix("wgpeer ") {
                let k = v.trim().to_string();
                st.peers.entry(k.clone()).or_default();
                cur = Some(k);
            }
        }
    }
    for p in st.peers.values_mut() {
        p.aips.sort();
    }
    st
}

/// Live state of one wg interface (via the privileged ifconfig read).
pub fn state(name: &str) -> Result<WgIfaceState, String> {
    let (code, out, err) = ops::get().if_show(name)?;
    if code != 0 {
        return Err(format!("ifconfig {}: {}", name, err.trim()));
    }
    Ok(parse_wg_output(&out))
}

/// Deterministic one-line form for hashing.
pub fn state_line(name: &str) -> Result<String, String> {
    match state(name) {
        Ok(s) => Ok(format!("{:?}", s)),
        Err(_) => Ok("<missing>".to_string()),
    }
}

/// What the desired config says a peer should look like on the wire.
#[derive(Clone)]
struct PeerPlan {
    psk: Option<String>,
    endpoint: Option<(String, u16)>,
    aips: Vec<String>,
    pka: Option<u32>,
    descr: Option<String>,
}

fn peer_plan(peer: &WgPeer) -> Result<PeerPlan, String> {
    let mut aips: Vec<String> = peer
        .allowed_ips
        .iter()
        .map(|s| s.trim().to_string())
        .collect();
    aips.sort();
    Ok(PeerPlan {
        // v0.9.0: resolve from the secret store when referenced —
        // presence-only comparison, but the file must be readable
        // (fail-closed).
        psk: crate::model::resolve_psk(peer)?,
        endpoint: match &peer.endpoint {
            Some(ep) => Some(parse_endpoint(ep).ok_or_else(|| format!("bad endpoint {:?}", ep))?),
            None => None,
        },
        aips,
        pka: peer.persistent_keepalive,
        descr: peer.description.clone(),
    })
}

fn peer_matches(live: &WgPeerState, want: &PeerPlan) -> bool {
    live.psk == want.psk.is_some()
        && endpoints_match(live.endpoint.as_ref(), want.endpoint.as_ref())
        && live.aips == want.aips
        && live.pka == want.pka
        && live.descr == want.descr
}

/// Endpoint comparison: IP-configured endpoints compare exactly.
/// Hostname-configured endpoints (v0.8.0) compare PRESENCE + PORT
/// only — the kernel stores the last-resolved address, which
/// legitimately moves (dynamic DNS); re-resolution happens in apply.
fn endpoints_match(
    live: Option<&(String, u16)>,
    want: Option<&(String, u16)>,
) -> bool {
    match (live, want) {
        (None, None) => true,
        (Some((lh, lp)), Some((wh, wp))) => {
            if crate::model::endpoint_host_is_ip(wh) {
                lh == wh && lp == wp
            } else {
                lp == wp // hostname: port only
            }
        }
        _ => false,
    }
}

fn expected_pubkey(w: &WgCfg) -> Result<String, String> {
    // v0.9.0: the key may live in the secret store — resolve it here
    // (apply/verify context; missing/unreadable file fails closed).
    let key = crate::model::resolve_private_key(w)?;
    crate::crypto::wg_public_from_private(&key)
        .ok_or_else(|| "private key is not valid base64(32)".to_string())
}

/// Model-level checks already ran (model::check); the interfaces
/// adapter validates interface existence. Nothing live to probe here.
pub fn validate(_cfg: &Config) -> Result<(), String> {
    Ok(())
}

/// One secret-bearing temp file for wg(8) to read: written 0600 by the
/// child, consumed by the root parent's exec of wg(8), deleted by the
/// caller the moment the RPC returns. The name is unguessable enough
/// for the microseconds it exists (timestamp; transactions are
/// serialized under the store flock, and startup sweeps leftovers).
fn write_secret(tmp: &Path, tag: &str, content: &str) -> Result<PathBuf, String> {
    let path = tmp.join(format!("wg-{}-{}", tag, crate::sys::now_ms()));
    crate::sys::atomic_write(&path, content, 0o600)?;
    Ok(path)
}

/// Delete any leftover key/PSK temp files (crash recovery + start of
/// every deploy — the per-file deletes in apply_one cover the normal
/// paths; this covers a child that died mid-apply).
pub fn sweep_secrets(tmp: &Path) {
    if let Ok(rd) = std::fs::read_dir(tmp) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if name.starts_with("wg-key-") || name.starts_with("wg-psk-") {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
}

/// Diff-apply one wg interface's key, port and peer set.
fn apply_one(name: &str, w: &WgCfg, old_w: Option<&WgCfg>, strict: bool, tmp: &Path) -> Result<(), String> {
    let live = state(name)?;
    sweep_secrets(tmp);

    // Private key: compare the DERIVED public key against the kernel's.
    // If it differs, hand wg(8) a 0600 FILE — never argv (audit H1:
    // ifconfig's wgkey put the private key in ps(1)-visible argv).
    // v0.9.0: with private_key_file, wg(8) reads the persistent secret
    // file directly (no transient copy); with an embedded key the
    // transient tmp handoff remains.
    let want_pub = expected_pubkey(w)?;
    if live.pubkey.as_deref() != Some(want_pub.as_str()) {
        match (&w.private_key, &w.private_key_file) {
            (Some(k), None) => {
                let path = write_secret(tmp, "key", k)?;
                let r = ops::get().wg_key(name, &path.to_string_lossy());
                let _ = std::fs::remove_file(&path); // even on error: never linger
                let (code, _o, err) = r?;
                if code != 0 {
                    return Err(format!("wg set {} private-key: {}", name, err.trim()));
                }
            }
            (None, Some(f)) => {
                // The parent valid_path-checks it; wg(8) reads it.
                let (code, _o, err) = ops::get().wg_key(name, f)?;
                if code != 0 {
                    return Err(format!("wg set {} private-key {}: {}", name, f, err.trim()));
                }
            }
            _ => return Err(format!("wg {}: private_key/private_key_file both or neither set", name)),
        }
    }
    // Self-peer guard, both key forms (the model check covers only
    // the embedded form — check time cannot read secret files; here
    // the resolved value is available): the kernel silently drops a
    // self-peer (wg(8) exits 0 with no peer installed).
    if w.peers.iter().any(|p| p.public_key == want_pub) {
        return Err(format!("wg {}: peer public key equals the interface's own public key (self-peer)", name));
    }

    // Listen port.
    if let Some(p) = w.listen_port {
        if live.port != Some(p) {
            let (code, _o, err) = ops::get().wg_port(name, p)?;
            if code != 0 {
                return Err(format!("wg set {} listen-port {}: {}", name, p, err.trim()));
            }
        }
    }

    // Peers: add missing, replace changed, remove gone (managed-subset).
    // Replacement = remove + re-add (proven semantics; a bare `wg set
    // peer` update leaves unspecified fields' behavior to wg(8)
    // versions, remove+add does not).
    let old_peers: Vec<&WgPeer> = old_w.map(|o| o.peers.iter().collect()).unwrap_or_default();
    for peer in &w.peers {
        let want = peer_plan(peer)?;
        // v0.8.0: a hostname-configured endpoint is re-applied on
        // EVERY apply — wg(8) re-resolves it, so each commit, daemon
        // start and audit --fix refreshes dynamic DNS. (The kernel
        // stores the resolved sockaddr; it never re-resolves on its
        // own.) Port-only matching keeps steady-state drift-free.
        let hostname_ep = want
            .endpoint
            .as_ref()
            .map(|(h, _)| !crate::model::endpoint_host_is_ip(h))
            .unwrap_or(false);
        match live.peers.get(&peer.public_key) {
            Some(cur) if peer_matches(cur, &want) && !hostname_ep => continue,
            Some(_) => {
                let (code, _o, err) = ops::get().wg_peer_del(name, &peer.public_key)?;
                if code != 0 {
                    return Err(format!("wg set {} peer remove: {}", name, err.trim()));
                }
            }
            None => {}
        }
        // PSK travels as a FILE PATH (ps(1) hygiene, like the key).
        // v0.9.0: preshared_key_file hands wg(8) the PERSISTENT
        // secret path directly (no transient copy); an embedded PSK
        // keeps the tmp handoff.
        let psk_file = match (&peer.preshared_key, &peer.preshared_key_file) {
            (Some(psk), None) => Some(write_secret(tmp, "psk", psk)?),
            (None, Some(_)) => None,
            (None, None) => None,
            _ => return Err(format!("wg {}: peer {} psk fields both set", name, &peer.public_key[..8])),
        };
        let psk_path: Option<String> = psk_file
            .as_deref()
            .map(|p| p.to_string_lossy().to_string())
            .or_else(|| peer.preshared_key_file.clone());
        let r = ops::get().wg_peer_add(
            name,
            &peer.public_key,
            psk_path.as_deref(),
            want.endpoint.clone(),
            &want.aips,
            want.pka,
        );
        if let Some(p) = &psk_file {
            let _ = std::fs::remove_file(p); // even on error: never linger
        }
        let (code, _o, err) = r?;
        if code != 0 {
            return Err(format!("wg set {} peer {}: {}", name, &peer.public_key[..8], err.trim()));
        }
        // Description: OpenBSD ifconfig wgdescr extension (not a
        // secret; wg(8) has no equivalent).
        if let Some(d) = &peer.description {
            let (code, _o, err) = ops::get().wg_peer_descr(name, &peer.public_key, d)?;
            if code != 0 {
                return Err(format!("ifconfig {}: wgdescr: {}", name, err.trim()));
            }
        }
    }
    for (pub_key, _cur) in &live.peers {
        if w.peers.iter().any(|p| &p.public_key == pub_key) {
            continue;
        }
        let was_managed = old_peers.iter().any(|p| &p.public_key == pub_key);
        if strict || was_managed {
            let (code, _o, err) = ops::get().wg_peer_del(name, pub_key)?;
            if code != 0 {
                return Err(format!("wg set {} peer remove: {}", name, err.trim()));
            }
        }
    }
    Ok(())
}

/// Diff-apply every managed wg interface. Interfaces leaving the
/// config keep whatever the interfaces adapter left (a `create = true`
/// interface is destroyed there); the peers the old config managed are
/// removed if the interface still exists.
pub fn apply(cfg: &Config, old: &Config, tmp: &Path) -> Result<(), String> {
    for (name, w) in &cfg.wireguard {
        apply_one(name, w, old.wireguard.get(name), w.strict, tmp)?;
    }
    for (name, o) in &old.wireguard {
        if cfg.wireguard.contains_key(name) {
            continue;
        }
        match state(name) {
            Err(_) => continue, // interface already gone (create=true teardown)
            Ok(live) => {
                for peer in &o.peers {
                    if live.peers.contains_key(&peer.public_key) {
                        let (code, _o, err) = ops::get().wg_peer_del(name, &peer.public_key)?;
                        if code != 0 {
                            return Err(format!("wg set {} peer remove: {}", name, err.trim()));
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

/// Verify live state matches desired for every managed wg interface.
pub fn verify(cfg: &Config) -> Result<(), String> {
    for (name, w) in &cfg.wireguard {
        let live = state(name)?;
        let want_pub = expected_pubkey(w)?;
        if live.pubkey.as_deref() != Some(want_pub.as_str()) {
            return Err(format!("verify wg {}: public key does not match configured private key", name));
        }
        if let Some(p) = w.listen_port {
            if live.port != Some(p) {
                return Err(format!("verify wg {}: listen port {:?} != {}", name, live.port, p));
            }
        }
        for peer in &w.peers {
            let want = peer_plan(peer)?;
            match live.peers.get(&peer.public_key) {
                None => {
                    return Err(format!("verify wg {}: peer {} missing", name, &peer.public_key[..8]));
                }
                Some(cur) => {
                    if !peer_matches(cur, &want) {
                        return Err(format!(
                            "verify wg {}: peer {} params mismatch (psk {}/{} endpoint {:?}/{:?} aips {:?}/{:?} pka {:?}/{:?} descr {:?}/{:?})",
                            name,
                            &peer.public_key[..8],
                            cur.psk,
                            want.psk.is_some(),
                            cur.endpoint,
                            want.endpoint,
                            cur.aips,
                            want.aips,
                            cur.pka,
                            want.pka,
                            cur.descr,
                            want.descr
                        ));
                    }
                }
            }
        }
        if w.strict {
            for pub_key in live.peers.keys() {
                if !w.peers.iter().any(|p| &p.public_key == pub_key) {
                    return Err(format!("verify wg {}: unmanaged peer {} present (strict)", name, &pub_key[..8]));
                }
            }
        }
    }
    Ok(())
}

/// Drift report (managed wg interfaces) for audit/status.
pub fn drift(cfg: &Config, _old: &Config) -> Value {
    let mut out = Vec::new();
    for (name, w) in &cfg.wireguard {
        let want_pub = expected_pubkey(w);
        match state(name) {
            Err(e) => out.push(json!({"iface": name, "error": e})),
            Ok(live) => {
                let mut d = serde_json::Map::new();
                match (&want_pub, &live.pubkey) {
                    (Ok(p), Some(lp)) if p == lp => {}
                    _ => {
                        d.insert("key_mismatch".into(), json!(true));
                    }
                }
                if let Some(p) = w.listen_port {
                    if live.port != Some(p) {
                        d.insert("port_mismatch".into(), json!(true));
                    }
                }
                let mut missing: Vec<&str> = Vec::new();
                let mut changed: Vec<&str> = Vec::new();
                for peer in &w.peers {
                    match live.peers.get(&peer.public_key) {
                        None => missing.push(&peer.public_key[..8]),
                        Some(cur) => {
                            if let Ok(want) = peer_plan(peer) {
                                if !peer_matches(cur, &want) {
                                    changed.push(&peer.public_key[..8]);
                                }
                            }
                        }
                    }
                }
                if !missing.is_empty() {
                    d.insert("missing_peers".into(), json!(missing));
                }
                if !changed.is_empty() {
                    d.insert("changed_peers".into(), json!(changed));
                }
                if w.strict {
                    let extra: Vec<&str> = live
                        .peers
                        .keys()
                        .filter(|k| !w.peers.iter().any(|p| &p.public_key == *k))
                        .map(|k| &k[..8])
                        .collect();
                    if !extra.is_empty() {
                        d.insert("unmanaged_peers".into(), json!(extra));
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
wg0: flags=8082<BROADCAST,NOARP,MULTICAST> mtu 1420
\tindex 16 priority 0 llprio 3
\tgroups: wg
\twgport 51820
\twgpubkey zzD1Ohm0tRlkBBtVhmMWd4ncMNp9EWKkx9zU3A9XC3Q=
\twgpeer lIv1tv67jUMiN6PpleDqUEVZkZ+ObJ7kVcyDtGEE1wA=
\t\twgdescr: dc1 uplink
\t\twgpsk (present)
\t\twgpka 25 (sec)
\t\twgendpoint 203.0.113.10 51820
\t\ttx: 123456, rx: 654321
\t\tlast handshake: 12 seconds ago
\t\twgaip 10.99.1.0/24
\t\twgaip 10.99.2.7/32
\twgpeer 2KvZx8oJm/QE+1AoQCUeypbUoT4lEVmEHTI4I3mRkzo=
\t\twgendpoint unable to print
\t\twgaip 10.88.0.0/16
\twgendpoint 1.2.3.4 99
";

    #[test]
    fn parses_wg_state() {
        let st = parse_wg_output(SAMPLE);
        assert_eq!(st.port, Some(51820));
        assert_eq!(
            st.pubkey.as_deref(),
            Some("zzD1Ohm0tRlkBBtVhmMWd4ncMNp9EWKkx9zU3A9XC3Q=")
        );
        assert_eq!(st.peers.len(), 2);
        let p1 = &st.peers["lIv1tv67jUMiN6PpleDqUEVZkZ+ObJ7kVcyDtGEE1wA="];
        assert_eq!(p1.descr.as_deref(), Some("dc1 uplink"));
        assert!(p1.psk);
        assert_eq!(p1.pka, Some(25));
        assert_eq!(p1.endpoint, Some(("203.0.113.10".into(), 51820)));
        // aips sorted; handshake/tx excluded
        assert_eq!(p1.aips, vec!["10.99.1.0/24", "10.99.2.7/32"]);
        let p2 = &st.peers["2KvZx8oJm/QE+1AoQCUeypbUoT4lEVmEHTI4I3mRkzo="];
        assert!(!p2.psk);
        // the stray trailing "wgendpoint 1.2.3.4 99" line (no current
        // peer context) must be ignored, not crash
        assert_eq!(p2.endpoint, None);
        assert_eq!(p2.aips, vec!["10.88.0.0/16"]);
    }

    #[test]
    fn state_is_deterministic_for_hashing() {
        // tx/rx/handshake jitter must not change the hashed form
        let a = parse_wg_output(SAMPLE);
        let jittered = SAMPLE
            .replace("tx: 123456, rx: 654321", "tx: 999, rx: 1")
            .replace("last handshake: 12 seconds ago", "last handshake: 3 seconds ago");
        let b = parse_wg_output(&jittered);
        assert_eq!(format!("{:?}", a), format!("{:?}", b));
    }

    #[test]
    fn peer_plan_sorts_and_parses() {
        let cfg = Config::parse(
            "[wireguard.wg9]\nprivate_key = \"dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=\"\n\n[[wireguard.wg9.peers]]\npublic_key = \"lIv1tv67jUMiN6PpleDqUEVZkZ+ObJ7kVcyDtGEE1wA=\"\nallowed_ips = [\"10.99.2.0/24\", \"10.99.1.0/24\"]\nendpoint = \"203.0.113.10:51820\"\n",
        )
        .unwrap();
        let plan = peer_plan(&cfg.wireguard["wg9"].peers[0]).unwrap();
        assert_eq!(plan.aips, vec!["10.99.1.0/24", "10.99.2.0/24"]);
        assert_eq!(plan.endpoint, Some(("203.0.113.10".into(), 51820)));
        assert!(plan.psk.is_none());
    }

    #[test]
    fn peer_match_semantics() {
        let live = WgPeerState {
            descr: None,
            psk: false,
            pka: None,
            endpoint: Some(("1.2.3.4".into(), 51820)),
            aips: vec!["10.0.0.0/8".into()],
        };
        let want = PeerPlan {
            psk: None,
            endpoint: Some(("1.2.3.4".into(), 51820)),
            aips: vec!["10.0.0.0/8".into()],
            pka: None,
            descr: None,
        };
        assert!(peer_matches(&live, &want));
        // psk presence counts, value is invisible
        let want_psk = PeerPlan { psk: Some("whatever".into()), ..want.clone() };
        assert!(!peer_matches(&live, &want_psk));
        // aip ordering does not matter
        let want_rev = PeerPlan { aips: vec!["10.0.0.0/8".into()], ..want.clone() };
        assert!(peer_matches(&live, &want_rev));
    }

    #[test]
    fn hostname_endpoint_semantics() {
        // v0.8.0: hostname-configured endpoints match by PRESENCE +
        // PORT only — the kernel holds the last-resolved address,
        // which legitimately moves (dynamic DNS). IP endpoints still
        // compare exactly.
        let live = WgPeerState {
            descr: None,
            psk: false,
            pka: None,
            endpoint: Some(("198.51.100.7".into(), 51820)), // resolved
            aips: vec!["10.0.0.0/8".into()],
        };
        let want = PeerPlan {
            psk: None,
            endpoint: Some(("upstream.example.org".into(), 51820)), // hostname
            aips: vec!["10.0.0.0/8".into()],
            pka: None,
            descr: None,
        };
        // same port, different (resolved) address: MATCH
        assert!(peer_matches(&live, &want));
        // wrong port: MISMATCH
        let want_port = PeerPlan {
            endpoint: Some(("upstream.example.org".into(), 12345)),
            ..want.clone()
        };
        assert!(!peer_matches(&live, &want_port));
        // endpoint absent live: MISMATCH (never configured)
        let live_noep = WgPeerState { endpoint: None, ..live.clone() };
        assert!(!peer_matches(&live_noep, &want));
        // IP-configured want still compares exactly
        let want_ip = PeerPlan {
            endpoint: Some(("203.0.113.10".into(), 51820)),
            ..want.clone()
        };
        assert!(!peer_matches(&live, &want_ip));
        // peer_plan accepts a hostname endpoint
        let cfg = Config::parse(
            "[wireguard.wg9]\nprivate_key = \"dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=\"\n\n[interfaces.wg9]\ncreate = true\nup = true\n\n[[wireguard.wg9.peers]]\npublic_key = \"lIv1tv67jUMiN6PpleDqUEVZkZ+ObJ7kVcyDtGEE1wA=\"\nallowed_ips = [\"10.99.0.0/16\"]\nendpoint = \"upstream.example.org:51820\"\n",
        )
        .unwrap();
        cfg.check().unwrap();
        let plan = peer_plan(&cfg.wireguard["wg9"].peers[0]).unwrap();
        assert_eq!(plan.endpoint, Some(("upstream.example.org".into(), 51820)));
    }

    #[test]
    fn expected_pubkey_uses_x25519() {
        // Alice's RFC 7748 §6.1 private key; public key verified
        // against the RFC vector (and against the kernel driver in
        // the integration suite).
        let cfg = Config::parse(&format!(
            "[wireguard.wg9]\nprivate_key = \"{}\"\n",
            "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo="
        ))
        .unwrap();
        assert_eq!(
            expected_pubkey(&cfg.wireguard["wg9"]).unwrap(),
            "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo="
        );
    }
}
