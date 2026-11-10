//! Adapter registry: ordering, cross-adapter validation, snapshot
//! hashing, and drift reporting.
//!
//! Every adapter is a declarative diff-applier: given the desired config
//! section (and, for managed-subset semantics, the previously reflected
//! config), it computes the minimal action set against live state and
//! executes it. Rollback is therefore just deploying the old config
//! through the same machinery — no imperative inverse-op journals.
//!
//! v0.4 adapters: interfaces, wireguard (ifconfig wg verbs), static
//! routes, pf, dhcpd.

use crate::model::Config;
use serde_json::{json, Value};

pub mod bgpd;
pub mod iked;
pub mod dhcpd;
pub mod iface;
pub mod resolver;
pub mod route;
pub mod sysctl;
pub mod unbound;
pub mod wg;

// pf stays in src/pf.rs (v0.1 layout) and is treated as the fourth adapter.

/// Dependency-ordered apply: sysctl -> interfaces -> wireguard ->
/// routes -> pf -> dhcpd -> unbound -> resolver (v0.6). Sysctls (like
/// ip forwarding) go first so the router is a router before anything
/// else lands; the resolver goes last because it points the box at
/// unbound, which must already be running.
pub fn apply(cfg: &Config, old: &Config, txn_id: &str, store_paths: &StorePaths) -> Result<(), String> {
    sysctl::apply(cfg, old, &store_paths.sysctl_boot_artifact)?;
    iface::apply(cfg, old, &store_paths.artifacts)?;
    wg::apply(cfg, old, &store_paths.tmp)?;
    route::apply(cfg, old)?;
    crate::pf::apply_cfg(cfg, txn_id, &store_paths.boot_artifact)?;
    dhcpd::apply(cfg, old, &store_paths.dhcpd_boot_artifact)?;
    unbound::apply(cfg, old, &store_paths.unbound_boot_artifact)?;
    // bgpd goes after the resolver: it installs learned routes into
    // the FIB, so the box's own resolution should already be in
    // place when sessions come up.
    bgpd::apply(cfg, old, &store_paths.bgpd_boot_artifact)?;
    // iked after bgpd: it installs IPsec SAs/flows via PF_KEY; the
    // same reasoning as bgpd applies (resolution already converged
    // when the flows land).
    iked::apply(cfg, old, &store_paths.iked_boot_artifact)?;
    resolver::apply(
        cfg,
        old,
        &store_paths.dhcpleased_artifact,
        &store_paths.resolv_artifact,
        &store_paths.resolv_seed,
    )?;
    Ok(())
}

/// Audit M10: remove the per-transaction artifact archives
/// (pf-t*.conf, dhcpd-t*.conf, unbound-t*.conf) that older versions
/// wrote next to the boot artifacts. They duplicated the history blobs
/// (same content, indexed) and grew unboundedly with every commit.
/// Current versions no longer write them; this prunes old installs.
/// Boot artifacts (pf-boot.conf, dhcpd.conf, ...) never match the
/// `-t<hex>.conf` shape and are left alone.
pub fn prune_txn_archives(artifacts: &std::path::Path) {
    const PREFIXES: [&str; 3] = ["pf-", "dhcpd-", "unbound-"];
    if let Ok(rd) = std::fs::read_dir(artifacts) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            let rest = match PREFIXES.iter().find_map(|p| name.strip_prefix(p)) {
                Some(r) => r,
                None => continue,
            };
            let is_txn_archive = rest
                .strip_suffix(".conf")
                .filter(|id| {
                    id.len() >= 2
                        && id.starts_with('t')
                        && id[1..].chars().all(|c| c.is_ascii_hexdigit())
                })
                .is_some();
            if is_txn_archive {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
}

/// All-or-nothing validation BEFORE anything touches the kernel.
pub fn validate(cfg: &Config, tmp_dir: &std::path::Path) -> Result<(), String> {
    iface::validate(cfg)?;
    wg::validate(cfg)?;
    route::validate(cfg)?;
    sysctl::validate(cfg)?;
    resolver::validate(cfg)?;
    let text = crate::pf::generate(cfg, "validate00");
    crate::pf::validate(&text, tmp_dir)?;
    dhcpd::validate(cfg, tmp_dir)?;
    unbound::validate(cfg, tmp_dir)?;
    bgpd::validate(cfg, tmp_dir)?;
    iked::validate(cfg, tmp_dir)?;
    Ok(())
}

/// Verify live state matches desired for every adapter.
pub fn verify(cfg: &Config, txn_id: &str, store_paths: &StorePaths) -> Result<(), String> {
    iface::verify(cfg, &store_paths.artifacts)?;
    wg::verify(cfg)?;
    route::verify(cfg)?;
    sysctl::verify(cfg, &store_paths.sysctl_boot_artifact)?;
    crate::pf::verify(txn_id)?;
    dhcpd::verify(cfg, &store_paths.dhcpd_boot_artifact)?;
    unbound::verify(cfg, &store_paths.unbound_boot_artifact)?;
    bgpd::verify(cfg, &store_paths.bgpd_boot_artifact)?;
    iked::verify(cfg, &store_paths.iked_boot_artifact)?;
    resolver::verify(cfg, &store_paths.dhcpleased_artifact, &store_paths.resolv_seed)?;
    Ok(())
}

/// The combined snapshot covers a universe of interface names, wg
/// interface names and route prefixes — each the union of desired and
/// old, so a commit's pre-hash and its expiry-revert post-hash cover
/// identical universes. The universe is persisted in the state file so
/// later status/audit comparisons reproduce it exactly. dhcpd needs
/// no universe entry (singleton): its hash line covers the service
/// state and artifact hash unconditionally, deterministically.
pub fn universe(cfg: &Config, old: &Config) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut ifaces: Vec<String> = cfg.interfaces.keys().cloned().collect();
    for n in old.interfaces.keys() {
        if !ifaces.contains(n) {
            ifaces.push(n.clone());
        }
    }
    ifaces.sort();
    let mut wgs: Vec<String> = cfg.wireguard.keys().cloned().collect();
    for n in old.wireguard.keys() {
        if !wgs.contains(n) {
            wgs.push(n.clone());
        }
    }
    wgs.sort();
    let mut prefixes: Vec<String> = cfg.routing.static_routes.keys().cloned().collect();
    for p in old.routing.static_routes.keys() {
        if !prefixes.contains(p) {
            prefixes.push(p.clone());
        }
    }
    prefixes.sort();
    (ifaces, wgs, prefixes)
}

/// Hash over an explicit universe.
pub fn combined_hash_universe(
    ifaces: &[String],
    wgs: &[String],
    prefixes: &[String],
    store_paths: &StorePaths,
) -> Result<String, String> {
    Ok(crate::sys::sha256_hex(&hash_universe_preimage(
        ifaces, wgs, prefixes, store_paths,
    )?))
}

/// The full preimage string behind the combined hash — secret-free
/// (addresses, routes, daemon running-flags, artifact sha256s). Used
/// by the debug op to answer "status says live != committed — WHICH
/// component?" without guesswork.
pub fn hash_universe_preimage(
    ifaces: &[String],
    wgs: &[String],
    prefixes: &[String],
    store_paths: &StorePaths,
) -> Result<String, String> {
    let mut s = String::new();
    s.push_str(&format!("pf={}\n", crate::pf::state_hash()?));
    for name in ifaces {
        let line = iface::state_line(name, &store_paths.artifacts)?;
        s.push_str(&format!("if:{}={}\n", name, line));
    }
    for name in wgs {
        s.push_str(&format!("wg:{}={}\n", name, wg::state_line(name)?));
    }
    for prefix in prefixes {
        s.push_str(&format!("rt:{}={}\n", prefix, route::get_line(prefix)?));
    }
    s.push_str(&format!(
        "{}={}\n",
        "dhcpd",
        dhcpd::state_line(&store_paths.dhcpd_boot_artifact)?
    ));
    s.push_str(&format!(
        "{}={}\n",
        "unbound",
        unbound::state_line(&store_paths.unbound_boot_artifact)?
    ));
    s.push_str(&format!(
        "{}={}\n",
        "bgpd",
        bgpd::state_line(&store_paths.bgpd_boot_artifact)?
    ));
    s.push_str(&format!(
        "{}={}\n",
        "iked",
        iked::state_line(&store_paths.iked_boot_artifact)?
    ));
    s.push_str(&format!(
        "{}={}\n",
        "sysctl",
        sysctl::state_line(&store_paths.sysctl_boot_artifact)?
    ));
    s.push_str(&format!(
        "{}={}\n",
        "resolver",
        resolver::state_line(&store_paths.resolv_artifact)?
    ));
    Ok(s)
}

pub fn combined_hash(cfg: &Config, old: &Config, store_paths: &StorePaths) -> Result<String, String> {
    let (ifaces, wgs, prefixes) = universe(cfg, old);
    combined_hash_universe(&ifaces, &wgs, &prefixes, store_paths)
}

/// Human/JSON drift report for status and audit.
pub fn drift_report(cfg: &Config, old: &Config, store_paths: &StorePaths) -> Value {
    json!({
        "interfaces": iface::drift(cfg, old, &store_paths.artifacts),
        "wireguard": wg::drift(cfg, old),
        "routes": route::drift(cfg, old),
        "sysctl": sysctl::drift(cfg, &store_paths.sysctl_boot_artifact),
        "dhcpd": dhcpd::drift(cfg, old, &store_paths.dhcpd_boot_artifact),
        "unbound": unbound::drift(cfg, old, &store_paths.unbound_boot_artifact),
        "bgpd": bgpd::drift(cfg, old, &store_paths.bgpd_boot_artifact),
        "iked": iked::drift(cfg, old, &store_paths.iked_boot_artifact),
        "resolver": resolver::drift(cfg, &store_paths.dhcpleased_artifact, &store_paths.resolv_seed),
    })
}

/// Minimal struct of the paths adapters need (borrowed from Store).
pub struct StorePaths {
    pub artifacts: std::path::PathBuf,
    pub boot_artifact: std::path::PathBuf,
    pub dhcpd_boot_artifact: std::path::PathBuf,
    pub unbound_boot_artifact: std::path::PathBuf,
    pub bgpd_boot_artifact: std::path::PathBuf,
    pub iked_boot_artifact: std::path::PathBuf,
    pub sysctl_boot_artifact: std::path::PathBuf,
    pub dhcpleased_artifact: std::path::PathBuf,
    pub resolv_artifact: std::path::PathBuf,
    pub resolv_seed: std::path::PathBuf,
    /// Scratch dir for transient files — wg(8) key/PSK handoff files
    /// live here (0600, deleted the moment the parent's exec returns).
    pub tmp: std::path::PathBuf,
}
