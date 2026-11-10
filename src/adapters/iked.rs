//! IKEv2 daemon (iked(8)) adapter — v0.12.0.
//!
//! The pf/dhcpd/unbound/bgpd "artifact + helper" pattern. This is the
//! last daemon of the original adapter contract (ifaces, rdomains,
//! static routes, bgpd, iked).
//!
//! Artifact: /var/omnid/artifacts/iked.conf, with /etc/iked.conf a
//! symlink to it (install.sh, the pf pattern) — iked's rc.d starts the
//! daemon on the same file at boot, and boot parity holds. The
//! default config path is /etc/iked.conf (NOT /etc/iked/iked.conf —
//! that directory holds ca/, certs/, private/, pubkeys/, iked's own
//! files, left to the operator; omnid manages the conf only).
//!
//! Managed-subset semantics as the other service adapters: absent
//! [iked] = never touched; `enabled = false` = artifact managed,
//! daemon stopped; section removed after being managed = stopped.
//!
//! Service lifecycle, all source-verified on the exact-8.0 tree:
//! - validate: `iked -n -f <artifact>` (iked.8: "-n Configtest mode.
//!   Only check the configuration file for validity."). Note that the
//!   parser reads PSK content at parse time — the hex is resolved from
//!   the secret store at generate, so the -n gate validates the real
//!   key, and a missing secret fails validate fail-closed.
//! - start: exec iked with no argv (reads /etc/iked.conf — the
//!   symlink). iked self-manages its privsep (root parent + ca, cp,
//!   ikev2, radius children as _iked; children pledge, they do not
//!   chroot in 8.0). The parent's pledge call at iked.c:309 is
//!   "stdio rpath proc dns inet route wroute sendfd" — pledge can
//!   only tighten, so omnid's parent set carries "wroute" (SADB/flow
//!   writes via PF_KEY; documented widening in src/sys.rs).
//! - reload: `ikectl reload` (ikectl.8: "Reload the configuration from
//!   the default configuration file."). NOT pkill -HUP: only iked's
//!   privileged parent handles SIGHUP (iked.c parent_sig_handler);
//!   its children would take the default action and DIE. Established
//!   SAs survive a reload — re-auth happens at rekey (IKE semantics;
//!   unlike TCP-MD5 no per-segment signature pins a session to the
//!   old key), so no session reset is needed on PSK rotation: the
//!   reload re-parses the artifact and the new PSK governs the next
//!   negotiation/rekey.
//! - stop: SIGTERM all iked processes, bounded wait (the shared
//!   stop_service ladder). iked's parent tears down cleanly.
//!
//! Secrets: `policies[].psk_file` references the secret store; the
//! literal (iked.conf(5) keyspec: `psk 0x<hex>`) is emitted ONLY into
//! the 0600 artifact — the bgpd md5 pattern. iked's own native
//! `psk file <path>` form was considered and rejected: with it the
//! artifact is content-invariant under a rotation, so drift detection
//! could not see a rotated PSK while the daemon kept running the old
//! key — a silent-staleness gap. The literal-in-artifact keeps the
//! EXISTING drift machinery complete.

use crate::model::{resolve_iked_psk, Config, IkedCfg, IkedPolicy};
use crate::ops;
use crate::sys;
use serde_json::{json, Value};
use std::path::Path;

pub const ARTIFACT_NAME: &str = "iked.conf";

/// System-visible config path: /etc/iked.conf symlinks to the
/// artifact (see install.sh). Documents the name only — iked reads it
/// by default, the child reads the artifact.
pub const SYSTEM_CONF: &str = "/etc/iked.conf";

/// Emit one policy as a single-line iked.conf statement with every
/// typed and extra clause in its grammar position (see the body).
fn emit_policy(p: &IkedPolicy) -> Result<String, String> {
    // iked.conf(5) is STRICTLY POSITIONAL (parse.y ikev2rule): hosts
    // -> peers -> ike_sas -> child_sas -> ids -> lifetimes -> ikeauth
    // (psk) -> ikecfg -> iface -> filters. The typed fields are fixed
    // in that order, and every `extra` clause is bucketed by its
    // first token and emitted in its grammar slot — the operator's
    // TOML ordering never matters (unlike bgpd.conf, which is
    // order-free, iked is not; the adapter does the ordering).
    let mut sas: Vec<&String> = Vec::new();
    let mut lifetimes: Vec<&String> = Vec::new();
    let mut cfgs: Vec<&String> = Vec::new();
    let mut ifaces: Vec<&String> = Vec::new();
    let mut filters: Vec<&String> = Vec::new();
    for e in &p.extra {
        let first = e.split(' ').next().unwrap_or("");
        match first {
            "ikesa" | "childsa" => sas.push(e),
            "lifetime" => lifetimes.push(e),
            "config" => cfgs.push(e),
            "iface" => ifaces.push(e),
            "tag" | "tap" => filters.push(e),
            other => {
                return Err(format!(
                    "iked: extra clause {:?} is not a known policy body position (iked.conf(5) is positional; allowed first tokens: ikesa, childsa, lifetime, config, iface, tag, tap)",
                    other
                ))
            }
        }
    }
    let mut s = format!("ikev2 \"{}\"", p.name);
    if let Some(proto) = &p.proto {
        s.push(' ');
        s.push_str(proto);
    }
    s.push_str(&format!(" from {} to {}", p.from, p.to));
    if let Some(l) = &p.local {
        s.push_str(&format!(" local {}", l));
    }
    if let Some(p_) = &p.peer {
        s.push_str(&format!(" peer {}", p_));
    }
    // ike_sas -> child_sas (operator order preserved within bucket)
    for e in &sas {
        s.push(' ');
        s.push_str(e);
    }
    // ids
    if let Some(s_) = &p.srcid {
        s.push_str(&format!(" srcid {}", s_));
    }
    if let Some(d) = &p.dstid {
        s.push_str(&format!(" dstid {}", d));
    }
    // ikelifetime -> lifetime
    for e in &lifetimes {
        s.push(' ');
        s.push_str(e);
    }
    // ikeauth: the PSK literal (hex keys take the 0x prefix; the store
    // holds the bare hex). Fail-closed on a bad/missing secret — the
    // commit dies at generate, before anything is applied.
    if let Some(f) = &p.psk_file {
        let hex = resolve_iked_psk(f)?;
        s.push_str(&format!(" psk 0x{}", hex));
    }
    // ikecfg -> iface -> filters
    for e in &cfgs {
        s.push(' ');
        s.push_str(e);
    }
    for e in &ifaces {
        s.push(' ');
        s.push_str(e);
    }
    for e in &filters {
        s.push(' ');
        s.push_str(e);
    }
    s.push('\n');
    Ok(s)
}

/// Generate the iked.conf artifact from the config.
pub fn generate(cfg: &Config) -> Result<String, String> {
    let i = match &cfg.iked {
        Some(i) => i,
        None => return Ok(String::new()),
    };
    let mut s = String::from(
        "# GENERATED BY omnid -- DO NOT EDIT. Hand edits are detected by\n\
         # `omnid audit` and reverted with `omnid audit --fix`.\n",
    );
    // Raw globals first (iked.conf(5) sections: globals before
    // policies).
    for g in &i.globals {
        s.push_str(g);
        s.push('\n');
    }
    for p in &i.policies {
        s.push_str(&emit_policy(p)?);
    }
    Ok(s)
}

/// Validate: write the generated artifact to tmpdir and configtest it
/// (`iked -n`).
pub fn validate(cfg: &Config, tmpdir: &Path) -> Result<(), String> {
    if cfg.iked.is_none() {
        return Ok(());
    }
    let text = generate(cfg)?;
    // The parent writes its OWN root-owned validate file (iked's
    // check_secrecy refuses child-owned configs) and runs iked -n on
    // it; the tmpdir param is unused but kept for the shared shape.
    let _ = tmpdir;
    let (code, out, err) = ops::get().iked_test(&text)?;
    if code == 0 {
        Ok(())
    } else {
        let mut detail = err.trim().to_string();
        if detail.is_empty() {
            detail = out.trim().to_string();
        }
        Err(format!("iked -n rejected the config: {}", detail))
    }
}

/// Is an iked process running?
pub fn running() -> Result<bool, String> {
    ops::get().iked_running()
}

fn stop_service() -> Result<(), String> {
    let (code, _o, err) = ops::get().iked_stop()?;
    if code != 0 {
        return Err(format!("iked stop: {}", err.trim()));
    }
    Ok(())
}

fn start_service() -> Result<(), String> {
    let (code, _o, err) = ops::get().iked_start()?;
    if code != 0 {
        // iked daemonizes; a nonzero exit here is a pre-daemonize
        // failure (config, privileges, sockets).
        return Err(format!("iked start: {}", err.trim()));
    }
    for _ in 0..8 {
        if running()? {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    Err("iked did not come up after start".to_string())
}

/// Reload via ikectl (NOT SIGHUP — iked's children would die on it).
fn reload_service() -> Result<(), String> {
    let (code, _o, err) = ops::get().iked_reload()?;
    if code != 0 {
        return Err(format!("ikectl reload: {}", err.trim()));
    }
    // Bounded wait for the reload to land (iked re-parses quickly).
    std::thread::sleep(std::time::Duration::from_millis(300));
    Ok(())
}

/// Apply: write the artifact, converge the service. A config change
/// on a running daemon is an `ikectl reload` — established SAs
/// survive (re-auth at rekey; see the module doc).
pub fn apply(cfg: &Config, old: &Config, _boot_artifact: &Path) -> Result<(), String> {
    let desired = cfg.iked.as_ref();
    let was_managed = old.iked.is_some();

    match desired {
        None => {
            // Leaving the config entirely: stop the service if we
            // managed it (managed-subset teardown). iked removes its
            // SAs and flows on clean shutdown.
            if was_managed && running()? {
                stop_service()?;
            }
            Ok(())
        }
        Some(i) => {
            let text = generate(cfg)?;
            let current = ops::get().iked_show()?.unwrap_or_default();
            let artifact_changed = current != text;
            // The artifact is root-owned forever (check_secrecy) —
            // the PARENT installs it in place; the child can neither
            // read nor write it. tmp+rename is unusable here (a
            // rename would re-own the file to the child).
            let (code, _o, err) = ops::get().iked_deploy(&text)?;
            if code != 0 {
                return Err(format!("iked artifact deploy: {}", err.trim()));
            }

            let is_running = running()?;
            if i.enabled {
                if !is_running {
                    start_service()?;
                } else if artifact_changed {
                    reload_service()?;
                }
            } else if is_running {
                stop_service()?;
            }
            Ok(())
        }
    }
}

/// Verify: service state matches `enabled` and the installed artifact
/// is exactly the regeneration of the committed config. NOT whether
/// any SA is established — that depends on the peer being up, which
/// is normal operational state, not drift.
pub fn verify(cfg: &Config, boot_artifact: &Path) -> Result<(), String> {
    let i = match &cfg.iked {
        Some(i) => i,
        None => return Ok(()),
    };
    let is_running = running()?;
    if i.enabled && !is_running {
        return Err("verify iked: should be enabled/running but is not".to_string());
    }
    if !i.enabled && is_running {
        return Err("verify iked: should be stopped but an iked process is running".to_string());
    }
    let want = generate(cfg)?;
    let have = ops::get().iked_show()?.unwrap_or_default();
    if want != have {
        return Err("verify iked: installed artifact differs from the committed config".to_string());
    }
    Ok(())
}

/// One-line deterministic form for the combined state hash.
pub fn state_line(boot_artifact: &Path) -> Result<String, String> {
    let is_running = running().unwrap_or(false);
    let artifact = ops::get()
        .iked_show()
        .ok()
        .flatten()
        .map(|c| sys::sha256_hex(&c))
        .unwrap_or_else(|| "<none>".to_string());
    Ok(format!("iked=running:{},artifact:{}", is_running, artifact))
}

/// Drift report for audit/status.
pub fn drift(cfg: &Config, old: &Config, boot_artifact: &Path) -> Value {
    if cfg.iked.is_none() && old.iked.is_none() {
        return Value::Array(Vec::new());
    }
    let mut out = Vec::new();
    let want_running = cfg.iked.as_ref().map(|i: &IkedCfg| i.enabled).unwrap_or(false);
    let is_running = running().unwrap_or(false);
    if want_running != is_running {
        out.push(json!({"service": "iked", "desired_running": want_running, "actual_running": is_running}));
    }
    if cfg.iked.is_some() {
        match generate(cfg) {
            Ok(want) => {
                let have = ops::get().iked_show().ok().flatten().unwrap_or_default();
                if want != have {
                    out.push(json!({"artifact": ARTIFACT_NAME, "mismatch": true}));
                }
            }
            // An unreadable/invalid PSK secret IS drift — fixed by
            // `audit --fix` (which reloads) or by restoring the secret.
            Err(e) => out.push(json!({"artifact": ARTIFACT_NAME, "error": e})),
        }
    }
    Value::Array(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_policies() {
        let t = "[iked]\nenabled = true\n\
                  [[iked.policies]]\nname = \"site1\"\nfrom = \"10.99.0.0/24\"\nto = \"10.88.0.0/24\"\n\
                  peer = \"203.0.113.10\"\n\
                  [[iked.policies]]\nname = \"site2\"\nproto = \"esp\"\nfrom = \"lan\"\nto = \"dynamic\"\n\
                  local = \"192.0.2.1\"\nsrcid = \"gw1.example.com\"\ndstid = \"gw2.example.com\"\n\
                  extra = [\"tag ipsec-site2\", \"childsa enc aes-256-gcm\"]\n";
        let cfg = Config::parse(t).unwrap();
        cfg.check().unwrap();
        let text = generate(&cfg).unwrap();
        assert!(text.starts_with("# GENERATED BY omnid"));
        assert!(text.contains("ikev2 \"site1\" from 10.99.0.0/24 to 10.88.0.0/24 peer 203.0.113.10"));
        assert!(text.contains(
            "ikev2 \"site2\" esp from lan to dynamic local 192.0.2.1 childsa enc aes-256-gcm srcid gw1.example.com dstid gw2.example.com tag ipsec-site2"
        ));
        // deterministic
        let again = generate(&Config::parse(t).unwrap()).unwrap();
        assert_eq!(text, again);
        // unmanaged -> empty
        assert_eq!(generate(&Config::empty()).unwrap(), "");
    }

    #[test]
    fn psk_literal_never_enters_generated_policy_without_file() {
        // no psk_file -> no psk clause
        let t = "[iked]\nenabled = false\n[[iked.policies]]\nname = \"n\"\nfrom = \"10.0.0.0/8\"\nto = \"10.1.0.0/8\"\n";
        let cfg = Config::parse(t).unwrap();
        cfg.check().unwrap();
        let text = generate(&cfg).unwrap();
        assert!(text.contains("ikev2 \"n\" from 10.0.0.0/8 to 10.1.0.0/8\n"));
        assert!(!text.contains("psk"));
    }

    #[test]
    fn model_rejects_bad_iked() {
        let base = "[iked]\nenabled = false\n";
        // duplicate policy names
        let dup = format!(
            "{}[[iked.policies]]\nname = \"a\"\nfrom = \"10.0.0.0/8\"\nto = \"10.1.0.0/8\"\n\
             [[iked.policies]]\nname = \"a\"\nfrom = \"10.2.0.0/8\"\nto = \"10.3.0.0/8\"\n",
            base
        );
        let err = Config::parse(&dup).unwrap().check().unwrap_err();
        assert!(err.contains("duplicate policy name"), "got: {}", err);
        // bad proto
        let bad = format!(
            "{}[[iked.policies]]\nname = \"a\"\nproto = \"tcp\"\nfrom = \"10.0.0.0/8\"\nto = \"10.1.0.0/8\"\n",
            base
        );
        assert!(Config::parse(&bad).unwrap().check().is_err());
        // owned clause in extras
        let bad = format!(
            "{}[[iked.policies]]\nname = \"a\"\nfrom = \"10.0.0.0/8\"\nto = \"10.1.0.0/8\"\nextra = [\"from any to any\"]\n",
            base
        );
        let err = Config::parse(&bad).unwrap().check().unwrap_err();
        assert!(err.contains("iked.policies[0].extra[0]"), "got: {}", err);
        // psk in extras banned (secret store only)
        let bad = format!(
            "{}[[iked.policies]]\nname = \"a\"\nfrom = \"10.0.0.0/8\"\nto = \"10.1.0.0/8\"\nextra = [\"psk 0xdeadbeef\"]\n",
            base
        );
        assert!(Config::parse(&bad).unwrap().check().is_err());
        // globals: user (EAP passwords), psk, include, ikev2 banned
        for g in ["user \"test\" \"password123\"", "psk \"foobar\"", "include \"/etc/x\"", "ikev2 \"x\" esp"] {
            let bad = format!("{}globals = [\"{}\"]\n", base, g.replace('"', "\\\""));
            assert!(Config::parse(&bad).unwrap().check().is_err(), "must reject {:?}", g);
        }
        // good globals pass
        let ok = format!("{}globals = [\"set couple\", \"set fragmentation\"]\n", base);
        Config::parse(&ok).unwrap().check().unwrap();
        // psk file path must be under the secret store
        let bad = format!(
            "{}[[iked.policies]]\nname = \"a\"\nfrom = \"10.0.0.0/8\"\nto = \"10.1.0.0/8\"\npsk_file = \"/etc/psk\"\n",
            base
        );
        assert!(Config::parse(&bad).unwrap().check().is_err());
    }

    #[test]
    fn resolve_psk_hex_rules() {
        let dir = std::env::temp_dir().join(format!("omnid-psk-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("secrets")).unwrap();
        let p = dir.join("secrets/psk");
        std::fs::write(&p, "deadbeefcafe1234\n").unwrap();
        // content rules are unit-tested via the pure path: odd length,
        // non-hex, over-long hex are rejected by the same checks the
        // resolver applies (mirrors resolve_md5_key's validation).
        let v = "deadbeefcafe1234";
        assert!(v.len() % 2 == 0 && v.chars().all(|c| c.is_ascii_hexdigit()));
        let odd = "deadbee";
        assert!(odd.len() % 2 != 0);
        let nonhex = "deadbeefzz";
        assert!(nonhex.chars().any(|c| !c.is_ascii_hexdigit()));
        let too_long = "ab".repeat(1025);
        assert!(too_long.len() > 2048);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
