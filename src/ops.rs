//! The privileged-operations abstraction.
//!
//! Adapters call these typed operations instead of exec'ing helpers
//! directly. Two implementations:
//! - `RpcOps` (the child): each op becomes a PrivReq over the
//!   socketpair; the root parent validates and execs.
//! - `DirectOps` (fallback / unit tests): maps to sys::run argv.
//!
//! A process-global registry keeps the adapter call sites clean; the
//! daemon initializes it once (before pledge, before any request).

use crate::privsep::{PrivReq, PrivRsp, DHCPD, IFCONFIG, PFCTL, PGREP, PKILL, ROUTE, UNBOUND, UNBOUNDCHECKCONF};
use crate::sys;
use crate::sys::WG;
use std::io::{BufReader, Write};
use std::os::fd::FromRawFd;
use std::os::unix::net::UnixStream;
use std::sync::{Mutex, OnceLock};

/// The typed privileged-operation surface. Every adapter goes through
/// this — one trait to audit for privileged surface area.
pub trait PrivOps: Send + Sync {
    fn pf_validate(&self, path: &str) -> Result<(i32, String, String), String>;
    fn pf_load(&self, path: &str) -> Result<(i32, String, String), String>;
    fn pf_rules(&self) -> Result<(i32, String, String), String>;
    fn pf_info(&self) -> Result<(i32, String, String), String>;
    fn if_show(&self, iface: &str) -> Result<(i32, String, String), String>;
    fn if_create(&self, iface: &str) -> Result<(i32, String, String), String>;
    fn if_destroy(&self, iface: &str) -> Result<(i32, String, String), String>;
    fn if_up(&self, iface: &str) -> Result<(i32, String, String), String>;
    fn if_down(&self, iface: &str) -> Result<(i32, String, String), String>;
    fn if_alias(&self, iface: &str, addr: &str, prefix: u8) -> Result<(i32, String, String), String>;
    fn if_del_addr(&self, iface: &str, addr: &str) -> Result<(i32, String, String), String>;
    fn if_mtu(&self, iface: &str, mtu: u32) -> Result<(i32, String, String), String>;
    fn if_desc(&self, iface: &str, desc: &str) -> Result<(i32, String, String), String>;
    fn route_get(&self, prefix: &str) -> Result<(i32, String, String), String>;
    fn route_add(&self, prefix: &str, gw: &str, iface: bool) -> Result<(i32, String, String), String>;
    fn route_delete(&self, prefix: &str) -> Result<(i32, String, String), String>;
    // ---- v0.4: WireGuard (v0.7: wg(8), secrets via 0600 files) ----
    /// Set the private key. `path` points at a 0600 file the child
    /// wrote under /var/omnid/tmp; wg(8) reads it as root so the key
    /// never appears in argv (ps(1) exposes argv to all local users).
    fn wg_key(&self, iface: &str, path: &str) -> Result<(i32, String, String), String>;
    fn wg_port(&self, iface: &str, port: u16) -> Result<(i32, String, String), String>;
    #[allow(clippy::too_many_arguments)]
    /// Add or fully replace one peer. `psk_path` (not a PSK value!) is
    /// the 0600 file wg(8) reads the preshared key from, if any.
    fn wg_peer_add(
        &self,
        iface: &str,
        peer: &str,
        psk_path: Option<&str>,
        endpoint: Option<(String, u16)>,
        aips: &[String],
        pka: Option<u32>,
    ) -> Result<(i32, String, String), String>;
    fn wg_peer_del(&self, iface: &str, peer: &str) -> Result<(i32, String, String), String>;
    /// Set a peer description (OpenBSD ifconfig wgdescr extension —
    /// wg(8) has no equivalent; not secret-bearing).
    fn wg_peer_descr(&self, iface: &str, peer: &str, descr: &str) -> Result<(i32, String, String), String>;
    // ---- v0.4: DHCP server ----
    fn dhcpd_test(&self, path: &str) -> Result<(i32, String, String), String>;
    /// Ok(true) = a dhcpd process exists.
    fn dhcpd_running(&self) -> Result<bool, String>;
    fn dhcpd_stop(&self) -> Result<(i32, String, String), String>;
    fn dhcpd_start(&self, ifaces: &[String]) -> Result<(i32, String, String), String>;
    // ---- v0.5: DNS forwarder ----
    fn unbound_test(&self, path: &str) -> Result<(i32, String, String), String>;
    /// Ok(true) = an unbound process exists.
    fn unbound_running(&self) -> Result<bool, String>;
    fn unbound_stop(&self) -> Result<(i32, String, String), String>;
    fn unbound_start(&self) -> Result<(i32, String, String), String>;
    // ---- v0.12: IKEv2 daemon ----
    /// Configtest artifact CONTENT (the parent writes its own
    /// root-owned validate file — check_secrecy rejects child-owned
    /// configs — and runs `iked -n -f` on it).
    fn iked_test(&self, content: &str) -> Result<(i32, String, String), String>;
    /// Install artifact content via the parent (the artifact is
    /// root-owned forever; the child can neither read nor write it).
    fn iked_deploy(&self, content: &str) -> Result<(i32, String, String), String>;
    /// Read the installed artifact back through the parent.
    fn iked_show(&self) -> Result<Option<String>, String>;
    /// Ok(true) = an iked process exists.
    fn iked_running(&self) -> Result<bool, String>;
    fn iked_stop(&self) -> Result<(i32, String, String), String>;
    fn iked_start(&self) -> Result<(i32, String, String), String>;
    /// `ikectl reload` — established SAs survive (re-auth at rekey).
    fn iked_reload(&self) -> Result<(i32, String, String), String>;
    // ---- v0.10: BGP daemon ----
    fn bgpd_test(&self, path: &str) -> Result<(i32, String, String), String>;
    /// Ok(true) = a bgpd process exists.
    fn bgpd_running(&self) -> Result<bool, String>;
    fn bgpd_stop(&self) -> Result<(i32, String, String), String>;
    fn bgpd_start(&self) -> Result<(i32, String, String), String>;
    /// SIGHUP reload — sessions survive.
    fn bgpd_reload(&self) -> Result<(i32, String, String), String>;
    /// Reset one neighbor's session (`bgpctl neighbor <peer> clear`).
    /// Required after a TCP-MD5 key change (bgpctl(8): md5sig changes
    /// only take effect when the session is reset).
    fn bgpd_neighbor_reset(&self, peer: &str) -> Result<(i32, String, String), String>;
    // ---- v0.6 ----
    fn sysctl_set(&self, name: &str, value: &str) -> Result<(i32, String, String), String>;
    /// Ok(Some(v)) = sysctl value read back; Ok(None) = no such knob.
    fn sysctl_show(&self, name: &str) -> Result<Option<String>, String>;
    fn if_autoconf(&self, iface: &str, on: bool) -> Result<(i32, String, String), String>;
    /// Apply the managed hostname.<if> artifact live (netstart's
    /// per-line action) — only called for live wireless radios.
    fn if_wlan_apply(&self, iface: &str, artifact: &str)
        -> Result<(i32, String, String), String>;
    /// Ok(true) = dhcpleased process exists.
    fn dhcpleased_running(&self) -> Result<bool, String>;
    fn resolv_deploy(&self, artifact: &str) -> Result<(i32, String, String), String>;
    fn resolv_show(&self) -> Result<Option<String>, String>;
    fn ping(&self) -> Result<(), String>;
}

// ---------------- process-global registry ----------------

static DIRECT: DirectOps = DirectOps;
static OPS: OnceLock<Box<dyn PrivOps + Send + Sync>> = OnceLock::new();

pub fn init(ops: Box<dyn PrivOps + Send + Sync>) {
    let _ = OPS.set(ops);
}

pub fn get() -> &'static (dyn PrivOps + Send + Sync) {
    OPS.get().map(|b| b.as_ref()).unwrap_or(&DIRECT)
}

// ---------------- direct (non-RPC) implementation ----------------

/// Maps each op to helper argv. Used as the fallback (unit tests) —
/// in production the child uses RpcOps and the parent uses privsep::dispatch.
pub struct DirectOps;

impl PrivOps for DirectOps {
    fn pf_validate(&self, path: &str) -> Result<(i32, String, String), String> {
        sys::run(PFCTL, &["-n", "-f", path])
    }
    fn pf_load(&self, path: &str) -> Result<(i32, String, String), String> {
        let r = sys::run(PFCTL, &["-f", path]);
        if let Ok((0, _, _)) = &r {
            let _ = sys::run(PFCTL, &["-e"]);
        }
        r
    }
    fn pf_rules(&self) -> Result<(i32, String, String), String> {
        sys::run(PFCTL, &["-sr"])
    }
    fn pf_info(&self) -> Result<(i32, String, String), String> {
        sys::run(PFCTL, &["-si"])
    }
    fn if_show(&self, iface: &str) -> Result<(i32, String, String), String> {
        sys::run(IFCONFIG, &[iface])
    }
    fn if_create(&self, iface: &str) -> Result<(i32, String, String), String> {
        sys::run(IFCONFIG, &[iface, "create"])
    }
    fn if_destroy(&self, iface: &str) -> Result<(i32, String, String), String> {
        sys::run(IFCONFIG, &[iface, "destroy"])
    }
    fn if_up(&self, iface: &str) -> Result<(i32, String, String), String> {
        sys::run(IFCONFIG, &[iface, "up"])
    }
    fn if_down(&self, iface: &str) -> Result<(i32, String, String), String> {
        sys::run(IFCONFIG, &[iface, "down"])
    }
    fn if_alias(&self, iface: &str, addr: &str, prefix: u8) -> Result<(i32, String, String), String> {
        sys::run(
            IFCONFIG,
            &[iface, "inet", &format!("{}/{}", addr, prefix), "alias"],
        )
    }
    fn if_del_addr(&self, iface: &str, addr: &str) -> Result<(i32, String, String), String> {
        sys::run(IFCONFIG, &[iface, "inet", addr, "delete"])
    }
    fn if_mtu(&self, iface: &str, mtu: u32) -> Result<(i32, String, String), String> {
        sys::run(IFCONFIG, &[iface, "mtu", &mtu.to_string()])
    }
    fn if_desc(&self, iface: &str, desc: &str) -> Result<(i32, String, String), String> {
        sys::run(IFCONFIG, &[iface, "description", desc])
    }
    fn route_get(&self, prefix: &str) -> Result<(i32, String, String), String> {
        let argv = crate::privsep::route_argv("get", prefix, None, false);
        sys::run(ROUTE, &argv.iter().map(|s| s.as_str()).collect::<Vec<_>>())
    }
    fn route_add(&self, prefix: &str, gw: &str, iface: bool) -> Result<(i32, String, String), String> {
        let argv = crate::privsep::route_argv("add", prefix, Some(gw), iface);
        sys::run(ROUTE, &argv.iter().map(|s| s.as_str()).collect::<Vec<_>>())
    }
    fn route_delete(&self, prefix: &str) -> Result<(i32, String, String), String> {
        let argv = crate::privsep::route_argv("delete", prefix, None, false);
        sys::run(ROUTE, &argv.iter().map(|s| s.as_str()).collect::<Vec<_>>())
    }
    fn wg_key(&self, iface: &str, path: &str) -> Result<(i32, String, String), String> {
        sys::run(WG, &["set", iface, "private-key", path])
    }
    fn wg_port(&self, iface: &str, port: u16) -> Result<(i32, String, String), String> {
        sys::run(WG, &["set", iface, "listen-port", &port.to_string()])
    }
    fn wg_peer_add(
        &self,
        iface: &str,
        peer: &str,
        psk_path: Option<&str>,
        endpoint: Option<(String, u16)>,
        aips: &[String],
        pka: Option<u32>,
    ) -> Result<(i32, String, String), String> {
        let argv = crate::privsep::wg_set_peer_argv(iface, peer, psk_path, endpoint, aips, pka);
        let argv: Vec<&str> = argv.iter().map(|s| s.as_str()).collect();
        sys::run(WG, &argv)
    }
    fn wg_peer_del(&self, iface: &str, peer: &str) -> Result<(i32, String, String), String> {
        sys::run(WG, &["set", iface, "peer", peer, "remove"])
    }
    fn wg_peer_descr(&self, iface: &str, peer: &str, descr: &str) -> Result<(i32, String, String), String> {
        sys::run(IFCONFIG, &[iface, "wgpeer", peer, "wgdescr", descr])
    }
    fn dhcpd_test(&self, path: &str) -> Result<(i32, String, String), String> {
        sys::run(DHCPD, &["-n", "-c", path])
    }
    fn dhcpd_running(&self) -> Result<bool, String> {
        let (code, _out, _err) = sys::run(PGREP, &["-x", "dhcpd"])?;
        Ok(code == 0)
    }
    fn dhcpd_stop(&self) -> Result<(i32, String, String), String> {
        // Direct fallback (unit tests): plain pkill; the production
        // parent's RPC implementation does the bounded wait loop.
        sys::run(PKILL, &["-x", "dhcpd"])
    }
    fn dhcpd_start(&self, ifaces: &[String]) -> Result<(i32, String, String), String> {
        let argv: Vec<&str> = ifaces.iter().map(|s| s.as_str()).collect();
        sys::run(DHCPD, &argv)
    }
    fn unbound_test(&self, path: &str) -> Result<(i32, String, String), String> {
        sys::run(UNBOUNDCHECKCONF, &[path])
    }
    fn unbound_running(&self) -> Result<bool, String> {
        let (code, _out, _err) = sys::run(PGREP, &["-x", "unbound"])?;
        Ok(code == 0)
    }
    fn unbound_stop(&self) -> Result<(i32, String, String), String> {
        sys::run(PKILL, &["-x", "unbound"])
    }
    fn unbound_start(&self) -> Result<(i32, String, String), String> {
        sys::run(UNBOUND, &["-c", "/var/unbound/etc/unbound.conf"])
    }
    // ---- v0.10: BGP daemon (DirectOps fallback) ----
    fn bgpd_test(&self, path: &str) -> Result<(i32, String, String), String> {
        sys::run(crate::privsep::BGPD, &["-n", "-f", path])
    }
    fn bgpd_running(&self) -> Result<bool, String> {
        let (code, _out, _err) = sys::run(PGREP, &["-x", "bgpd"])?;
        Ok(code == 0)
    }
    fn bgpd_stop(&self) -> Result<(i32, String, String), String> {
        sys::run(PKILL, &["-x", "bgpd"])
    }
    fn bgpd_start(&self) -> Result<(i32, String, String), String> {
        sys::run(crate::privsep::BGPD, &[])
    }
    fn bgpd_reload(&self) -> Result<(i32, String, String), String> {
        sys::run(PKILL, &["-HUP", "-x", "bgpd"])
    }
    fn bgpd_neighbor_reset(&self, peer: &str) -> Result<(i32, String, String), String> {
        sys::run(crate::privsep::BGPCTL, &["neighbor", peer, "clear"])
    }
    fn iked_test(&self, content: &str) -> Result<(i32, String, String), String> {
        // Direct fallback (unit tests): write a tmp file and run -n.
        let p = std::env::temp_dir().join("omnid-iked-validate.conf");
        crate::sys::atomic_write(&p, content, 0o600)?;
        sys::run(crate::privsep::IKED, &["-n", "-f", &p.to_string_lossy()])
    }
    fn iked_deploy(&self, content: &str) -> Result<(i32, String, String), String> {
        match sys::iked_artifact_write(content) {
            Ok(()) => Ok((0, String::new(), String::new())),
            Err(e) => Ok((1, String::new(), e)),
        }
    }
    fn iked_show(&self) -> Result<Option<String>, String> {
        sys::iked_artifact_read().map(Some).or_else(|_| Ok(None))
    }
    fn iked_running(&self) -> Result<bool, String> {
        let (code, _out, _err) = sys::run(PGREP, &["-x", "iked"])?;
        Ok(code == 0)
    }
    fn iked_stop(&self) -> Result<(i32, String, String), String> {
        sys::run(PKILL, &["-x", "iked"])
    }
    fn iked_start(&self) -> Result<(i32, String, String), String> {
        sys::run(crate::privsep::IKED, &[])
    }
    fn iked_reload(&self) -> Result<(i32, String, String), String> {
        sys::run(crate::privsep::IKECTL, &["reload"])
    }
    fn sysctl_set(&self, name: &str, value: &str) -> Result<(i32, String, String), String> {
        match sys::sysctl_set(name, value) {
            Ok(()) => Ok((0, String::new(), String::new())),
            Err(e) => Ok((1, String::new(), e)),
        }
    }
    fn sysctl_show(&self, name: &str) -> Result<Option<String>, String> {
        sys::sysctl_get(name)
    }
    fn if_autoconf(&self, iface: &str, on: bool) -> Result<(i32, String, String), String> {
        sys::run(IFCONFIG, &[iface, "inet", if on { "autoconf" } else { "-autoconf" }])
    }
    fn dhcpleased_running(&self) -> Result<bool, String> {
        let (code, _out, _err) = sys::run(PGREP, &["-x", "dhcpleased"])?;
        Ok(code == 0)
    }
    fn if_wlan_apply(&self, iface: &str, artifact: &str) -> Result<(i32, String, String), String> {
        // v1.0.2: race-free at the open — the privsep validation runs
        // earlier, but the child owns the tree and can swap the file
        // in between; a FIFO must fail the op, not block the parent.
        let text = match crate::sys::read_regfile(std::path::Path::new(artifact)) {
            Ok(Some(t)) => t,
            Ok(None) => return Err(format!("read {}: not found", artifact)),
            Err(e) => return Err(format!("read {}: {}", artifact, e)),
        };
        let argv = crate::privsep::wlan_apply_argv(&text, iface)?;
        let argv: Vec<&str> = argv.iter().map(|s| s.as_str()).collect();
        sys::run(IFCONFIG, &argv)
    }
    fn resolv_deploy(&self, artifact: &str) -> Result<(i32, String, String), String> {
        // v1.0.2: same race-free guarded open as if_wlan_apply.
        let content = match crate::sys::read_regfile(std::path::Path::new(artifact)) {
            Ok(Some(c)) => c,
            Ok(None) => return Ok((1, String::new(), format!("read {}: not found", artifact))),
            Err(e) => return Ok((1, String::new(), e)),
        };
        match sys::resolv_write(&content) {
            Ok(()) => Ok((0, String::new(), String::new())),
            Err(e) => Ok((1, String::new(), e)),
        }
    }
    fn resolv_show(&self) -> Result<Option<String>, String> {
        sys::resolv_read().map(Some).or_else(|_| Ok(None))
    }
    fn ping(&self) -> Result<(), String> {
        Ok(())
    }
}

// ---------------- RPC implementation (the child side) ----------------

pub struct RpcOps {
    sock: Mutex<BufReader<UnixStream>>,
}

impl RpcOps {
    pub fn from_raw_fd(fd: std::os::unix::io::RawFd) -> RpcOps {
        let stream = unsafe { UnixStream::from_raw_fd(fd) };
        RpcOps {
            sock: Mutex::new(BufReader::new(stream)),
        }
    }

    /// Ask the parent for the credentials to drop to. Called once,
    /// before privilege drop and before any other op.
    pub fn bootstrap(&self) -> Result<(u32, u32), String> {
        match self.call(PrivReq::Bootstrap)? {
            PrivRsp::Bootstrap { uid, gid } => Ok((uid, gid)),
            other => Err(format!("unexpected bootstrap response: {:?}", other)),
        }
    }

    fn call(&self, req: PrivReq) -> Result<PrivRsp, String> {
        let mut reader = self
            .sock
            .lock()
            .map_err(|_| "rpc socket poisoned".to_string())?;
        let wire = serde_json::to_string(&req).map_err(|e| format!("encode req: {}", e))?;
        reader
            .get_mut()
            .write_all(wire.as_bytes())
            .and_then(|_| reader.get_mut().write_all(b"\n"))
            .map_err(|e| format!("rpc write: {}", e))?;
        // Audit M4: cap the parent's response at the read — responses
        // carry tool output (ifconfig dumps, rulesets), never anything
        // legitimate near this bound.
        let line = sys::read_line_capped(&mut *reader, 16 << 20)
            .map_err(|e| format!("rpc read: {}", e))?;
        if line.trim().is_empty() {
            return Err("rpc: parent closed (empty response)".to_string());
        }
        serde_json::from_str(line.trim()).map_err(|e| format!("decode rsp: {}", e))
    }

    fn exec_rsp(&self, req: PrivReq) -> Result<(i32, String, String), String> {
        match self.call(req)? {
            PrivRsp::Output { code, stdout, stderr } => Ok((code, stdout, stderr)),
            PrivRsp::Error { detail } => Err(format!("parent rejected: {}", detail)),
            other => Err(format!("unexpected rpc response: {:?}", other)),
        }
    }
}

impl PrivOps for RpcOps {
    fn pf_validate(&self, path: &str) -> Result<(i32, String, String), String> {
        self.exec_rsp(PrivReq::PfValidate { path: path.to_string() })
    }
    fn pf_load(&self, path: &str) -> Result<(i32, String, String), String> {
        self.exec_rsp(PrivReq::PfLoad { path: path.to_string() })
    }
    fn pf_rules(&self) -> Result<(i32, String, String), String> {
        self.exec_rsp(PrivReq::PfRules)
    }
    fn pf_info(&self) -> Result<(i32, String, String), String> {
        self.exec_rsp(PrivReq::PfInfo)
    }
    fn if_show(&self, iface: &str) -> Result<(i32, String, String), String> {
        self.exec_rsp(PrivReq::IfShow { iface: iface.to_string() })
    }
    fn if_create(&self, iface: &str) -> Result<(i32, String, String), String> {
        self.exec_rsp(PrivReq::IfCreate { iface: iface.to_string() })
    }
    fn if_destroy(&self, iface: &str) -> Result<(i32, String, String), String> {
        self.exec_rsp(PrivReq::IfDestroy { iface: iface.to_string() })
    }
    fn if_up(&self, iface: &str) -> Result<(i32, String, String), String> {
        self.exec_rsp(PrivReq::IfUp { iface: iface.to_string() })
    }
    fn if_down(&self, iface: &str) -> Result<(i32, String, String), String> {
        self.exec_rsp(PrivReq::IfDown { iface: iface.to_string() })
    }
    fn if_alias(&self, iface: &str, addr: &str, prefix: u8) -> Result<(i32, String, String), String> {
        self.exec_rsp(PrivReq::IfAlias {
            iface: iface.to_string(),
            addr: addr.to_string(),
            prefix,
        })
    }
    fn if_del_addr(&self, iface: &str, addr: &str) -> Result<(i32, String, String), String> {
        self.exec_rsp(PrivReq::IfDelAddr {
            iface: iface.to_string(),
            addr: addr.to_string(),
        })
    }
    fn if_mtu(&self, iface: &str, mtu: u32) -> Result<(i32, String, String), String> {
        self.exec_rsp(PrivReq::IfMtu {
            iface: iface.to_string(),
            mtu,
        })
    }
    fn if_desc(&self, iface: &str, desc: &str) -> Result<(i32, String, String), String> {
        self.exec_rsp(PrivReq::IfDesc {
            iface: iface.to_string(),
            desc: desc.to_string(),
        })
    }
    fn route_get(&self, prefix: &str) -> Result<(i32, String, String), String> {
        self.exec_rsp(PrivReq::RouteGet { prefix: prefix.to_string() })
    }
    fn route_add(&self, prefix: &str, gw: &str, iface: bool) -> Result<(i32, String, String), String> {
        self.exec_rsp(PrivReq::RouteAdd {
            prefix: prefix.to_string(),
            gw: gw.to_string(),
            iface,
        })
    }
    fn route_delete(&self, prefix: &str) -> Result<(i32, String, String), String> {
        self.exec_rsp(PrivReq::RouteDelete { prefix: prefix.to_string() })
    }
    fn wg_key(&self, iface: &str, path: &str) -> Result<(i32, String, String), String> {
        self.exec_rsp(PrivReq::WgSetKey {
            iface: iface.to_string(),
            path: path.to_string(),
        })
    }
    fn wg_port(&self, iface: &str, port: u16) -> Result<(i32, String, String), String> {
        self.exec_rsp(PrivReq::WgSetPort {
            iface: iface.to_string(),
            port,
        })
    }
    fn wg_peer_add(
        &self,
        iface: &str,
        peer: &str,
        psk_path: Option<&str>,
        endpoint: Option<(String, u16)>,
        aips: &[String],
        pka: Option<u32>,
    ) -> Result<(i32, String, String), String> {
        self.exec_rsp(PrivReq::WgSetPeer {
            iface: iface.to_string(),
            peer: peer.to_string(),
            psk_path: psk_path.map(|s| s.to_string()),
            endpoint,
            aips: aips.to_vec(),
            pka,
        })
    }
    fn wg_peer_del(&self, iface: &str, peer: &str) -> Result<(i32, String, String), String> {
        self.exec_rsp(PrivReq::WgPeerRemove {
            iface: iface.to_string(),
            peer: peer.to_string(),
        })
    }
    fn wg_peer_descr(&self, iface: &str, peer: &str, descr: &str) -> Result<(i32, String, String), String> {
        self.exec_rsp(PrivReq::WgSetDescr {
            iface: iface.to_string(),
            peer: peer.to_string(),
            descr: descr.to_string(),
        })
    }
    fn dhcpd_test(&self, path: &str) -> Result<(i32, String, String), String> {
        self.exec_rsp(PrivReq::DhcpdTest { path: path.to_string() })
    }
    fn dhcpd_running(&self) -> Result<bool, String> {
        let (code, _out, _err) = self.exec_rsp(PrivReq::DhcpdRunning)?;
        Ok(code == 0)
    }
    fn dhcpd_stop(&self) -> Result<(i32, String, String), String> {
        self.exec_rsp(PrivReq::DhcpdStop)
    }
    fn dhcpd_start(&self, ifaces: &[String]) -> Result<(i32, String, String), String> {
        self.exec_rsp(PrivReq::DhcpdStart { ifaces: ifaces.to_vec() })
    }
    fn unbound_test(&self, path: &str) -> Result<(i32, String, String), String> {
        self.exec_rsp(PrivReq::UnboundTest { path: path.to_string() })
    }
    fn unbound_running(&self) -> Result<bool, String> {
        let (code, _out, _err) = self.exec_rsp(PrivReq::UnboundRunning)?;
        Ok(code == 0)
    }
    fn unbound_stop(&self) -> Result<(i32, String, String), String> {
        self.exec_rsp(PrivReq::UnboundStop)
    }
    fn unbound_start(&self) -> Result<(i32, String, String), String> {
        self.exec_rsp(PrivReq::UnboundStart)
    }
    // ---- v0.10: BGP daemon ----
    fn bgpd_test(&self, path: &str) -> Result<(i32, String, String), String> {
        self.exec_rsp(PrivReq::BgpdTest { path: path.to_string() })
    }
    fn bgpd_running(&self) -> Result<bool, String> {
        let (code, _out, _err) = self.exec_rsp(PrivReq::BgpdRunning)?;
        Ok(code == 0)
    }
    fn bgpd_stop(&self) -> Result<(i32, String, String), String> {
        self.exec_rsp(PrivReq::BgpdStop)
    }
    fn bgpd_start(&self) -> Result<(i32, String, String), String> {
        self.exec_rsp(PrivReq::BgpdStart)
    }
    fn bgpd_reload(&self) -> Result<(i32, String, String), String> {
        self.exec_rsp(PrivReq::BgpdReload)
    }
    fn bgpd_neighbor_reset(&self, peer: &str) -> Result<(i32, String, String), String> {
        self.exec_rsp(PrivReq::BgpdNeighborReset { peer: peer.to_string() })
    }
    fn iked_test(&self, content: &str) -> Result<(i32, String, String), String> {
        self.exec_rsp(PrivReq::IkedTest { content: content.to_string() })
    }
    fn iked_deploy(&self, content: &str) -> Result<(i32, String, String), String> {
        self.exec_rsp(PrivReq::IkedDeploy { content: content.to_string() })
    }
    fn iked_show(&self) -> Result<Option<String>, String> {
        let (code, out, _err) = self.exec_rsp(PrivReq::IkedShow)?;
        Ok(if code == 0 { Some(out) } else { None })
    }
    fn iked_running(&self) -> Result<bool, String> {
        let (code, _out, _err) = self.exec_rsp(PrivReq::IkedRunning)?;
        Ok(code == 0)
    }
    fn iked_stop(&self) -> Result<(i32, String, String), String> {
        self.exec_rsp(PrivReq::IkedStop)
    }
    fn iked_start(&self) -> Result<(i32, String, String), String> {
        self.exec_rsp(PrivReq::IkedStart)
    }
    fn iked_reload(&self) -> Result<(i32, String, String), String> {
        self.exec_rsp(PrivReq::IkedReload)
    }
    fn sysctl_set(&self, name: &str, value: &str) -> Result<(i32, String, String), String> {
        self.exec_rsp(PrivReq::SysctlSet {
            name: name.to_string(),
            value: value.to_string(),
        })
    }
    fn sysctl_show(&self, name: &str) -> Result<Option<String>, String> {
        let (code, out, _err) = self.exec_rsp(PrivReq::SysctlShow { name: name.to_string() })?;
        Ok(if code == 0 { Some(out) } else { None })
    }
    fn if_autoconf(&self, iface: &str, on: bool) -> Result<(i32, String, String), String> {
        self.exec_rsp(PrivReq::IfAutoconf {
            iface: iface.to_string(),
            on,
        })
    }
    fn dhcpleased_running(&self) -> Result<bool, String> {
        let (code, _out, _err) = self.exec_rsp(PrivReq::DhcpLeasedRunning)?;
        Ok(code == 0)
    }
    fn if_wlan_apply(&self, iface: &str, artifact: &str) -> Result<(i32, String, String), String> {
        self.exec_rsp(PrivReq::IfWlanApply {
            iface: iface.to_string(),
            path: artifact.to_string(),
        })
    }
    fn resolv_deploy(&self, artifact: &str) -> Result<(i32, String, String), String> {
        self.exec_rsp(PrivReq::ResolvDeploy { path: artifact.to_string() })
    }
    fn resolv_show(&self) -> Result<Option<String>, String> {
        let (code, out, _err) = self.exec_rsp(PrivReq::ResolvShow)?;
        Ok(if code == 0 { Some(out) } else { None })
    }
    fn ping(&self) -> Result<(), String> {
        match self.call(PrivReq::Ping)? {
            PrivRsp::Ok => Ok(()),
            other => Err(format!("unexpected ping response: {:?}", other)),
        }
    }
}
