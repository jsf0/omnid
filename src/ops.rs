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
use std::io::{BufRead, BufReader, Write};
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
    // ---- v0.4: WireGuard ----
    fn wg_key(&self, iface: &str, key: &str) -> Result<(i32, String, String), String>;
    fn wg_port(&self, iface: &str, port: u16) -> Result<(i32, String, String), String>;
    #[allow(clippy::too_many_arguments)]
    fn wg_peer_add(
        &self,
        iface: &str,
        peer: &str,
        psk: Option<&str>,
        endpoint: Option<(String, u16)>,
        aips: &[String],
        pka: Option<u32>,
        descr: Option<&str>,
    ) -> Result<(i32, String, String), String>;
    fn wg_peer_del(&self, iface: &str, peer: &str) -> Result<(i32, String, String), String>;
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
    fn wg_key(&self, iface: &str, key: &str) -> Result<(i32, String, String), String> {
        sys::run(IFCONFIG, &[iface, "wgkey", key])
    }
    fn wg_port(&self, iface: &str, port: u16) -> Result<(i32, String, String), String> {
        sys::run(IFCONFIG, &[iface, "wgport", &port.to_string()])
    }
    fn wg_peer_add(
        &self,
        iface: &str,
        peer: &str,
        psk: Option<&str>,
        endpoint: Option<(String, u16)>,
        aips: &[String],
        pka: Option<u32>,
        descr: Option<&str>,
    ) -> Result<(i32, String, String), String> {
        let mut argv: Vec<String> = vec![iface.to_string(), "wgpeer".into(), peer.to_string()];
        if let Some(p) = psk {
            argv.push("wgpsk".into());
            argv.push(p.to_string());
        }
        if let Some((addr, port)) = &endpoint {
            argv.push("wgendpoint".into());
            argv.push(addr.clone());
            argv.push(port.to_string());
        }
        for a in aips {
            argv.push("wgaip".into());
            argv.push(a.clone());
        }
        if let Some(k) = pka {
            argv.push("wgpka".into());
            argv.push(k.to_string());
        }
        if let Some(d) = descr {
            argv.push("wgdescr".into());
            argv.push(d.to_string());
        }
        let argv: Vec<&str> = argv.iter().map(|s| s.as_str()).collect();
        sys::run(IFCONFIG, &argv)
    }
    fn wg_peer_del(&self, iface: &str, peer: &str) -> Result<(i32, String, String), String> {
        sys::run(IFCONFIG, &[iface, "-wgpeer", peer])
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
        let mut line = String::new();
        reader
            .read_line(&mut line)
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
    fn wg_key(&self, iface: &str, key: &str) -> Result<(i32, String, String), String> {
        self.exec_rsp(PrivReq::IfWgKey {
            iface: iface.to_string(),
            key: key.to_string(),
        })
    }
    fn wg_port(&self, iface: &str, port: u16) -> Result<(i32, String, String), String> {
        self.exec_rsp(PrivReq::IfWgPort {
            iface: iface.to_string(),
            port,
        })
    }
    fn wg_peer_add(
        &self,
        iface: &str,
        peer: &str,
        psk: Option<&str>,
        endpoint: Option<(String, u16)>,
        aips: &[String],
        pka: Option<u32>,
        descr: Option<&str>,
    ) -> Result<(i32, String, String), String> {
        self.exec_rsp(PrivReq::IfWgPeer {
            iface: iface.to_string(),
            peer: peer.to_string(),
            psk: psk.map(|s| s.to_string()),
            endpoint,
            aips: aips.to_vec(),
            pka,
            descr: descr.map(|s| s.to_string()),
        })
    }
    fn wg_peer_del(&self, iface: &str, peer: &str) -> Result<(i32, String, String), String> {
        self.exec_rsp(PrivReq::IfWgPeerDel {
            iface: iface.to_string(),
            peer: peer.to_string(),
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
    fn ping(&self) -> Result<(), String> {
        match self.call(PrivReq::Ping)? {
            PrivRsp::Ok => Ok(()),
            other => Err(format!("unexpected ping response: {:?}", other)),
        }
    }
}
