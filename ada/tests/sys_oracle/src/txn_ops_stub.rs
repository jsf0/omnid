//  txn_ops_stub.rs — the RECORDING stub of crate::ops for the
//  W4.6.2 txn differential.  Forked from adapter_ops_stub.rs with
//  ONE change: pf_load simulates the kernel load (the loaded
//  artifact's marker rules become the live ruleset in
//  <root>/pf-rules.txt) — with time-derived txn ids, verify()
//  could never pass otherwise, exactly like a real pfctl -f.
//  The Ada harness's H_Pf_Load does the identical update.  The real src/ops.rs is the live
//  RPC channel to the privileged parent (W4.6 wiring); the
//  adapters are mounted VERBATIM against this stub, which:
//    * implements READ-ONLY surface via the VERBATIM sys.rs
//      (sysctl_show = sys::sysctl_get — exactly what the live
//      ops.rs does), plus a scripted refusal prefix for the
//      RPC-error arms;
//    * RECORDS the mutating surface (never executes) with a
//      scripted failure prefix;
//    * for the resolver differential, resolv_show /
//      dhcpleased_running read the HARNESS FIXTURES (the
//      W4_RESOLV_ROOT env var: live-resolv.conf + the
//      dhcpleased-down flag file) so the live-file convergence
//      logic gets deterministic case coverage.
//  The Ada side's harness callbacks behave identically.

use crate::sys;

pub struct StubOps;

pub fn get() -> &'static StubOps {
    static S: StubOps = StubOps;
    &S
}

fn resolver_root() -> String {
    std::env::var("W4_RESOLV_ROOT").unwrap_or_default()
}

fn route_root() -> String {
    std::env::var("W4_ROUTE_ROOT").unwrap_or_default()
}

fn svc_root() -> String {
    std::env::var("W4_SVC_ROOT").unwrap_or_default()
}

impl StubOps {
    pub fn sysctl_show(&self, name: &str) -> Result<Option<String>, String> {
        if name.starts_with("stub.err.") {
            return Err(format!("sysctl {}: refused by harness", name));
        }
        sys::sysctl_get(name)
    }

    pub fn sysctl_set(
        &self,
        name: &str,
        value: &str,
    ) -> Result<(i32, String, String), String> {
        //  RECORDING ONLY — the mutating half is never executed
        println!("a.set {}={}", name, value);
        if name.starts_with("stub.fail.") {
            Ok((1, String::new(),
                format!("sysctl {}: harness-scripted failure", name)))
        } else {
            Ok((0, String::new(), String::new()))
        }
    }

    //  route.rs surface (fixture-backed; add/del RECORD ONLY)
    pub fn route_get(
        &self,
        prefix: &str,
    ) -> Result<(i32, String, String), String> {
        let enc = prefix.replace('/', "_");
        let p = format!("{}/routes/{}.txt", route_root(), enc);
        let text = match std::fs::read_to_string(&p) {
            Ok(t) => t,
            Err(_) => {
                //  unseeded prefix: the canonical absence
                return Ok((1, "route: not in table\n".to_string(),
                           String::new()))
            }
        };
        //  parse "code=N\n---\n<stdout>---<stderr>"
        let (code_line, rest) = match text.find("---") {
            Some(i) => (text[..i].trim().to_string(),
                        &text[i + 3..]),
            None => (String::new(), ""),
        };
        let code = code_line
            .strip_prefix("code=")
            .and_then(|v| v.trim().parse::<i32>().ok())
            .unwrap_or(1);
        let (out, err) = match rest.find("---") {
            Some(i) => (rest[..i].to_string(),
                        rest[i + 3..].to_string()),
            None => (rest.to_string(), String::new()),
        };
        Ok((code, out, err))
    }

    pub fn route_add(
        &self,
        prefix: &str,
        gw: &str,
        iface: bool,
    ) -> Result<(i32, String, String), String> {
        //  RECORDING ONLY — never executes route(8)
        println!("a.route_add {} gw={} iface={}",
                 prefix, gw, iface);
        if gw.contains("stub-fail.") || prefix.contains("stub-fail.") {
            Ok((1, String::new(),
                "harness-scripted failure".to_string()))
        } else {
            Ok((0, String::new(), String::new()))
        }
    }

    pub fn route_delete(
        &self,
        prefix: &str,
    ) -> Result<(i32, String, String), String> {
        //  RECORDING ONLY — never executes route(8)
        println!("a.route_del {}", prefix);
        if prefix.contains("stub-fail.") {
            Ok((1, String::new(),
                "harness-scripted failure".to_string()))
        } else {
            Ok((0, String::new(), String::new()))
        }
    }

    //  unbound.rs / dhcpd.rs surface (fixture-backed; start/stop
    //  RECORD ONLY — the service is never touched)
    fn checkconf(&self) -> Result<(i32, String, String), String> {
        let p = format!("{}/checkconf-result.txt", svc_root());
        let t = std::fs::read_to_string(&p).unwrap_or_default();
        if let Some(d) = t.strip_prefix("failout:") {
            Ok((1, d.to_string(), String::new()))
        } else if let Some(d) = t.strip_prefix("fail:") {
            Ok((1, String::new(), d.to_string()))
        } else {
            Ok((0, String::new(), String::new()))
        }
    }

    pub fn unbound_test(
        &self, _p: &str) -> Result<(i32, String, String), String> {
        self.checkconf()
    }
    pub fn dhcpd_test(
        &self, _p: &str) -> Result<(i32, String, String), String> {
        self.checkconf()
    }

    fn svc_running(&self) -> Result<bool, String> {
        let p = format!("{}/svc-down", svc_root());
        Ok(!std::path::Path::new(&p).exists())
    }
    pub fn unbound_running(&self) -> Result<bool, String> {
        self.svc_running()
    }
    pub fn dhcpd_running(&self) -> Result<bool, String> {
        self.svc_running()
    }

    fn svc_stop(&self, name: &str) -> Result<(i32, String, String), String> {
        println!("a.svc_stop {}", name);
        let p = format!("{}/stop-fail", svc_root());
        if std::path::Path::new(&p).exists() {
            Ok((1, String::new(),
                "harness-scripted failure".to_string()))
        } else {
            Ok((0, String::new(), String::new()))
        }
    }
    pub fn unbound_stop(&self) -> Result<(i32, String, String), String> {
        self.svc_stop("unbound")
    }
    pub fn dhcpd_stop(&self) -> Result<(i32, String, String), String> {
        self.svc_stop("dhcpd")
    }

    fn svc_start(&self, name: &str, listen: Option<&[String]>)
        -> Result<(i32, String, String), String>
    {
        match listen {
            Some(l) => {
                print!("a.svc_start {} listen=", name);
                for (i, v) in l.iter().enumerate() {
                    if i > 0 { print!(","); }
                    print!("{}", v);
                }
                println!();
            }
            None => println!("a.svc_start {}", name),
        }
        let p = format!("{}/start-fail", svc_root());
        if std::path::Path::new(&p).exists() {
            Ok((1, String::new(),
                "harness-scripted failure".to_string()))
        } else {
            Ok((0, String::new(), String::new()))
        }
    }
    pub fn unbound_start(&self) -> Result<(i32, String, String), String> {
        self.svc_start("unbound", None)
    }
    pub fn dhcpd_start(&self, listen: &[String]) -> Result<(i32, String, String), String> {
        self.svc_start("dhcpd", Some(listen))
    }

        //  iked.rs surface (fixture-backed show; deploy/start/stop/
        //  reload RECORD ONLY — the service is never touched).  The
        //  artifact lives at <svc_root>/iked-artifact.conf (the
        //  parent-owned /var/omnid/artifacts/iked.conf analog);
        //  deploy WRITES it (the live in-place install's fixture
        //  analog) so the convergence logic sees the deployed text.
        pub fn iked_test(
            &self,
            _content: &str,
        ) -> Result<(i32, String, String), String> {
            let p = format!("{}/checkconf-result.txt", svc_root());
            let t = std::fs::read_to_string(&p).unwrap_or_default();
            if let Some(d) = t.strip_prefix("err:") {
                Err(d.to_string())
            } else if let Some(d) = t.strip_prefix("failout:") {
                Ok((1, d.to_string(), String::new()))
            } else if let Some(d) = t.strip_prefix("fail:") {
                Ok((1, String::new(), d.to_string()))
            } else {
                Ok((0, String::new(), String::new()))
            }
        }
        pub fn iked_show(&self) -> Result<Option<String>, String> {
            //  the live ops maps any read error to None
            let p = format!("{}/iked-artifact.conf", svc_root());
            Ok(std::fs::read_to_string(&p).ok())
        }
        pub fn iked_deploy(
            &self,
            content: &str,
        ) -> Result<(i32, String, String), String> {
            println!("a.iked_deploy");
            let root = svc_root();
            if std::path::Path::new(&format!("{}/deploy-fail", root)).exists() {
                Ok((1, String::new(),
                    "harness-scripted failure".to_string()))
            } else {
                let ap = format!("{}/iked-artifact.conf", root);
                match crate::sys::atomic_write(
                    std::path::Path::new(&ap), content, 0o600)
                {
                    Ok(()) => Ok((0, String::new(), String::new())),
                    Err(e) => Ok((1, String::new(), e)),
                }
            }
        }
        pub fn iked_running(&self) -> Result<bool, String> {
            self.svc_running()
        }
        pub fn iked_stop(&self) -> Result<(i32, String, String), String> {
            self.svc_stop("iked")
        }
        pub fn iked_start(&self) -> Result<(i32, String, String), String> {
            println!("a.svc_start iked");
            let root = svc_root();
            if std::path::Path::new(&format!("{}/start-fail", root)).exists() {
                Ok((1, String::new(),
                    "harness-scripted failure".to_string()))
            } else {
                //  the daemon came up: flip the running flag away,
                //  unless the no-come-up arm is scripted
                if !std::path::Path::new(
                    &format!("{}/no-come-up", root)).exists()
                {
                    let _ = std::fs::remove_file(
                        format!("{}/svc-down", root));
                }
                Ok((0, String::new(), String::new()))
            }
        }
        pub fn iked_reload(&self) -> Result<(i32, String, String), String> {
            println!("a.svc_reload iked");
            let root = svc_root();
            if std::path::Path::new(&format!("{}/reload-fail", root)).exists() {
                Ok((1, String::new(),
                    "harness-scripted failure".to_string()))
            } else {
                Ok((0, String::new(), String::new()))
            }
        }

        //  bgpd.rs surface (fixture-backed running; test/stop/start/
        //  reload/neighbor-reset RECORD ONLY — the service is never
        //  touched; the artifact is DIRECT file I/O at
        //  <svc_root>/bgpd-artifact.conf, the child-writable one)
        pub fn bgpd_test(&self, _p: &str) -> Result<(i32, String, String), String> {
            let p = format!("{}/checkconf-result.txt", svc_root());
            let t = std::fs::read_to_string(&p).unwrap_or_default();
            if let Some(d) = t.strip_prefix("err:") {
                Err(d.to_string())
            } else if let Some(d) = t.strip_prefix("failout:") {
                Ok((1, d.to_string(), String::new()))
            } else if let Some(d) = t.strip_prefix("fail:") {
                Ok((1, String::new(), d.to_string()))
            } else {
                Ok((0, String::new(), String::new()))
            }
        }
        pub fn bgpd_running(&self) -> Result<bool, String> {
            self.svc_running()
        }
        pub fn bgpd_stop(&self) -> Result<(i32, String, String), String> {
            self.svc_stop("bgpd")
        }
        pub fn bgpd_start(&self) -> Result<(i32, String, String), String> {
            println!("a.svc_start bgpd");
            let root = svc_root();
            if std::path::Path::new(&format!("{}/start-fail", root)).exists() {
                Ok((1, String::new(),
                    "harness-scripted failure".to_string()))
            } else {
                //  the daemon came up: flip the running flag away,
                //  unless the no-come-up arm is scripted
                if !std::path::Path::new(
                    &format!("{}/no-come-up", root)).exists()
                {
                    let _ = std::fs::remove_file(
                        format!("{}/svc-down", root));
                }
                Ok((0, String::new(), String::new()))
            }
        }
        pub fn bgpd_reload(&self) -> Result<(i32, String, String), String> {
            println!("a.svc_reload bgpd");
            let root = svc_root();
            if std::path::Path::new(&format!("{}/reload-fail", root)).exists() {
                Ok((1, String::new(),
                    "harness-scripted failure".to_string()))
            } else {
                Ok((0, String::new(), String::new()))
            }
        }
        pub fn bgpd_neighbor_reset(
            &self,
            peer: &str,
        ) -> Result<(i32, String, String), String> {
            println!("a.neighbor_reset {}", peer);
            let root = svc_root();
            if std::path::Path::new(&format!("{}/reset-err", root)).exists() {
                Err("stub refused by harness".to_string())
            } else if std::path::Path::new(
                &format!("{}/reset-fail", root)).exists()
            {
                Ok((1, String::new(),
                    "harness-scripted failure".to_string()))
            } else {
                Ok((0, String::new(), String::new()))
            }
        }

        //  wg.rs surface: if_show is fixture-backed (<svc_root>/
        //  ifaces/<name>.txt, missing = "device not found"); the
        //  wg_key/port/peer_* calls RECORD ONLY (wg(8) and ifconfig
        //  are never executed).  Transient tmp handoff paths are
        //  NORMALIZED to their wg-key/wg-psk tag (the timestamp is
        //  nondeterministic).
        fn norm_wg_path(&self, p: &str) -> String {
            let pre = format!("{}/wg-tmp/", svc_root());
            if let Some(base) = p.strip_prefix(&pre) {
                match base.rfind('-') {
                    Some(i) => base[..i].to_string(),
                    None => base.to_string(),
                }
            } else if let Some(slash) = p.rfind('/') {
                //  a wg-key-*/wg-psk-* transient anywhere under the
                //  fixtures (the registry passes its own tmp dir) —
                //  strip the nondeterministic -<ms> suffix
                let base = &p[slash + 1..];
                if base.starts_with("wg-key-")
                    || base.starts_with("wg-psk-")
                {
                    let cut = base.rfind('-').unwrap_or(base.len());
                    return format!("{}/{}", &p[..slash], &base[..cut]);
                }
                p.to_string()
            } else {
                p.to_string()
            }
        }
        pub fn if_show(&self, iface: &str) -> Result<(i32, String, String), String> {
            let p = format!("{}/ifaces/{}.txt", svc_root(), iface);
            if self.hidden(iface).exists() {
                return Ok((1, String::new(),
                    "ifconfig: device not found".to_string()));
            }
            match std::fs::read_to_string(&p) {
                Ok(t) => Ok((0, t, String::new())),
                Err(_) => Ok((1, String::new(),
                    "ifconfig: device not found".to_string())),
            }
        }
        pub fn wg_key(&self, iface: &str, path: &str) -> Result<(i32, String, String), String> {
            println!("a.wg_key {} path={}", iface, self.norm_wg_path(path));
            let root = svc_root();
            if std::path::Path::new(&format!("{}/wg-key-fail", root)).exists() {
                Ok((1, String::new(),
                    "harness-scripted failure".to_string()))
            } else {
                Ok((0, String::new(), String::new()))
            }
        }
        pub fn wg_port(&self, iface: &str, port: u16) -> Result<(i32, String, String), String> {
            println!("a.wg_port {} {}", iface, port);
            let root = svc_root();
            if std::path::Path::new(&format!("{}/wg-port-fail", root)).exists() {
                Ok((1, String::new(),
                    "harness-scripted failure".to_string()))
            } else {
                Ok((0, String::new(), String::new()))
            }
        }
        pub fn wg_peer_add(
            &self,
            iface: &str,
            peer: &str,
            psk_path: Option<&str>,
            endpoint: Option<(String, u16)>,
            aips: &[String],
            pka: Option<u32>,
        ) -> Result<(i32, String, String), String> {
            print!("a.wg_peer_add {} {} psk={}", iface, peer,
                match psk_path {
                    Some(p) => self.norm_wg_path(p),
                    None => "-".to_string(),
                });
            print!(" ep={}",
                match &endpoint {
                    Some((h, p)) => format!("{}:{}", h, p),
                    None => "-".to_string(),
                });
            print!(" aips={}",
                if aips.is_empty() {
                    "-".to_string()
                } else {
                    aips.join(",")
                });
            println!(" pka={}",
                match pka {
                    Some(n) => n.to_string(),
                    None => "-".to_string(),
                });
            let root = svc_root();
            if std::path::Path::new(&format!("{}/peer-add-fail", root)).exists() {
                Ok((1, String::new(),
                    "harness-scripted failure".to_string()))
            } else {
                Ok((0, String::new(), String::new()))
            }
        }
        pub fn wg_peer_del(&self, iface: &str, peer: &str) -> Result<(i32, String, String), String> {
            println!("a.wg_peer_del {} {}", iface, peer);
            let root = svc_root();
            if std::path::Path::new(&format!("{}/peer-del-err", root)).exists() {
                Err("stub refused by harness".to_string())
            } else if std::path::Path::new(
                &format!("{}/peer-del-fail", root)).exists()
            {
                Ok((1, String::new(),
                    "harness-scripted failure".to_string()))
            } else {
                Ok((0, String::new(), String::new()))
            }
        }
        pub fn wg_peer_descr(
            &self,
            iface: &str,
            peer: &str,
            descr: &str,
        ) -> Result<(i32, String, String), String> {
            println!("a.wg_peer_descr {} {} {}", iface, peer, descr);
            let root = svc_root();
            if std::path::Path::new(
                &format!("{}/peer-descr-fail", root)).exists()
            {
                Ok((1, String::new(),
                    "harness-scripted failure".to_string()))
            } else {
                Ok((0, String::new(), String::new()))
            }
        }

    //  resolver.rs surface (fixture-backed, both sides identical)
    pub fn resolv_show(&self) -> Result<Option<String>, String> {
        let p = format!("{}/live-resolv.conf", resolver_root());
        Ok(Some(sys::read_file_or_default(std::path::Path::new(&p))))
    }

    pub fn dhcpleased_running(&self) -> Result<bool, String> {
        let p = format!("{}/dhcpleased-down", resolver_root());
        Ok(!std::path::Path::new(&p).exists())
    }

    pub fn resolv_deploy(
        &self,
        path: &str,
    ) -> Result<(i32, String, String), String> {
        //  RECORDING ONLY — never touches /etc/resolv.conf
        println!("a.deploy {}", path);
        if path.contains("stub-fail.") {
            Ok((1, String::new(),
                "harness-scripted failure".to_string()))
        } else {
            Ok((0, String::new(), String::new()))
        }
    }

    //  iface.rs surface (W4.5.9): if_show is fixture-backed as
    //  before, plus a VISIBILITY FLAG — "<root>/ifaces/<name>.HIDDEN"
    //  makes an existing fixture read as "device not found" so the
    //  create-when-missing flow has a distinct first-read arm; the
    //  RECORDING if_create DELETES the flag (the fixture becomes
    //  visible — the exact side-effect shape both sides implement).
    //  The mutators RECORD ONLY (ifconfig is never executed); each
    //  has a scripted-failure flag file "<root>/if-<op>-fail".
    //  The Ada side's harness callbacks behave identically.
    fn hidden(&self, iface: &str) -> std::path::PathBuf {
        std::path::PathBuf::from(format!(
            "{}/ifaces/{}.HIDDEN", svc_root(), iface))
    }
    fn fail_flag(&self, op: &str) -> std::path::PathBuf {
        std::path::PathBuf::from(format!(
            "{}/if-{}-fail", svc_root(), op))
    }
    fn fail(&self, op: &str) -> Option<String> {
        if self.fail_flag(op).exists() {
            Some("harness-scripted failure".to_string())
        } else {
            None
        }
    }
    fn run_rc(&self, op: &str) -> Result<(i32, String, String), String> {
        match self.fail(op) {
            Some(e) => Ok((1, String::new(), e)),
            None => Ok((0, String::new(), String::new())),
        }
    }
    pub fn if_create(&self, iface: &str) -> Result<(i32, String, String), String> {
        println!("a.if_create {}", iface);
        let _ = std::fs::remove_file(self.hidden(iface));
        self.run_rc("create")
    }
    pub fn if_destroy(&self, iface: &str) -> Result<(i32, String, String), String> {
        println!("a.if_destroy {}", iface);
        self.run_rc("destroy")
    }
    pub fn if_up(&self, iface: &str) -> Result<(i32, String, String), String> {
        println!("a.if_up {}", iface);
        self.run_rc("up")
    }
    pub fn if_down(&self, iface: &str) -> Result<(i32, String, String), String> {
        println!("a.if_down {}", iface);
        self.run_rc("down")
    }
    pub fn if_alias(
        &self,
        iface: &str,
        addr: &str,
        prefix: u8,
    ) -> Result<(i32, String, String), String> {
        println!("a.if_alias {} {} {}", iface, addr, prefix);
        self.run_rc("alias")
    }
    pub fn if_del_addr(
        &self,
        iface: &str,
        addr: &str,
    ) -> Result<(i32, String, String), String> {
        println!("a.if_del_addr {} {}", iface, addr);
        self.run_rc("deladdr")
    }
    pub fn if_mtu(&self, iface: &str, mtu: u32) -> Result<(i32, String, String), String> {
        println!("a.if_mtu {} {}", iface, mtu);
        self.run_rc("mtu")
    }
    pub fn if_desc(
        &self,
        iface: &str,
        desc: &str,
    ) -> Result<(i32, String, String), String> {
        println!("a.if_desc {} {}", iface, desc);
        self.run_rc("desc")
    }
    pub fn if_autoconf(
        &self,
        iface: &str,
        on: bool,
    ) -> Result<(i32, String, String), String> {
        println!("a.if_autoconf {} {}", iface, if on { 1 } else { 0 });
        self.run_rc("autoconf")
    }
    pub fn if_wlan_apply(
        &self,
        iface: &str,
        path: &str,
    ) -> Result<(i32, String, String), String> {
        //  the path is per-side fixture state — print it
        //  ROOT-RELATIVE (the Ada harness strips its root the
        //  same way; the transcripts must not carry roots)
        let root = svc_root();
        let rel = match path.strip_prefix(&root) {
            Some(r) => r.to_string(),
            None => path.to_string(),
        };
        println!("a.wlan_apply {} {}", iface, rel);
        self.run_rc("wlanapply")
        }

        //  pf.rs surface (W4.5.10): pf_validate / pf_load RECORD
        //  with ROOT-RELATIVE paths (per-side fixture state must
        //  not reach the transcripts); pf_rules / pf_info are
        //  fixture-backed (<root>/pf-rules.txt, <root>/pf-info.txt;
        //  missing pf-rules.txt = the empty ruleset, missing
        //  pf-info.txt = "Status: Disabled").  The Ada side's
        //  harness callbacks behave identically.
        fn rel_path(&self, p: &str) -> String {
        match p.strip_prefix(&svc_root()) {
            Some(r) => r.to_string(),
            None => p.to_string(),
        }
        }
        pub fn pf_validate(&self, path: &str) -> Result<(i32, String, String), String> {
        println!("a.pf_validate {}", self.rel_path(path));
        if std::path::Path::new(
            &format!("{}/pf-validate-fail", svc_root())).exists()
        {
            Ok((1, String::new(),
                "harness-scripted rejection".to_string()))
        } else {
            Ok((0, String::new(), String::new()))
        }
        }
        pub fn pf_load(&self, path: &str) -> Result<(i32, String, String), String> {
        println!("a.pf_load {}", self.rel_path(path));
        if std::path::Path::new(
            &format!("{}/pf-load-fail", svc_root())).exists()
        {
            return Ok((1, String::new(),
                "harness-scripted failure".to_string()));
        }
        //  kernel-load simulation: extract the marker rules
        let text = std::fs::read_to_string(path)
            .unwrap_or_default();
        let mut acc = String::new();
        let mut first = true;
        for line in text.split('\n') {
            if line.contains("omnid_m_") {
                if !first {
                    acc.push('\n');
                }
                acc.push_str(line);
                first = false;
            }
        }
        let _ = std::fs::write(
            format!("{}/pf-rules.txt", svc_root()), acc);
        Ok((0, String::new(), String::new()))
        }
        pub fn pf_rules(&self) -> Result<(i32, String, String), String> {
        if std::path::Path::new(
            &format!("{}/pf-rules-fail", svc_root())).exists()
        {
            return Ok((1, String::new(),
                "harness-scripted failure".to_string()));
        }
        let p = format!("{}/pf-rules.txt", svc_root());
        Ok((0, std::fs::read_to_string(&p).unwrap_or_default(),
            String::new()))
        }
        pub fn pf_info(&self) -> Result<(i32, String, String), String> {
        if std::path::Path::new(
            &format!("{}/pf-info-fail", svc_root())).exists()
        {
            return Ok((1, String::new(),
                "harness-scripted failure".to_string()));
        }
        let p = format!("{}/pf-info.txt", svc_root());
        Ok((0, std::fs::read_to_string(&p).unwrap_or_default(),
            String::new()))
        }
        }

