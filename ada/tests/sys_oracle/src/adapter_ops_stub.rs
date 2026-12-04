//  adapter_ops_stub.rs — the RECORDING stub of crate::ops for the
//  W4.5 adapter differentials.  The real src/ops.rs is the live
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
    pub fn dhcpd_start(
        &self, listen: &[String]) -> Result<(i32, String, String), String> {
        self.svc_start("dhcpd", Some(listen))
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
}
