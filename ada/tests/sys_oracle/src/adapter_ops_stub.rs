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
