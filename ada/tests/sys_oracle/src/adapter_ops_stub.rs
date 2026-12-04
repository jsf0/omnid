//  adapter_ops_stub.rs — the RECORDING stub of crate::ops for the
//  W4.5 adapter differentials.  The real src/ops.rs is the live
//  RPC channel to the privileged parent (W4.6 wiring); the
//  adapters are mounted VERBATIM against this stub, which:
//    * implements READ-ONLY surface via the VERBATIM sys.rs
//      (sysctl_show = sys::sysctl_get — exactly what the live
//      ops.rs does), plus a scripted refusal prefix for the
//      RPC-error arms;
//    * RECORDS the mutating surface (never executes) with a
//      scripted failure prefix.
//  The Ada side's harness callbacks behave identically.

use crate::sys;

pub struct StubOps;

pub fn get() -> &'static StubOps {
    static S: StubOps = StubOps;
    &S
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
}
