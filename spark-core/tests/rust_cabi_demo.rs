// rust_cabi_demo.rs — Rust main calling the PROVED SPARK core through
// the C ABI (the exact interop direction of the final omnid hybrid:
// unproven Rust shell, proved SPARK core). No adainit call needed —
// the library's auto-init constructor handles Ada elaboration.
//
// Modes:
//   redact <in> <out>   — run one file through omnid_redact (byte-exact)
//   rbidx <len> <n>     — one omnid_rollback_index probe: "OK <idx>" / "REJECT"
//   vmac <s>            — "OK <normalized lowercase>" | "REJECT"
//   vhost <s>           — "OK" | "REJECT"
//   vendpoint <s>       — "OK <port>" | "REJECT"
//   vmd5 <s>            — "OK" | "REJECT"
//   vsecname <s>        — "OK" | "REJECT"
//   vsecpath <s>        — "OK" | "REJECT"
//   vwg <s>             — "OK" | "REJECT"
//   vpftab <s>          — "OK" | "REJECT"
//   vpnet <s>           — "OK" | "REJECT"
//
// The valid-* modes are byte-compatible with tests/valid_ref.rs (the
// verbatim Rust oracle) and the omnid_core CLI, so run_valid.sh can
// drive THIS binary through the same corpus (BIN=... sh tests/run_valid.sh)
// — proving the C ABI passes bytes and decisions in both directions.

use std::fs;

extern "C" {
    fn adainit();
    fn adafinal();
    fn omnid_redact(
        in_buf: *const u8, in_len: usize,
        out_buf: *mut u8, out_cap: usize, out_len: *mut usize,
    ) -> i32;
    fn omnid_rollback_index(len: u64, n: u64, target: *mut u64) -> i32;
    fn omnid_valid_mac(
        in_buf: *const u8, in_len: usize, out_buf: *mut u8, out_cap: usize,
    ) -> i32;
    fn omnid_valid_hostname(in_buf: *const u8, in_len: usize) -> i32;
    fn omnid_parse_endpoint(
        in_buf: *const u8, in_len: usize, colon: *mut u64, port: *mut u64,
    ) -> i32;
    fn omnid_valid_md5_password(in_buf: *const u8, in_len: usize) -> i32;
    fn omnid_valid_secret_name(in_buf: *const u8, in_len: usize) -> i32;
    fn omnid_valid_secret_path(in_buf: *const u8, in_len: usize) -> i32;
    fn omnid_valid_wg_iface_name(in_buf: *const u8, in_len: usize) -> i32;
    fn omnid_valid_pf_table_entry(in_buf: *const u8, in_len: usize) -> i32;
    fn omnid_valid_pf_net(in_buf: *const u8, in_len: usize) -> i32;
}

fn redact_file(in_path: &str, out_path: &str) -> i32 {
    let data = fs::read(in_path).expect("read input");
    let cap = if data.len() == 0 { 1 } else { 15 * data.len() + 16 };
    let mut out = vec![0u8; cap];
    let mut out_len: usize = 0;
    let rc = unsafe {
        omnid_redact(data.as_ptr(), data.len(), out.as_mut_ptr(), cap, &mut out_len)
    };
    if rc == 0 {
        fs::write(out_path, &out[..out_len]).expect("write output");
    }
    rc
}

fn rbidx(len: u64, n: u64) {
    let mut target: u64 = 0;
    let rc = unsafe { omnid_rollback_index(len, n, &mut target) };
    if rc == 0 {
        println!("OK {}", target);
    } else {
        println!("REJECT");
    }
}

/// Decision through the tri-state ABI. A -1 ("outside the proved
/// domain") is an ABI-level anomaly for these direct probes — the
/// corpus never exceeds Max_Input — so it prints REJECT like the
/// daemon's fail-closed path would treat a fall-through. (The daemon
/// itself falls back to its retained Rust reference on -1.)
fn decide(rc: i32) -> bool {
    rc == 1
}

fn valid_modes(mode: &str, s: &str) {
    let bytes = s.as_bytes();
    match mode {
        "vmac" => {
            let mut out = [0u8; 17];
            let rc = unsafe {
                omnid_valid_mac(bytes.as_ptr(), bytes.len(), out.as_mut_ptr(), out.len())
            };
            if rc == 1 {
                println!("OK {}", String::from_utf8_lossy(&out));
            } else {
                println!("REJECT");
            }
        }
        "vendpoint" => {
            let mut colon: u64 = 0;
            let mut port: u64 = 0;
            let rc = unsafe {
                omnid_parse_endpoint(
                    bytes.as_ptr(), bytes.len(), &mut colon, &mut port,
                )
            };
            if rc == 1 {
                println!("OK {}", port);
            } else {
                println!("REJECT");
            }
        }
        _ => {
            let rc = unsafe {
                match mode {
                    "vhost" => omnid_valid_hostname(bytes.as_ptr(), bytes.len()),
                    "vmd5" => omnid_valid_md5_password(bytes.as_ptr(), bytes.len()),
                    "vsecname" => omnid_valid_secret_name(bytes.as_ptr(), bytes.len()),
                    "vsecpath" => omnid_valid_secret_path(bytes.as_ptr(), bytes.len()),
                    "vwg" => omnid_valid_wg_iface_name(bytes.as_ptr(), bytes.len()),
                    "vpftab" => omnid_valid_pf_table_entry(bytes.as_ptr(), bytes.len()),
                    "vpnet" => omnid_valid_pf_net(bytes.as_ptr(), bytes.len()),
                    _ => unreachable!(),
                }
            };
            println!("{}", if decide(rc) { "OK" } else { "REJECT" });
        }
    }
}

fn main() {
    //  Ada elaboration (secondary stack, exception tables): the binder
    //  unit from gnatbind -n provides adainit/adafinal; a foreign main
    //  must run elaboration explicitly.
    unsafe { adainit(); }
    let args: Vec<String> = std::env::args().collect();
    let code = run(args);
    unsafe { adafinal(); }
    std::process::exit(code);
}

fn run(args: Vec<String>) -> i32 {
    match args[1].as_str() {
        "redact" => redact_file(&args[2], &args[3]),
        "rbidx" => {
            rbidx(args[2].parse().unwrap(), args[3].parse().unwrap());
            0
        }
        "vmac" | "vhost" | "vendpoint" | "vmd5" | "vsecname" | "vsecpath"
        | "vwg" | "vpftab" | "vpnet" => {
            // A missing arg3 means the empty string (argv truncation
            // cannot represent it portably otherwise).
            let s = args.get(2).map(|x| x.as_str()).unwrap_or("");
            valid_modes(&args[1], s);
            0
        }
        _ => {
            eprintln!(
                "usage: redact <in> <out> | rbidx <len> <n> | \
                 vmac|vhost|vendpoint|vmd5|vsecname|vsecpath|vwg|vpftab|vpnet <s>"
            );
            2
        }
    }
}
