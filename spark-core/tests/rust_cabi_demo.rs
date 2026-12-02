// rust_cabi_demo.rs — Rust main calling the PROVED SPARK core through
// the C ABI (the exact interop direction of the final omnid hybrid:
// unproven Rust shell, proved SPARK core). No adainit call needed —
// the library's auto-init constructor handles Ada elaboration.
//
// Modes:
//   redact <in> <out>   — run one file through omnid_redact (byte-exact)
//   rbidx <len> <n>     — one omnid_rollback_index probe: "OK <idx>" / "REJECT"

use std::fs;

extern "C" {
    fn adainit();
    fn adafinal();
    fn omnid_redact(
        in_buf: *const u8, in_len: usize,
        out_buf: *mut u8, out_cap: usize, out_len: *mut usize,
    ) -> i32;
    fn omnid_rollback_index(len: u64, n: u64, target: *mut u64) -> i32;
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
        _ => {
            eprintln!("usage: redact <in> <out> | rbidx <len> <n>");
            2
        }
    }
}
