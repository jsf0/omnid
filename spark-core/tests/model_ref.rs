// model_ref.rs — reference oracle for the SPARK Omnid.Model port
// (W1(a) model-types slice, liberty L2).
//
// The three parse functions below are VERBATIM copies from omnid
// src/model.rs @ v1.0.4 (bd1694b): parse_ipv4 (line 580),
// parse_addr_prefix (567) — do not modify; re-copy when model.rs
// changes.
//
// The CANONICAL rendering uses std::net::Ipv4Addr (the ecosystem's
// canonical dotted-quad): shortest decimal, no leading zeros —
// the same grammar liberty L1 enforces on input.  Ada's Image must
// match it byte-for-byte; the harness also checks the fixed-point
// property (normalize(image(v)) == image(v)).
//
// Modes (byte-compatible with the omnid_core CLI):
//   imgip  <u32>          -> "OK <canonical dotted quad>"
//   normip <s>            -> "OK <canonical>" | "REJECT"
//   imgpfx <u32> <plen>   -> "OK <canonical key>"
//   normpfx <s>           -> "OK <canonical key>" | "REJECT"
//                           (the v1.x AddrPrefix keeps the ORIGINAL
//                           addr text — re-parse it with the verbatim
//                           parser to get the value, like net_ref.rs)

use std::net::Ipv4Addr;

struct AddrPrefix {
    addr: String,
    prefix: u8,
}

pub fn parse_addr_prefix(s: &str) -> Option<AddrPrefix> {
    let (addr, plen) = s.split_once('/')?;
    parse_ipv4(addr)?;
    let prefix: u8 = plen.parse().ok()?;
    if prefix > 32 {
        return None;
    }
    Some(AddrPrefix {
        addr: addr.to_string(),
        prefix,
    })
}

pub fn parse_ipv4(s: &str) -> Option<u32> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut v: u32 = 0;
    for p in parts {
        let n: u32 = p.parse().ok()?;
        if n > 255 || (p.len() > 1 && p.starts_with('0')) {
            return None;
        }
        v = (v << 8) | n;
    }
    Some(v)
}

fn self_check() {
    // Ipv4Addr::from(u32) is big-endian ("network") order, matching
    // the Ada fold v = (v << 8) | n.  Fail loudly if not.
    if Ipv4Addr::from(0x01020304u32).to_string() != "1.2.3.4" {
        panic!("Ipv4Addr::from(u32) byte-order mismatch");
    }
}

fn main() {
    self_check();
    let mode = std::env::args().nth(1).unwrap_or_default();
    let a2 = std::env::args().nth(2);
    match mode.as_str() {
        "imgip" => {
            let v: u32 = a2.expect("arg").parse().expect("u32");
            println!("OK {}", Ipv4Addr::from(v));
        }
        "normip" => {
            let s = a2.expect("arg");
            match parse_ipv4(&s) {
                Some(v) => println!("OK {}", Ipv4Addr::from(v)),
                None => println!("REJECT"),
            }
        }
        "imgpfx" => {
            let v: u32 = a2.expect("arg").parse().expect("u32");
            let p: u8 = std::env::args().nth(3).expect("arg").parse().expect("plen");
            println!("OK {}/{}", Ipv4Addr::from(v), p);
        }
        "normpfx" => {
            let s = a2.expect("arg");
            match parse_addr_prefix(&s) {
                Some(ap) => {
                    // the value comes from the verbatim parser; the
                    // v1.x struct kept only the original text
                    let v = parse_ipv4(&ap.addr).expect("addr re-parse");
                    println!("OK {}/{}", Ipv4Addr::from(v), ap.prefix);
                }
                None => println!("REJECT"),
            }
        }
        _ => {
            eprintln!("unknown mode {}", mode);
            std::process::exit(2);
        }
    }
}
