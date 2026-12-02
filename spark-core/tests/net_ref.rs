// net_ref.rs — reference oracle for the SPARK Omnid.Net port.
// The three functions below are VERBATIM copies from omnid src/model.rs
// @ v1.0.4 (bd1694b): parse_ipv4 (line 580), parse_addr_prefix (567),
// ip_in_prefix (926) — do not modify; re-copy when model.rs changes.
//
// Modes (byte-compatible with the omnid_core CLI):
//   ipv4 <s>          -> "OK <u32>" | "REJECT"
//   addrpfx <s>       -> "OK <addr-u32> <plen>" | "REJECT"
//                        (semantic pair: the Rust AddrPrefix keeps the
//                        ORIGINAL addr text — "+1.2.3.4/8" and
//                        "1.2.3.4/8" both print the same u32; the
//                        harness compares semantics, documented)
//   inpfx <a> <n> <p> -> "IN" | "OUT" | "BADARGS"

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

pub fn ip_in_prefix(addr: u32, net: u32, plen: u8) -> bool {
    if plen == 0 {
        return true;
    }
    let mask: u32 = if plen >= 32 { u32::MAX } else { u32::MAX << (32 - plen) };
    addr & mask == net & mask
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args[1].as_str() {
        "ipv4" => match parse_ipv4(&args[2]) {
            Some(v) => println!("OK {}", v),
            None => println!("REJECT"),
        },
        "addrpfx" => match parse_addr_prefix(&args[2]) {
            Some(p) => println!("OK {} {}", parse_ipv4(&p.addr).unwrap(), p.prefix),
            None => println!("REJECT"),
        },
        "inpfx" => {
            let addr = match parse_ipv4(&args[2]) {
                Some(v) => v,
                None => {
                    println!("BADARGS");
                    return;
                }
            };
            let net = match parse_ipv4(&args[3]) {
                Some(v) => v,
                None => {
                    println!("BADARGS");
                    return;
                }
            };
            let plen: u8 = match args[4].parse() {
                Ok(v) if v <= 32 => v,
                _ => {
                    println!("BADARGS");
                    return;
                }
            };
            if ip_in_prefix(addr, net, plen) {
                println!("IN");
            } else {
                println!("OUT");
            }
        }
        _ => {
            eprintln!("usage: ipv4 <s> | addrpfx <s> | inpfx <a> <n> <p>");
            std::process::exit(2);
        }
    }
}
