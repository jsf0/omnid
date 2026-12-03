// subnet_ref.rs — reference oracle for the SPARK Omnid.Model
// [dhcpd.subnets] composite slice (TOML-semantics workstream).
//
// The three parse functions below are VERBATIM copies from omnid
// src/model.rs @ v1.2.0: parse_addr_prefix, parse_ipv4,
// ip_in_prefix.  `subnet_ok` is the Config::check subnet block
// (model.rs @ 1593-1631) extracted verbatim into a function (the
// decisions and their order are unchanged; only the Err strings
// become false).  Do not modify; re-copy when model.rs changes.
//
// Deliberate divergences asserted by the harness (never matched):
//   * STRICT prefix keys (plan SS1.5 L1): v1.x accepted
//     "+1.2.3.4/8" and "/024" keys — v2.0 rejects.
//   * Max_Sub_Dns = 8: the typed model rejects a 9th dns entry
//     (the Rust Vec is unbounded).
//
// Mode (byte-compatible with the omnid_core CLI):
//   vsubnet <key> <sn|-> <router|-> <rangecount> <lo|-> <hi|->
//          <dnscount> [dns...]
//   -> "OK" | "REJECT"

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

/// Does `addr` fall inside `net/plen`?
pub fn ip_in_prefix(addr: u32, net: u32, plen: u8) -> bool {
    if plen == 0 {
        return true;
    }
    let mask: u32 = if plen >= 32 { u32::MAX } else { u32::MAX << (32 - plen) };
    addr & mask == net & mask
}

/// The Config::check [dhcpd.subnets] block, extracted (model.rs @
/// 1593-1631): the key parses, an optional shared_network name, an
/// optional router INSIDE the subnet, per-subnet dns entries, and
/// the range — absent or exactly two inside-and-ordered addresses.
/// Divergence note: the 9th dns entry is ACCEPTED here (unbounded
/// Vec) and rejected by the typed model — asserted in the corpus.
fn subnet_ok(prefix: &str, sn: Option<&str>, router: Option<&str>, range: &[&str], dns: &[&str]) -> bool {
    let ap = match parse_addr_prefix(prefix) {
        Some(a) => a,
        None => return false,
    };
    let net = parse_ipv4(&ap.addr).unwrap_or(0);
    // v0.8.0: shared-network membership name.
    if let Some(sn) = sn {
        if sn.is_empty()
            || sn.len() > 24
            || !sn.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
            || sn.starts_with('-')
            || sn.ends_with('-')
        {
            return false;
        }
    }
    if let Some(r) = router {
        match parse_ipv4(r) {
            Some(ip) if ip_in_prefix(ip, net, ap.prefix) => {}
            _ => return false,
        }
    }
    for ns in dns {
        if parse_ipv4(ns).is_none() {
            return false;
        }
    }
    if !range.is_empty() {
        if range.len() != 2 {
            return false;
        }
        let (lo, hi) = (parse_ipv4(&range[0]), parse_ipv4(&range[1]));
        match (lo, hi) {
            (Some(a), Some(b)) if a <= b && ip_in_prefix(a, net, ap.prefix) && ip_in_prefix(b, net, ap.prefix) => {}
            _ => return false,
        }
    }
    true
}

/// The harness count convention (mirrors the Ada Parse_Count):
/// digits only, capped at 99; empty or non-digit -> 1.
fn parse_count(a: &str) -> usize {
    if a.is_empty() {
        return 1;
    }
    let mut x: usize = 0;
    for c in a.chars() {
        if !c.is_ascii_digit() {
            return 1;
        }
        x = x * 10 + (c as usize - '0' as usize);
        if x > 99 {
            break;
        }
    }
    x
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mode = args.first().map(|s| s.as_str()).unwrap_or("");
    match mode {
        "vsubnet" => {
            // argv: key sn router rangecount lo hi dnscount [dns...]
            let key = args.get(1).map(|s| s.as_str()).unwrap_or("");
            let sn = args.get(2).map(|s| s.as_str()).unwrap_or("-");
            let router = args.get(3).map(|s| s.as_str()).unwrap_or("-");
            let rc = parse_count(args.get(4).map(|s| s.as_str()).unwrap_or(""));
            let lo = args.get(5).map(|s| s.as_str()).unwrap_or("-");
            let hi = args.get(6).map(|s| s.as_str()).unwrap_or("-");
            let dc = parse_count(args.get(7).map(|s| s.as_str()).unwrap_or(""));
            let dns: Vec<&str> = args.iter().skip(8).map(|s| s.as_str()).collect();

            // the range vec mirrors Range_Count: 0 = absent, the
            // pair when 2, else the wrong-count reject shape
            let range: Vec<&str> = if rc == 0 {
                Vec::new()
            } else if rc == 2 {
                vec![lo, hi]
            } else {
                vec!["x"; rc.min(3)] // 1 or 3+: wrong count, rejected
            };

            let ok = subnet_ok(key,
                if sn == "-" { None } else { Some(sn) },
                if router == "-" { None } else { Some(router) },
                &range, &dns);
            let ok = ok && dns.len() == dc; // count consistency (harness)
            // NOTE: the typed model's Max_Sub_Dns = 8 bound is a
            // RECORDED DIVERGENCE: the harness asserts it with
            // check_diverge, so this oracle deliberately accepts
            // a 9th entry.
            println!("{}", if ok { "OK" } else { "REJECT" });
        }
        _ => {
            eprintln!("unknown mode {}", mode);
            std::process::exit(2);
        }
    }
}
