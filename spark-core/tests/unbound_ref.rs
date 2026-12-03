// unbound_ref.rs — reference oracle for the SPARK Omnid.Model
// [unbound] composite slice (TOML-semantics workstream).
//
// parse_addr_prefix, parse_ipv4 and valid_hostname below are
// VERBATIM copies from omnid src/model.rs (cross-checked against
// the subnet_ref/valid_ref copies of the same functions).
// `unbound_ok` is the Config::check [unbound] block EXTRACTED
// verbatim (model.rs @ 1680-1742): the decisions and their order
// are unchanged; only the nine `return Err(...)` lines become
// `return false`.  The `zones` Vec is kept verbatim — it is
// rendering bookkeeping (local-zone emission), never a reject.
// Do not modify; re-copy when model.rs changes.
//
// Recorded divergences asserted by the harness (never matched):
//   * STRICT grammar (plan SS1.5 L1): v1.x parse_addr_prefix /
//     parse_ipv4 accepted '+1.2.3.4/8', '/024', '+1.2.3.4' —
//     the v2.0 core rejects.
//   * Bounds: Max_Ub_Listen = 16 / Max_Ub_Access = 16 /
//     Max_Ub_Fw = 8 / Max_Ub_Records = 128 (the Rust Vecs and
//     the BTreeMap are unbounded).
//
// Protocol notes (documented limits, mirrored in the Ada
// harness): record NAME duplicates are UNREPRESENTABLE in the
// source (TOML map keys) — the harness pre-rejects them like
// oversize cells.
//
// Mode (byte-compatible with the omnid_core CLI):
//   vunbound <enabled 1|0> <tlsup 1|0> <listen|-> <access|->
//           <fwcount> [fw...] <reccount> [name|addr ...]
//   -> "OK" | "REJECT"
//
// Deliberate L1 divergences are asserted against goldens by the
// driver (run_unbound.sh), never matched here.

struct AddrPrefix {
    addr: String,
    prefix: u8,
}

struct Unbound<'a> {
    enabled: bool,
    tls_upstream: bool,
    listen: &'a [String],
    access: &'a [String],
    forwarders: &'a [String],
    records: &'a [(&'a str, &'a str)],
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

pub fn valid_hostname(s: &str) -> bool {
    if s.is_empty() || s.len() > 253 {
        return false;
    }
    for label in s.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        let first = label.chars().next().unwrap();
        let last = label.chars().last().unwrap();
        if !first.is_ascii_alphanumeric() || !last.is_ascii_alphanumeric() {
            return false;
        }
        if !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return false;
        }
    }
    true
}

fn unbound_ok(
    enabled: bool,
    tls_upstream: bool,
    listen: &[String],
    access: &[String],
    forwarders: &[String],
    records: &[(&str, &str)],
) -> bool {
    let d = Unbound { enabled, tls_upstream, listen, access, forwarders, records };
    {
            if d.enabled {
                if d.forwarders.is_empty() {
                    return false;
                }
            }
            for ifn in d.listen {
                if ifn.is_empty() || ifn.len() > 15 || !ifn.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()) {
                    return false;
                }
                if ifn == "lo" {
                    return false;
                }
            }
            for net in d.access {
                if parse_addr_prefix(net).is_none() {
                    return false;
                }
            }
            for fw in d.forwarders {
                // "ip" or "ip#tls-name" (DoT)
                let (ip, tls) = match fw.split_once('#') {
                    Some((i, t)) => (i, Some(t)),
                    None => (fw.as_str(), None),
                };
                if parse_ipv4(ip).is_none() {
                    return false;
                }
                if let Some(t) = tls {
                    if !valid_hostname(t) {
                        return false;
                    }
                } else if d.tls_upstream {
                    return false;
                }
            }
            let mut zones: Vec<String> = Vec::new();
            for (name, addr) in d.records.iter().map(|(a, b)| (*a, *b)) {
                let ok = !name.is_empty()
                    && name.len() <= 255
                    && !name.starts_with('.')
                    && !name.ends_with('.')
                    && name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.'))
                    && !name.contains("..")
                    && name.split('.').count() >= 2;
                if !ok {
                    return false;
                }
                if parse_ipv4(addr).is_none() {
                    return false;
                }
                // zone = last two labels
                let labels: Vec<&str> = name.split('.').collect();
                let zone = labels[labels.len() - 2..].join(".");
                if !zones.contains(&zone) {
                    zones.push(zone);
                }
            }
        }
    true
}

fn split_list(s: &str) -> Vec<String> {
    if s == "-" {
        return Vec::new();
    }
    s.split(',').map(|p| p.to_string()).collect()
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mode = args.first().map(|s| s.as_str()).unwrap_or("");
    match mode {
        "vunbound" => {
            let get = |i: usize| args.get(i).map(|s| s.as_str()).unwrap_or("-");
            let enabled = get(1) == "1";
            let tls_upstream = get(2) == "1";
            let listen = split_list(get(3));
            let access = split_list(get(4));
            let fwc: usize = get(5).parse().unwrap_or(0);
            let forwarders: Vec<String> =
                (0..fwc).map(|i| get(6 + i).to_string()).collect();
            let base = 6 + fwc;
            let rc: usize = get(base).parse().unwrap_or(0);
            let mut records: Vec<(&str, &str)> = Vec::new();
            for i in 0..rc {
                let pair = get(base + 1 + 2 * i);
                let addr = get(base + 2 + 2 * i);
                records.push((pair, addr));
            }
            println!(
                "{}",
                if unbound_ok(enabled, tls_upstream, &listen, &access,
                              &forwarders, &records) { "OK" } else { "REJECT" }
            );
        }
        _ => {
            eprintln!("usage: vunbound <1|0> <1|0> <listen|-> <access|-> <fwcount> [fw...] <reccount> [name|addr ...]");
            std::process::exit(1);
        }
    }
}
