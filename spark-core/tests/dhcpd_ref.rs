// dhcpd_ref.rs — reference oracle for the SPARK Omnid.Model
// [dhcpd] header composite slice (TOML-semantics workstream).
//
// parse_ipv4 below is a VERBATIM copy from omnid src/model.rs @ 601
// (diff-checked against the subnet_ref copy).  `dhcpd_header_ok`
// is the Config::check [dhcpd] header block EXTRACTED verbatim
// (model.rs @ 1562-1592): the decisions and their order are
// unchanged; only the `return Err(...)` lines become `return false`.
// Do not modify; re-copy when model.rs changes.
//
// Deliberate divergences asserted by the harness (never matched):
//   * STRICT IPv4 grammar (plan SS1.5 L1): v1.x parse_ipv4 accepts
//     "+1.2.3.4" in dns entries — the v2.0 core rejects.
//   * Max_Dhcpd_Listen = 16 / Max_Dhcpd_Dns = 8: the typed model
//     rejects the 17th listen interface / 9th dns entry (the Rust
//     Vecs are unbounded).
//
// Protocol limits (documented, mirrored in the Ada harness):
//   * lease args are decimal u64 or '-' (junk parses as absent in
//     both harnesses — TOML integers only in the real config);
//   * a domain/list slot exactly equal to '-' is the ABSENCE
//     marker (a literal "-" domain cannot be expressed).
//
// Mode (byte-compatible with the omnid_core CLI):
//   vdhcpd <enabled 1|0> <listen|-> <domain|-> <dns|->
//          <deflease|-> <maxlease|-> <subnets|->
//   -> "OK" | "REJECT"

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

fn dhcpd_header_ok(d: &DhcpdHdr) -> bool {
            if d.enabled {
                if d.listen.is_empty() {
                    return false;
                }
                if d.subnets.is_empty() {
                    return false;
                }
            }
            for ifn in &d.listen {
                if ifn.is_empty() || ifn.len() > 15 || !ifn.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()) {
                    return false;
                }
            }
            if let Some(dom) = &d.domain {
                if dom.is_empty() || dom.len() > 128
                    || !dom.chars().all(|c| c.is_ascii_graphic() && c != '"' && c != '\\' && c != '\'' && !c.is_ascii_whitespace())
                {
                    return false;
                }
            }
            for ns in &d.dns {
                if parse_ipv4(ns).is_none() {
                    return false;
                }
            }
            if let (Some(a), Some(b)) = (d.default_lease_time, d.max_lease_time) {
                if a < 10 || b < 10 || a > b {
                    return false;
                }
            }
    true
}

struct DhcpdHdr {
    enabled: bool,
    listen: Vec<String>,
    domain: Option<String>,
    dns: Vec<String>,
    default_lease_time: Option<u64>,
    max_lease_time: Option<u64>,
    subnets: Vec<String>,
}

fn parse_opt_u64(s: &str) -> Option<u64> {
    if s == "-" {
        return None;
    }
    s.parse::<u64>().ok()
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
        "vdhcpd" => {
            let get = |i: usize| args.get(i).map(|s| s.as_str()).unwrap_or("-");
            let d = DhcpdHdr {
                enabled: get(1) == "1",
                listen: split_list(get(2)),
                domain: (get(3) != "-").then(|| get(3).to_string()),
                dns: split_list(get(4)),
                default_lease_time: parse_opt_u64(get(5)),
                max_lease_time: parse_opt_u64(get(6)),
                subnets: split_list(get(7)),
            };
            println!("{}", if dhcpd_header_ok(&d) { "OK" } else { "REJECT" });
        }
        _ => {
            eprintln!("usage: vdhcpd <1|0> <listen|-> <domain|-> <dns|-> <def|-> <max|-> <subnets|->");
            std::process::exit(1);
        }
    }
}
