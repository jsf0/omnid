// bgpd_ref.rs — reference oracle for the SPARK Omnid.Model
// [bgpd] slice (TOML-semantics workstream).
//
// Verbatim copies from omnid src/model.rs: BgpdNeighbor (struct),
// parse_addr_prefix, parse_ipv4, parse_ipv6 (the std Ipv6Addr
// parser), valid_ip46, raw_line_lexeme, bgpd_raw_line_check,
// valid_secret_path (cross-checked against the subnet_ref and
// valid_ref copies).  `bgpd_ok` is the Config::check [bgpd] block
// EXTRACTED verbatim (model.rs @ 1410-1497): decisions and order
// unchanged; only the `return Err(...)` lines become `return
// false`.  Do not modify; re-copy when model.rs changes.
//
// SLICE SCOPE: this slice drives the header (router_id, local_as),
// networks and the raw policy surface (defines/rules); the
// neighbors vec is always EMPTY here — the IPv6 + neighbors slice
// that follows reuses this oracle with neighbor inputs (the
// neighbors loop is verbatim and typechecks against the real
// BgpdNeighbor).
//
// Recorded divergences asserted by the harness (never matched):
//   * STRICT grammar (plan SS1.5 L1): v1.x parse_ipv4 /
//     parse_addr_prefix accepted '+1.2.3.4', '+10.0.0.0/8',
//     '10.0.0.0/024' — the v2.0 core rejects.
//   * Bounds: Max_Bgpd_Networks = 64 / Max_Bgpd_Defines = 32 /
//     Max_Bgpd_Rules = 64 (the Rust Vecs are unbounded).
//
// Mode (byte-compatible with the omnid_core CLI):
//   vbgpd <router_id> <local_as> <networks|-> <defcount> [def...]
//         <rulecount> [rule...]
//   -> "OK" | "REJECT"

struct AddrPrefix {
    addr: String,
    prefix: u8,
}

struct BgpdCfg {
    enabled: bool,
    router_id: String,
    local_as: u32,
    fib_update: bool,
    neighbors: Vec<BgpdNeighbor>,
    networks: Vec<String>,
    policy: BgpdPolicy,
}

struct BgpdPolicy {
    defines: Vec<String>,
    rules: Vec<String>,
}

pub struct BgpdNeighbor {
    /// Neighbor address (IPv4 for v0.10).
    pub remote: String,
    pub remote_as: u32,
    pub description: Option<String>,
    /// Optional TCP-MD5 neighbor key, referenced from the secret
    /// store; the file must contain a HEX string (bgpd parses
    /// `tcp md5sig key` as hex — even length, hex digits only).
    pub md5_key_file: Option<String>,
    /// eBGP multihop TTL (omit for directly connected peers).
    pub multihop: Option<u32>,
    /// Source address for the session (needed for multihop or
    /// shared-transfer networks).
    pub local_address: Option<String>,
    /// Act as an RFC 4456 route-reflector for this neighbor
    /// (`route-reflector` clause; the optional cluster ID stays
    /// unmodeled — the BGP ID is used, per bgpd.conf(5)).
    pub route_reflector: bool,
    /// Route-reflector cluster ID (bgpd.conf(5): "An optional cluster
    /// ID can be specified; otherwise the BGP ID will be used").
    /// An IPv4; only meaningful with route_reflector = true.
    pub cluster_id: Option<String>,
    /// TCP-MD5 secret in the PASSWORD form: bgpd.conf(5) accepts
    /// `tcp md5sig password <secret>` alongside the hex `key` form.
    /// The referenced secret file may hold any printable passphrase
    /// (not hex-checked). Exactly one of md5_key_file /
    /// md5_password_file.
    pub md5_password_file: Option<String>,
    /// Raw neighbor-block clauses (v0.11.1) — the long tail of bgpd
    /// neighbor options (max-prefix, announce, holdtime, add-path,
    /// per-neighbor allow/deny filter rules, ...): one clause per
    /// entry, `bgpd -n` gated, same lexeme discipline as
    /// [bgpd.policy]. Clauses owned by the typed fields (remote-as,
    /// descr, local-address, multihop, route-reflector) and any
    /// md5sig secret are rejected at load time.
    pub extra: Vec<String>,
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

pub fn parse_ipv6(s: &str) -> Option<std::net::Ipv6Addr> {
    s.parse().ok()
}

pub fn valid_ip46(s: &str) -> bool {
    parse_ipv4(s).is_some() || parse_ipv6(s).is_some()
}

pub(crate) fn raw_line_lexeme(line: &str, what: &str, secret_word: Option<&str>) -> Result<(), String> {
    if line.is_empty() || line.len() > 512 {
        return Err(format!("{}: must be 1..=512 bytes (got {})", what, line.len()));
    }
    if line.contains('\n') || line.contains('\r') {
        return Err(format!("{}: one statement per entry (no embedded newlines)", what));
    }
    if !line.chars().all(|c| c.is_ascii_graphic() || c == ' ') {
        return Err(format!("{}: printable ASCII only", what));
    }
    if line.starts_with('#') || line.starts_with('-') {
        return Err(format!("{}: no comment or dash-leading lines", what));
    }
    if let Some(w) = secret_word {
        if line.contains(w) {
            return Err(format!(
                "{}: the {:?} keyword is banned in raw lines — secrets travel via the secret store only",
                what, w
            ));
        }
    }
    Ok(())
}

pub fn bgpd_raw_line_check(line: &str, is_rule: bool) -> Result<(), String> {
    // TCP-MD5 secrets can appear in neighbor AND rtr blocks in
    // bgpd.conf; the secret store is the only path.
    raw_line_lexeme(line, "bgpd raw line", Some("md5sig"))?;
    let first = line.split_whitespace().next().unwrap_or("");
    if is_rule {
        // bgpd.conf(5) FILTER: the actions are allow, deny and match.
        if !matches!(first, "allow" | "deny" | "match") {
            return Err(format!(
                "bgpd.policy rules must start with allow|deny|match (bgpd.conf(5) FILTER), got {:?}",
                first
            ));
        }
    } else if matches!(first, "neighbor" | "AS" | "router-id" | "network" | "fib-update") {
        return Err(format!(
            "bgpd.policy defines: {:?} is owned by the typed [bgpd] sections",
            first
        ));
    }
    Ok(())
}

pub fn bgpd_neighbor_extra_check(line: &str) -> Result<(), String> {
    raw_line_lexeme(line, "bgpd raw line", Some("md5sig"))?;
    let first = line.split_whitespace().next().unwrap_or("");
    if matches!(first, "remote-as" | "descr" | "local-address" | "multihop" | "route-reflector") {
        return Err(format!(
            "bgpd.neighbors extra: {:?} is owned by the typed neighbor fields",
            first
        ));
    }
    Ok(())
}

pub const SECRETS_DIR: &str = "/var/omnid/secrets";

fn valid_secret_name_rust(s: &str) -> Result<(), String> {
    if s.is_empty() || s.len() > 48 || s.contains("..") || s.contains('/') {
        return Err(format!("bad secret name {:?}", s));
    }
    let c0 = s.chars().next().unwrap();
    if !c0.is_ascii_alphanumeric() {
        return Err(format!("bad secret name {:?} (must start alphanumeric)", s));
    }
    if !s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')) {
        return Err(format!("bad secret name {:?}", s));
    }
    Ok(())
}

pub fn valid_secret_path(s: &str) -> Result<(), String> {
    let rest = s
        .strip_prefix(SECRETS_DIR)
        .and_then(|r| r.strip_prefix('/'))
        .ok_or_else(|| format!("secret path must be under {} (got {:?})", SECRETS_DIR, s))?;
    valid_secret_name_rust(rest)
}

fn bgpd_ok(
    router_id: &str,
    local_as: u32,
    neighbors: Vec<BgpdNeighbor>,
    networks: Vec<String>,
    defines: Vec<String>,
    rules: Vec<String>,
) -> bool {
    let b = BgpdCfg { enabled: true, router_id: router_id.to_string(), local_as,
                     fib_update: true, neighbors, networks,
                     policy: BgpdPolicy { defines, rules } };
    {
            if parse_ipv4(&b.router_id).is_none() {
                return false;
            }
            if b.local_as == 0 {
                return false;
            }
            let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
            for (i, n) in b.neighbors.iter().enumerate() {
                if !valid_ip46(&n.remote) {
                    return false;
                }
                if n.remote_as == 0 {
                    return false;
                }
                if !seen.insert(n.remote.clone()) {
                    return false;
                }
                if let Some(d) = &n.description {
                    if d.is_empty() || d.len() > 64
                        || !d.chars().all(|c| c.is_ascii_graphic() || c == ' ')
                        || d.contains('"')
                        || d.contains('\\')
                    {
                        return false;
                    }
                }
                // TCP-MD5: exactly one of md5_key_file (hex) /
                // md5_password_file (any passphrase). Both set is a
                // config error; neither is fine.
                match (&n.md5_key_file, &n.md5_password_file) {
                    (Some(k), None) => {
                        if let Err(e) = valid_secret_path(k) {
                            return false;
                        }
                    }
                    (None, Some(p)) => {
                        if let Err(e) = valid_secret_path(p) {
                            return false;
                        }
                    }
                    (None, None) => {}
                    (Some(_), Some(_)) => {
                        return false;
                    }
                }
                if let Some(t) = n.multihop {
                    if t == 0 || t > 255 {
                        return false;
                    }
                }
                if let Some(a) = &n.local_address {
                    if !valid_ip46(a) {
                        return false;
                    }
                }
                if let Some(cid) = &n.cluster_id {
                    if parse_ipv4(cid).is_none() {
                        return false;
                    }
                    if !n.route_reflector {
                        return false;
                    }
                }
                for (j, e) in n.extra.iter().enumerate() {
                    if bgpd_neighbor_extra_check(e).is_err() { return false; };
                }
            }
            for (i, p) in b.networks.iter().enumerate() {
                if parse_addr_prefix(p).is_none() {
                    return false;
                }
            }
            // v0.11 raw policy surface: ownership + secret-path checks
            // at load time (clean errors, audit M9); `bgpd -n` remains
            // the semantic gate at commit time.
            for (i, d) in b.policy.defines.iter().enumerate() {
                if bgpd_raw_line_check(d, false).is_err() { return false; };
            }
            for (i, r) in b.policy.rules.iter().enumerate() {
                if bgpd_raw_line_check(r, true).is_err() { return false; };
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

// One neighbor block (10 '|'-separated fields; empty = unset):
//   remote|remote_as|rr|desc|md5key|md5pass|multihop|localaddr|
//   cluster|extras(comma list)
fn parse_block(blk: &str) -> BgpdNeighbor {
    let f = |n: usize| blk.split('|').nth(n).unwrap_or("");
    let pu = |s: &str| s.parse::<u32>().unwrap_or(0);
    let opt = |s: &str| if s.is_empty() { None } else { Some(pu(s)) };
    let path = |s: &str| {
        if s.is_empty() {
            None
        } else {
            Some(s.to_string())
        }
    };
    let txt = |s: &str| {
        if s.is_empty() {
            None
        } else {
            Some(s.to_string())
        }
    };
    let extras: Vec<String> = {
        let e = f(9);
        if e.is_empty() {
            Vec::new()
        } else {
            e.split(',').map(|x| x.to_string()).collect()
        }
    };
    BgpdNeighbor {
        remote: f(0).to_string(),
        remote_as: pu(f(1)),
        description: txt(f(3)),
        md5_key_file: path(f(4)),
        md5_password_file: path(f(5)),
        multihop: opt(f(6)),
        local_address: path(f(7)),
        route_reflector: f(2) == "1",
        cluster_id: path(f(8)),
        extra: extras,
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mode = args.first().map(|s| s.as_str()).unwrap_or("");
    match mode {
        "vbgpd" => {
            let get = |i: usize| args.get(i).map(|s| s.as_str()).unwrap_or("-");
            let router_id = get(1).to_string();
            let local_as: u32 = get(2).parse().unwrap_or(0);
            let networks = split_list(get(3));
            let nc: usize = get(4).parse().unwrap_or(0);
            let mut neighbors: Vec<BgpdNeighbor> = Vec::new();
            for i in 0..nc {
                neighbors.push(parse_block(args.get(5 + i).map(|s| s.as_str()).unwrap_or("")));
            }
            let dc: usize = args
                .get(5 + nc)
                .map(|s| s.as_str())
                .unwrap_or("")
                .parse()
                .unwrap_or(0);
            let defines: Vec<String> = (0..dc)
                .map(|i| args.get(6 + nc + i).map(|s| s.to_string()).unwrap_or_default())
                .collect();
            let base = 6 + nc + dc;
            let rc: usize = args
                .get(base)
                .map(|s| s.as_str())
                .unwrap_or("")
                .parse()
                .unwrap_or(0);
            let rules: Vec<String> = (0..rc)
                .map(|i| args.get(base + 1 + i).map(|s| s.to_string()).unwrap_or_default())
                .collect();
            println!(
                "{}",
                if bgpd_ok(&router_id, local_as, neighbors, networks,
                           defines, rules) { "OK" } else { "REJECT" }
            );
        }
        "vip6" => {
            let s = args.get(1).map(|s| s.as_str()).unwrap_or("");
            println!("{}", if parse_ipv6(s).is_some() { "OK" } else { "REJECT" });
        }
        "vip46" => {
            let s = args.get(1).map(|s| s.as_str()).unwrap_or("");
            println!("{}", if valid_ip46(s) { "OK" } else { "REJECT" });
        }
        _ => {
            eprintln!("usage: vbgpd <router_id> <local_as> <networks|-> <defcount> [def...] <rulecount> [rule...]");
            eprintln!("       vip6 <s> | vip46 <s>");
            std::process::exit(1);
        }
    }
}
