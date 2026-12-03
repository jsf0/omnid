// peer_ref.rs — reference oracle for the W1(a) WireGuard peer
// composite slice (per-peer TOML semantics in Omnid.Model).
//
// The functions below are VERBATIM copies: valid_wg_key/b64_val/
// b64_decode from omnid src/crypto.rs @ 305-354; parse_ipv4 @ 601,
// parse_endpoint @ 612, valid_hostname @ 636, valid_secret_name
// @ 928, valid_secret_path @ 945-region, AddrPrefix/parse_addr_prefix
// @ 201/588 from src/model.rs — do not modify; re-copy when the
// sources change.  peer_ok() is the per-peer block EXTRACTED from
// Config::check (model.rs @ 1345-1400); the section-level context
// (duplicate keys, self-peer, the matching [interfaces.<name>])
// is deliberately OUT of this slice.
//
// Protocol (byte-compatible with the omnid_core wgpeer mode):
//   wgpeer <key> <aips|-> <ep|-> <psk|-> <pskfile|-> <ka|-> <desc|->
//   -> "OK" | "REJECT"  ("-" marks an absent optional field; aips
//   comma-separated, "-" = the empty list).
//
// DECISION BOUNDARY ONLY.  Divergences vs the typed SPARK layer
// are asserted by the harness, not matched here: (1) L1 strict
// grammar (the v1.x u8/u32 str::parse accepts "+5"/"05" aips and
// ports the proved core rejects), (2) the 32-entry allowed_ips
// model bound (the Rust Vec is unbounded — the core rejects).

#[derive(Debug, Clone, PartialEq)]
pub struct AddrPrefix {
    pub addr: String,
    pub prefix: u8,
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

pub fn parse_endpoint(s: &str) -> Option<(String, u16)> {
    let (host, port) = s.rsplit_once(':')?;
    if parse_ipv4(host).is_none() && !valid_hostname(host) {
        return None;
    }
    let p: u32 = port.parse().ok()?;
    if p == 0 || p > 65535 {
        return None;
    }
    Some((host.to_string(), p as u16))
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

pub const SECRETS_DIR: &str = "/var/omnid/secrets";

pub fn valid_secret_name(s: &str) -> Result<(), String> {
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
    valid_secret_name(rest)
}

fn b64_val(c: u8) -> Option<u32> {
    match c {
        b'A'..=b'Z' => Some((c - b'A') as u32),
        b'a'..=b'z' => Some((c - b'a') as u32 + 26),
        b'0'..=b'9' => Some((c - b'0') as u32 + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

pub fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() % 4 != 0 {
        return None;
    }
    let pads = bytes.iter().rev().take_while(|&&c| c == b'=').count();
    if pads > 2 {
        return None;
    }
    if bytes[..bytes.len() - pads].iter().any(|&c| c == b'=') {
        return None; // pad only at the end
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.chunks(4) {
        let v0 = b64_val(chunk[0])?;
        let v1 = b64_val(chunk[1])?;
        let v2 = if chunk[2] == b'=' { 0 } else { b64_val(chunk[2])? };
        let v3 = if chunk[3] == b'=' { 0 } else { b64_val(chunk[3])? };
        let n = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
        out.push((n >> 16) as u8);
        if chunk[2] != b'=' {
            out.push((n >> 8) as u8);
        }
        if chunk[3] != b'=' {
            out.push(n as u8);
        }
    }
    Some(out)
}

pub fn valid_wg_key(s: &str) -> bool {
    if s.len() != 44 || !s.ends_with('=') {
        return false;
    }
    matches!(b64_decode(s), Some(v) if v.len() == 32)
}

// The per-peer block from Config::check, model.rs @ 1345-1400
// (EXTRACTED verbatim in order; only the error returns became
// `false` — the decision, not the message, is the contract):
// public key form, at-least-one allowed_ip, every aip a prefix
// with plen <= 32, the endpoint grammar, the PSK exactly-one-of
// forms, keepalive 1-3600, the description rules.
fn peer_ok(
    public_key: &str,
    allowed_ips: &[&str],
    endpoint: Option<&str>,
    preshared_key: Option<&str>,
    preshared_key_file: Option<&str>,
    persistent_keepalive: Option<u32>,
    description: Option<&str>,
) -> bool {
    if !valid_wg_key(public_key) {
        return false;
    }
    if allowed_ips.is_empty() {
        return false;
    }
    for aip in allowed_ips {
        match parse_addr_prefix(aip) {
            Some(ap) if ap.prefix <= 32 => {}
            _ => return false,
        }
    }
    if let Some(ep) = endpoint {
        if parse_endpoint(ep).is_none() {
            return false;
        }
    }
    match (preshared_key, preshared_key_file) {
        (Some(psk), None) => {
            if !valid_wg_key(psk) {
                return false;
            }
        }
        (None, Some(f)) => {
            if valid_secret_path(f).is_err() {
                return false;
            }
        }
        (None, None) => {}
        _ => {
            return false;
        }
    }
    if let Some(pka) = persistent_keepalive {
        if pka == 0 || pka > 3600 {
            return false;
        }
    }
    if let Some(d) = description {
        if d.is_empty() || d.len() > 128 || d.starts_with('-')
            || !d.chars().all(|c| c.is_ascii_graphic() || c == ' ')
        {
            return false;
        }
    }
    true
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 {
        println!("usage: peer_ref wgpeer <key> <aips|-> <ep|-> <psk|-> <pskfile|-> <ka|-> <desc|->");
        std::process::exit(2);
    }
    let a = |i: usize| -> String { args.get(i).cloned().unwrap_or_else(|| "-".into()) };
    let key = a(2);
    let aps_arg = a(3);
    let ep_arg = a(4);
    let psk_arg = a(5);
    let pf_arg = a(6);
    let ka_arg = a(7);
    let desc_arg = a(8);

    let aps: Vec<&str> = if aps_arg == "-" {
        Vec::new()
    } else {
        aps_arg.split(',').collect()
    };
    // > 32 aips: the ORACLE mirrors the unbounded Rust Vec — it has
    // no bound; the typed core's 32-entry bound is a recorded
    // divergence asserted by the harness.
    let ep = if ep_arg == "-" { None } else { Some(ep_arg.as_str()) };
    let psk = if psk_arg == "-" { None } else { Some(psk_arg.as_str()) };
    let pf = if pf_arg == "-" { None } else { Some(pf_arg.as_str()) };
    let ka: Option<u32> = if ka_arg == "-" {
        None
    } else {
        match ka_arg.parse() {
            Ok(v) => Some(v),
            Err(_) => {
                println!("REJECT");
                return;
            }
        }
    };
    let desc = if desc_arg == "-" { None } else { Some(desc_arg.as_str()) };

    println!(
        "{}",
        if peer_ok(&key, &aps, ep, psk, pf, ka, desc) {
            "OK"
        } else {
            "REJECT"
        }
    );
}
