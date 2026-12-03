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

// ---------------------------------------------------------------------------
// X25519 + base64-encode + derivation (VERBATIM from omnid src/crypto.rs:
// Fe/M51/A24/fe_* @ 22-222, x25519 @ 225, x25519_public_key @ 270,
// B64/b64_encode @ 280-309, wg_public_from_private @ 358) — the daemon's
// real derivation, so the oracle's self-peer check is the real code.
// ---------------------------------------------------------------------------

use std::convert::TryInto;

type Fe = [u64; 5]; // little-endian limbs, radix 2^51

const M51: u64 = (1u64 << 51) - 1;

/// 2p expressed in limbs (used by fe_sub to stay positive):
/// (2^52-38) + (2^52-2) * (2^51 + 2^102 + 2^153 + 2^204) = 2^256 - 38.
const TWO_P: Fe = [
    (1u64 << 52) - 38,
    (1u64 << 52) - 2,
    (1u64 << 52) - 2,
    (1u64 << 52) - 2,
    (1u64 << 52) - 2,
];

/// a24 = (486662 - 2) / 4.
const A24: Fe = [121665, 0, 0, 0, 0];

fn fe_one() -> Fe {
    [1, 0, 0, 0, 0]
}

fn fe_from_bytes(s: &[u8; 32]) -> Fe {
    let mut w = [0u64; 4];
    for i in 0..4 {
        let mut v = 0u64;
        for j in 0..8 {
            v |= (s[i * 8 + j] as u64) << (8 * j);
        }
        w[i] = v;
    }
    [
        w[0] & M51,
        (w[0] >> 51 | w[1] << 13) & M51,
        (w[1] >> 38 | w[2] << 26) & M51,
        (w[2] >> 25 | w[3] << 39) & M51,
        (w[3] >> 12) & M51, // bit 255 masked (RFC 7748 decode rule)
    ]
}

fn fe_add(a: &Fe, b: &Fe) -> Fe {
    // Limbs stay < 2^53; fe_mul and the u128 fold tolerate that bound.
    [
        a[0] + b[0],
        a[1] + b[1],
        a[2] + b[2],
        a[3] + b[3],
        a[4] + b[4],
    ]
}

fn fe_sub(a: &Fe, b: &Fe) -> Fe {
    [
        a[0] + TWO_P[0] - b[0],
        a[1] + TWO_P[1] - b[1],
        a[2] + TWO_P[2] - b[2],
        a[3] + TWO_P[3] - b[3],
        a[4] + TWO_P[4] - b[4],
    ]
}

fn fe_mul(a: &Fe, b: &Fe) -> Fe {
    // Full 5x5 schoolbook product in u128, then fold indices >= 5 by
    // 2^255 = 19 (mod p) and carry in u128 space so nothing can wrap.
    let mut t = [0u128; 9];
    for i in 0..5 {
        for j in 0..5 {
            t[i + j] += (a[i] as u128) * (b[j] as u128);
        }
    }
    let mut r: [u128; 5] = [t[0], t[1], t[2], t[3], t[4]];
    r[0] += 19 * t[5];
    r[1] += 19 * t[6];
    r[2] += 19 * t[7];
    r[3] += 19 * t[8];

    let mut out = [0u64; 5];
    let mut c: u128 = 0;
    for i in 0..5 {
        let v = r[i] + c;
        out[i] = (v & (M51 as u128)) as u64;
        c = v >> 51;
    }
    // c is tiny (bounded by the u128 arithmetic above); fold it back
    // in u128 space and run one last small carry chain. Limbs end
    // < 2^51 + eps, which every later consumer tolerates.
    let mut v0 = out[0] as u128 + c * 19;
    out[0] = (v0 & (M51 as u128)) as u64;
    v0 >>= 51;
    let mut vi = out[1] as u128 + v0;
    out[1] = (vi & (M51 as u128)) as u64;
    vi >>= 51;
    let mut v2 = out[2] as u128 + vi;
    out[2] = (v2 & (M51 as u128)) as u64;
    v2 >>= 51;
    let mut v3 = out[3] as u128 + v2;
    out[3] = (v3 & (M51 as u128)) as u64;
    v3 >>= 51;
    let v4 = out[4] as u128 + v3;
    out[4] = (v4 & (M51 as u128)) as u64;
    let extra = (v4 >> 51) as u64; // <= a few; may set the 2^255 bit
    if extra > 0 {
        // 2^255 == 19 (mod p): fold instead of dropping.
        out[0] = out[0].wrapping_add(extra.wrapping_mul(19));
        let mut carry = out[0] >> 51;
        out[0] &= M51;
        for i in 1..5 {
            let nv = out[i] + carry;
            out[i] = nv & M51;
            carry = nv >> 51;
        }
        // carry out of limb 4 is at most 1 -> fold once more.
        if carry > 0 {
            out[0] = out[0].wrapping_add(carry.wrapping_mul(19));
            let c2 = out[0] >> 51;
            out[0] &= M51;
            out[1] += c2;
        }
    }
    out
}

fn fe_invert(z: &Fe) -> Fe {
    // z^(p-2), p = 2^255 - 19, p-2 = 0x7fff...eb (bit 254 down to 0).
    let mut result = fe_one();
    for t in (0..255).rev() {
        result = fe_mul(&result, &result);
        // bit t of p-2: top byte 0x7f, middle 0xff, low byte 0xeb
        let byte = if t >= 248 {
            0x7f
        } else if t < 8 {
            0xeb
        } else {
            0xff
        };
        if (byte >> (t % 8)) & 1 == 1 {
            result = fe_mul(&result, z);
        }
    }
    result
}

fn fe_to_bytes(f: &Fe) -> [u8; 32] {
    let mut t = *f;
    // Full carry so limbs 0..3 are < 2^51 (limb 4 may be a hair over).
    let mut carry = t[0] >> 51;
    t[0] &= M51;
    for i in 1..5 {
        let v = t[i] + carry;
        t[i] = v & M51;
        carry = v >> 51;
    }
    // t[4] can still hold the 2^255 bit: fold it (2^255 == 19).
    if carry > 0 {
        t[0] = t[0].wrapping_add(19 * carry);
        let c = t[0] >> 51;
        t[0] &= M51;
        t[1] += c;
    }
    // Conditional subtract p (ref10 pack trick): q == 1 iff t >= p.
    let mut q = (t[0] + 19) >> 51;
    q = (t[1] + q) >> 51;
    q = (t[2] + q) >> 51;
    q = (t[3] + q) >> 51;
    q = (t[4] + q) >> 51;
    t[0] += 19 * q;
    let mut c = t[0] >> 51;
    t[0] &= M51;
    for i in 1..5 {
        let v = t[i] + c;
        t[i] = v & M51;
        c = v >> 51;
    }
    t[4] &= M51; // the dropped bit is 2^255, already folded via q

    // Assemble 256 bits, then split into bytes little-endian.
    let w = [
        t[0] | t[1] << 51,
        t[1] >> 13 | t[2] << 38,
        t[2] >> 26 | t[3] << 25,
        t[3] >> 39 | t[4] << 12,
    ];
    let mut out = [0u8; 32];
    for i in 0..4 {
        for j in 0..8 {
            out[i * 8 + j] = (w[i] >> (8 * j)) as u8;
        }
    }
    out
}

fn cswap(a: &mut Fe, b: &mut Fe, swap: u64) {
    // Branchless-ish conditional swap (values are not secret in this
    // threat model — the daemon is not keying a handshake on the hot
    // path — but constant-shape code is free here).
    let mask = 0u64.wrapping_sub(swap & 1); // 0 or !0
    for i in 0..5 {
        let d = (a[i] ^ b[i]) & mask;
        a[i] ^= d;
        b[i] ^= d;
    }
}

/// RFC 7748 X25519: scalar * u, both as 32-byte little-endian strings.
pub fn x25519(scalar: &[u8; 32], u: &[u8; 32]) -> [u8; 32] {
    let mut k = *scalar;
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
    let mut ub = *u;
    ub[31] &= 127;
    let x1 = fe_from_bytes(&ub);
    let mut x2 = fe_one();
    let mut z2: Fe = [0, 0, 0, 0, 0];
    let mut x3 = x1;
    let mut z3 = fe_one();
    let mut swap: u64 = 0;
    for t in (0..255).rev() {
        let kt = ((k[t / 8] >> (t % 8)) & 1) as u64;
        swap ^= kt;
        cswap(&mut x2, &mut x3, swap);
        cswap(&mut z2, &mut z3, swap);
        swap = kt;

        let a = fe_add(&x2, &z2);
        let aa = fe_mul(&a, &a);
        let b = fe_sub(&x2, &z2);
        let bb = fe_mul(&b, &b);
        let e = fe_sub(&aa, &bb);
        let c = fe_add(&x3, &z3);
        let d = fe_sub(&x3, &z3);
        let da = fe_mul(&d, &a);
        let cb = fe_mul(&c, &b);
        let dacb_add = fe_add(&da, &cb);
        x3 = fe_mul(&dacb_add, &dacb_add);
        let dacb_sub = fe_sub(&da, &cb);
        let sq = fe_mul(&dacb_sub, &dacb_sub);
        z3 = fe_mul(&x1, &sq);
        x2 = fe_mul(&aa, &bb);
        let t2 = fe_add(&aa, &fe_mul(&e, &A24));
        z2 = fe_mul(&e, &t2);
    }
    cswap(&mut x2, &mut x3, swap);
    cswap(&mut z2, &mut z3, swap);
    let zi = fe_invert(&z2);
    fe_to_bytes(&fe_mul(&x2, &zi))
}

/// WireGuard public key = X25519(private, base point u=9).
pub fn x25519_public_key(private: &[u8; 32]) -> [u8; 32] {
    let mut base = [0u8; 32];
    base[0] = 9;
    x25519(private, &base)
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn b64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(B64[(n >> 6) as usize & 63] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64[n as usize & 63] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Derive the WireGuard public key (b64) from a private key (b64).
/// Returns None if the private key is malformed.
pub fn wg_public_from_private(private_b64: &str) -> Option<String> {
    let raw = b64_decode(private_b64)?;
    let arr: [u8; 32] = raw.try_into().ok()?;
    Some(b64_encode(&x25519_public_key(&arr)))
}

/// WireGuard clone naming: "wg" + digits (wg0, wg1, ...).
pub fn valid_wg_iface_name(s: &str) -> bool {
    let digits = match s.strip_prefix("wg") {
        Some(d) => d,
        None => return false,
    };
    !digits.is_empty() && digits.len() <= 13 && digits.chars().all(|c| c.is_ascii_digit())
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
        println!("usage: peer_ref <wgpeer|wgsect|derive> ...");
        std::process::exit(2);
    }
    match args[1].as_str() {
        "derive" => {
            // derive <priv-b64> -> the WireGuard public key (the
            // daemon's own derivation, verbatim)
            match wg_public_from_private(&args[2]) {
                Some(p) => println!("{}", p),
                None => println!("BAD"),
            }
        }
        "wgpeer" => wgpeer(&args),
        "wgsect" => wgsect(&args),
        _ => {
            println!("usage: peer_ref <wgpeer|wgsect|derive> ...");
            std::process::exit(2);
        }
    }
}

fn wgpeer(args: &[String]) {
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

// wgsect <name> <ifaces|-> <priv|-> <privfile|-> <lp|-> <peerkeys|->
// -> "OK" | "REJECT" — the SECTION-level block extracted verbatim
// (in order) from Config::check (model.rs @ 1290-1370): the wgN
// name grammar, the [interfaces.<name>] presence (the harness does
// the contains_key against the list, as the daemon does against
// its map — the lookup is shell state, the decision is the
// contract), the private_key/private_key_file exactly-one-of with
// form checks, the self-peer rejection via the REAL X25519
// derivation, listen_port 1-65535, and the peer-key properties:
// every key a valid wg key, no duplicates.
fn wgsect(args: &[String]) {
    let a = |i: usize| -> String { args.get(i).cloned().unwrap_or_else(|| "-".into()) };
    let name = a(2);
    let ifaces_arg = a(3);
    let priv_arg = a(4);
    let privfile_arg = a(5);
    let lp_arg = a(6);
    // protocol slot 7 is ownpub — the ADA side receives the derived
    // public key as an input (the SPARK core cannot derive X25519);
    // the ORACLE derives it itself from priv below (the daemon's
    // real code path) and IGNORES the passed slot
    let keys_arg = a(8);

    let ifaces: Vec<&str> = if ifaces_arg == "-" {
        Vec::new()
    } else {
        ifaces_arg.split(',').collect()
    };
    let peers: Vec<&str> = if keys_arg == "-" {
        Vec::new()
    } else {
        keys_arg.split(',').collect()
    };

    // model.rs @ 1290: valid_wg_iface_name(name)
    if !valid_wg_iface_name(&name) {
        println!("REJECT");
        return;
    }
    // model.rs @ 1293: interfaces.contains_key(name) — the map
    // lookup against the harness list
    if !ifaces.contains(&name.as_str()) {
        println!("REJECT");
        return;
    }
    // model.rs @ 1302-1323: exactly one of private_key /
    // private_key_file, each in its valid form
    let priv_some = if priv_arg == "-" { None } else { Some(priv_arg.as_str()) };
    let privfile_some = if privfile_arg == "-" { None } else { Some(privfile_arg.as_str()) };
    match (priv_some, privfile_some) {
        (Some(k), None) => {
            if !valid_wg_key(k) {
                println!("REJECT");
                return;
            }
        }
        (None, Some(f)) => {
            if valid_secret_path(f).is_err() {
                println!("REJECT");
                return;
            }
        }
        _ => {
            println!("REJECT");
            return;
        }
    }
    // model.rs @ 1325-1343: self-peer — derive the interface's own
    // public key with the real X25519 and reject any peer equal to it
    if let Some(k) = priv_some {
        if let Some(own_pub) = wg_public_from_private(k) {
            for p in &peers {
                if *p == own_pub {
                    println!("REJECT");
                    return;
                }
            }
        }
    }
    // model.rs @ 1344-1347: listen_port 1-65535
    if lp_arg != "-" {
        match lp_arg.parse::<u32>() {
            Ok(p) if p != 0 && p <= 65535 => {}
            _ => {
                println!("REJECT");
                return;
            }
        }
    }
    // model.rs @ 1350-1357: every peer key a valid wg key, no
    // duplicates (the seen-vec check, verbatim)
    let mut seen: Vec<&str> = Vec::new();
    for p in &peers {
        if !valid_wg_key(p) {
            println!("REJECT");
            return;
        }
        if seen.contains(p) {
            println!("REJECT");
            return;
        }
        seen.push(p);
    }
    println!("OK");
}
