// valid_ref.rs — reference oracle for the SPARK Omnid.Valid port
// (W1(b), the model.rs validation remainder).
//
// The functions below are VERBATIM copies from omnid src/model.rs
// @ v1.0.4 (bd1694b): valid_mac (554), parse_ipv4 (580),
// parse_endpoint (612), valid_hostname (636), valid_md5_password
// (803), valid_secret_name (832), valid_secret_path (850),
// valid_wg_iface_name (935), valid_pf_table_entry (949),
// valid_pf_net (965) — do not modify; re-copy when model.rs
// changes.
//
// DECISION BOUNDARY ONLY: Result validators print OK/REJECT (the
// error text is the shell's business — the core proves the
// decision).  Deliberate L1 divergences (plan SS1.5) are asserted
// by the harness, not matched: v2.0 rejects '+port'/'0port' forms
// and '+host' quads that v1.x accepted.
//
// Modes (byte-compatible with the omnid_core CLI):
//   vmac <s>      -> "OK <normalized lowercase>" | "REJECT"
//   vhost <s>     -> "OK" | "REJECT"
//   vendpoint <s> -> "OK <port>" | "REJECT"
//   vmd5 <s>      -> "OK" | "REJECT"
//   vsecname <s>  -> "OK" | "REJECT"
//   vsecpath <s>  -> "OK" | "REJECT"
//   vwg <s>       -> "OK" | "REJECT"
//   vpftab <s>    -> "OK" | "REJECT"
//   vpnet <s>     -> "OK" | "REJECT"

pub fn valid_mac(s: &str) -> Option<String> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    for p in &parts {
        if p.len() != 2 || !p.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
    }
    Some(parts.join(":").to_ascii_lowercase())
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

/// "a.b.c.d:port" or "hostname:port" (WireGuard peer endpoint form,
/// v0.8.0: the host may be an IPv4 address or a resolvable hostname —
/// wg(8) resolves it via getaddrinfo at apply time under the parent's
/// pledge/unveil set; the kernel stores the resolved address).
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

/// RFC 1123-ish hostname: alnum-start/end labels (max 63) separated by
/// dots, letters/digits/hyphen inside, 1..=253 bytes total. Single
/// labels are allowed (resolver search domains apply). Used for wg
/// peer endpoint hosts and unbound DoT TLS server names — both flow
/// into exec'd argv (no shell), so the charset also bounds argv.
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

/// Validate md5 password CONTENT (pure, unit-testable — the same
/// split as valid_md5_content): printable graphic ASCII, no
/// quotes/backslashes (emitted inside a quoted bgpd.conf string),
/// 1..=80 bytes (the RFC 2385 key bound).
pub fn valid_md5_password(v: &str) -> Result<(), String> {
    if v.is_empty() || v.len() > 80 {
        return Err("md5 password must be 1..=80 bytes".to_string());
    }
    if !v.chars().all(|c| c.is_ascii_graphic() && c != '"' && c != '\\') {
        return Err(
            "md5 password must be printable ASCII without quotes or backslashes".to_string(),
        );
    }
    Ok(())
}

/// The managed secret store (v0.9.0): 0600 files under this
/// directory, owned by the child. Config references them by path;
/// the key material never enters the config blob, the transaction
/// history, or any CLI output. Created by install.sh / Store::ensure.
pub const SECRETS_DIR: &str = "/var/omnid/secrets";

/// Validate a secret FILE NAME (the part after the directory): used
/// by the `omnid secret set/ls/rm` ops. Alphanumeric start, then
/// alnum . _ -, 1..=48 bytes, no slash, no dot-dot.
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

/// Validate a secret REFERENCE as used in config: strictly
/// SECRETS_DIR + "/" + valid name. Check-time validation is by PATH
/// only — existence and content are enforced at apply/verify time
/// (fail-closed), so config validation stays I/O-free.
pub fn valid_secret_path(s: &str) -> Result<(), String> {
    let rest = s
        .strip_prefix(SECRETS_DIR)
        .and_then(|r| r.strip_prefix('/'))
        .ok_or_else(|| format!("secret path must be under {} (got {:?})", SECRETS_DIR, s))?;
    valid_secret_name(rest)
}

/// WireGuard clone naming: "wg" + digits (wg0, wg1, ...).
pub fn valid_wg_iface_name(s: &str) -> bool {
    let digits = match s.strip_prefix("wg") {
        Some(d) => d,
        None => return false,
    };
    !digits.is_empty() && digits.len() <= 13 && digits.chars().all(|c| c.is_ascii_digit())
}

/// Audit M7: one pf table ADDRESS entry. pf accepts IPv4/IPv6
/// addresses, prefixes and resolvable hostnames — all expressible in
/// [0-9a-zA-Z.:/_-]. Anything else (whitespace, braces, quotes,
/// newlines) could escape the `table <x> const { ... }` wrapper in the
/// generated artifact, so it is rejected by construction; pfctl -n
/// remains the semantic gate.
pub fn valid_pf_table_entry(s: &str) -> Result<(), String> {
    if s.is_empty() || s.len() > 255 {
        return Err(format!("bad pf table address {:?}", s));
    }
    if !s
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '/' | '-' | '_'))
    {
        return Err(format!("bad pf table address {:?}", s));
    }
    Ok(())
}

/// Audit M7: one [management].nets entry (IPv4/IPv6 prefix). Same
/// charset discipline — these are interpolated into the injected
/// management-protection rule, which must never be escapable.
pub fn valid_pf_net(s: &str) -> Result<(), String> {
    if s.is_empty() || s.len() > 64 {
        return Err(format!("bad management net {:?}", s));
    }
    if !s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '/')) {
        return Err(format!("bad management net {:?}", s));
    }
    Ok(())
}

fn main() {
    let mode = std::env::args().nth(1).unwrap_or_default();
    let s = std::env::args().nth(2).unwrap_or_default();
    match mode.as_str() {
        "vmac" => match valid_mac(&s) {
            Some(m) => println!("OK {}", m),
            None => println!("REJECT"),
        },
        "vhost" => println!("{}", if valid_hostname(&s) { "OK" } else { "REJECT" }),
        "vendpoint" => match parse_endpoint(&s) {
            Some((_, p)) => println!("OK {}", p),
            None => println!("REJECT"),
        },
        "vmd5" => println!("{}", if valid_md5_password(&s).is_ok() { "OK" } else { "REJECT" }),
        "vsecname" => println!(
            "{}",
            if valid_secret_name(&s).is_ok() { "OK" } else { "REJECT" }
        ),
        "vsecpath" => println!(
            "{}",
            if valid_secret_path(&s).is_ok() { "OK" } else { "REJECT" }
        ),
        "vwg" => println!("{}", if valid_wg_iface_name(&s) { "OK" } else { "REJECT" }),
        "vpftab" => println!(
            "{}",
            if valid_pf_table_entry(&s).is_ok() { "OK" } else { "REJECT" }
        ),
        "vpnet" => println!("{}", if valid_pf_net(&s).is_ok() { "OK" } else { "REJECT" }),
        _ => {
            eprintln!("unknown mode {}", mode);
            std::process::exit(2);
        }
    }
}
