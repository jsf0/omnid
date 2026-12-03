// host_ref.rs — reference oracle for the W1(a) DHCP host-reservation
// composite slice (Omnid.Model Host_Ok / No_Dup_Host_Macs /
// No_Dup_Host_Addrs / In_Some_Subnet / Valid_Host_Name).
//
// The functions below are VERBATIM copies: valid_mac @ 554,
// parse_ipv4 @ 601, parse_addr_prefix @ 588, ip_in_prefix @ 1065
// (model.rs) — do not modify; re-copy when the sources change.
// hosts_ok() is the [dhcpd.hosts] block EXTRACTED verbatim (in
// order) from Config::check (model.rs @ 1608-1660); the subnet
// records themselves (router/range/shared_network) are the NEXT
// slice — only the prefixes are parsed here, exactly as the hosts
// block consumes them.
//
// Protocol (byte-compatible with the omnid_core dhcphosts mode):
//   dhcphosts <subnets|-> <hosts|->
//   -> "OK" | "REJECT"
//   subnets: comma-separated prefixes; hosts: comma-separated
//   name|mac|addr triples.  The ORACLE has no host-count bound
//   (the Rust Vec/BTreeMap is unbounded); the typed model's
//   Max_Hosts = 128 and Max_Subnets = 16 are recorded bounds
//   asserted by the harness, not matched here.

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

pub fn ip_in_prefix(addr: u32, net: u32, plen: u8) -> bool {
    if plen == 0 {
        return true;
    }
    let mask: u32 = if plen >= 32 { u32::MAX } else { u32::MAX << (32 - plen) };
    addr & mask == net & mask
}

// The [dhcpd.hosts] block, Config::check @ 1608-1660 (EXTRACTED
// verbatim in order; error returns became false): the name grammar
// (non-empty, <= 64, alnum + - _ . — NOTE a leading '-' is fine,
// unlike peer descriptions), a valid MAC (mixed case accepted),
// duplicate MACs compared on the NORMALIZED form, duplicate
// addresses, and the address parseable and inside some configured
// subnet.
fn hosts_ok(subnets: &[&str], hosts: &[&str]) -> bool {
    // the subnet prefixes the block consumes (a bad prefix fails
    // the subnets loop earlier in Config::check — same decision)
    let mut nets: Vec<(u32, u8)> = Vec::new();
    for p in subnets {
        match parse_addr_prefix(p) {
            Some(ap) => nets.push((parse_ipv4(&ap.addr).unwrap_or(0), ap.prefix)),
            None => return false,
        }
    }
    let mut seen_macs: Vec<String> = Vec::new();
    let mut seen_addrs: Vec<&str> = Vec::new();
    for h in hosts {
        let f: Vec<&str> = h.split('|').collect();
        if f.len() != 3 {
            return false;
        }
        let (name, host) = (f[0], (f[1], f[2]));
        if name.is_empty()
            || name.len() > 64
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return false;
        }
        let mac = match valid_mac(host.0) {
            Some(m) => m,
            None => return false,
        };
        if seen_macs.contains(&mac) {
            return false;
        }
        seen_macs.push(mac);
        if seen_addrs.contains(&host.1) {
            return false;
        }
        seen_addrs.push(host.1);
        match parse_ipv4(host.1) {
            Some(ip) => {
                let inside = nets.iter().any(|&(net, plen)| ip_in_prefix(ip, net, plen));
                if !inside {
                    return false;
                }
            }
            None => {
                return false;
            }
        }
    }
    true
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 4 {
        println!("usage: host_ref dhcphosts <subnets|-> <hosts|->");
        std::process::exit(2);
    }
    let subnets: Vec<&str> = if args[2] == "-" {
        Vec::new()
    } else {
        args[2].split(',').collect()
    };
    let hosts: Vec<&str> = if args[3] == "-" {
        Vec::new()
    } else {
        args[3].split(',').collect()
    };
    println!("{}", if hosts_ok(&subnets, &hosts) { "OK" } else { "REJECT" });
}
