//! The canonical config model. One TOML file is the single source of
//! truth; per-daemon config files are generated artifacts.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Top-level canonical configuration (`/etc/omnid/omnid.conf`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Config {
    #[serde(default)]
    pub management: Management,
    #[serde(default)]
    pub firewall: Firewall,
    /// Managed interfaces. Only interfaces named here are touched;
    /// everything else on the box is invisible to omnid.
    #[serde(default)]
    pub interfaces: BTreeMap<String, InterfaceCfg>,
    #[serde(default)]
    pub routing: Routing,
}

/// Management-plane protection. When `protect` is true the pf adapter
/// *always* injects a pass rule for these ports/nets ahead of operator
/// rules, so a commit cannot sever SSH by construction.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Management {
    #[serde(default = "yes")]
    pub protect: bool,
    #[serde(default = "default_ports")]
    pub ports: Vec<u16>,
    #[serde(default = "default_nets")]
    pub nets: Vec<String>,
}

fn yes() -> bool {
    true
}

fn default_ports() -> Vec<u16> {
    vec![22]
}

fn default_nets() -> Vec<String> {
    vec!["0.0.0.0/0".to_string(), "::/0".to_string()]
}

impl Default for Management {
    fn default() -> Self {
        Management {
            protect: true,
            ports: default_ports(),
            nets: default_nets(),
        }
    }
}

/// Firewall section: operator pf rules and extra tables. The adapter
/// prepends `set skip on lo`, the omnid marker, and management
/// protection; everything here is emitted after those.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct Firewall {
    #[serde(default)]
    pub rules: Vec<String>,
    #[serde(default)]
    pub tables: BTreeMap<String, Vec<String>>,
}

/// One managed interface. Semantics (managed-subset):
/// - addresses in `ips` are ensured present;
/// - addresses that were managed in the PREVIOUS committed config but
///   are absent now are removed;
/// - addresses present on the box but never managed are left alone
///   (unless `strict = true`, which makes `ips` authoritative).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct InterfaceCfg {
    #[serde(default)]
    pub ips: Vec<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub mtu: Option<u32>,
    /// None = do not touch link state; Some(true/false) = ensure up/down.
    #[serde(default)]
    pub up: Option<bool>,
    #[serde(default)]
    pub strict: bool,
    /// Create the interface if it does not exist (loopbacks, vlans,
    /// gifs). An interface created by omnid is destroyed when it
    /// disappears from the config.
    #[serde(default)]
    pub create: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct Routing {
    /// Static routes, keyed by prefix ("10.99.0.0/24"). Managed-subset:
    /// routes previously in the committed config but absent from the
    /// candidate are deleted; kernel routes never mentioned by omnid
    /// are left alone.
    #[serde(default, rename = "static")]
    pub static_routes: BTreeMap<String, StaticRoute>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct StaticRoute {
    /// Next-hop gateway address (v0.2: gateway routes only).
    #[serde(default)]
    pub gateway: Option<String>,
    /// Interface routes are planned; rejected for now so no unverified
    /// semantics ship.
    #[serde(default)]
    pub interface: Option<String>,
}

/// Parsed "a.b.c.d/N".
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

impl Config {
    pub fn parse(text: &str) -> Result<Config, String> {
        toml::from_str(text).map_err(|e| format!("toml parse: {}", e))
    }

    /// Structural validation the adapter layer depends on.
    pub fn check(&self) -> Result<(), String> {
        for (name, addrs) in &self.firewall.tables {
            if name.is_empty() || name.len() > 63 || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                return Err(format!("invalid table name {:?}", name));
            }
            if addrs.is_empty() {
                return Err(format!("table <{}> has no addresses", name));
            }
        }
        if self.management.protect && self.management.ports.is_empty() {
            return Err("management.protect is true but no ports configured".into());
        }
        for (name, icfg) in &self.interfaces {
            if name.is_empty() || name.len() > 15 || !name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()) {
                return Err(format!("invalid interface name {:?}", name));
            }
            for ip in &icfg.ips {
                if parse_addr_prefix(ip).is_none() {
                    return Err(format!("interfaces.{}: bad address {:?}", name, ip));
                }
            }
        }
        for (prefix, route) in &self.routing.static_routes {
            let ap = parse_addr_prefix(prefix)
                .ok_or_else(|| format!("routing.static: bad prefix {:?}", prefix))?;
            if ap.prefix == 32 {
                return Err(format!("routing.static: host routes (/32) not yet supported: {}", prefix));
            }
            match (&route.gateway, &route.interface) {
                (Some(g), None) => {
                    if parse_ipv4(g).is_none() {
                        return Err(format!("routing.static {}: bad gateway {:?}", prefix, g));
                    }
                }
                _ => {
                    return Err(format!(
                        "routing.static {}: gateway required (interface routes not yet supported in v0.2)",
                        prefix
                    ));
                }
            }
        }
        Ok(())
    }

    /// Canonical normalized form used for diffs (deterministic serialization).
    pub fn normalized(&self) -> String {
        toml::to_string_pretty(self).unwrap_or_else(|_| String::new())
    }

    /// An empty config (used when there is no committed one yet).
    pub fn empty() -> Config {
        Config {
            management: Management::default(),
            firewall: Firewall::default(),
            interfaces: BTreeMap::new(),
            routing: Routing::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_minimal_and_defaults() {
        let c = Config::parse("[firewall]\nrules = [\"pass out keep state\"]\n").unwrap();
        assert!(c.management.protect);
        assert_eq!(c.management.ports, vec![22]);
        assert_eq!(c.firewall.rules, vec!["pass out keep state"]);
        assert!(c.interfaces.is_empty());
        c.check().unwrap();
    }

    #[test]
    fn parse_interfaces_and_routes() {
        let c = Config::parse(
            "[interfaces.lo1]\nips = [\"127.0.1.1/32\"]\ndescription = \"t\"\n\n[routing.static]\n\"10.99.0.0/24\" = { gateway = \"127.0.1.1\" }\n",
        )
        .unwrap();
        assert_eq!(c.interfaces["lo1"].ips, vec!["127.0.1.1/32"]);
        assert_eq!(c.routing.static_routes["10.99.0.0/24"].gateway.as_deref(), Some("127.0.1.1"));
        c.check().unwrap();
    }

    #[test]
    fn reject_bad_table_name() {
        let c = Config::parse("[firewall.tables]\nbad-name = [\"10.0.0.1\"]\n").unwrap();
        assert!(c.check().is_err());
    }

    #[test]
    fn reject_iface_route_and_host_route() {
        let c1 = Config::parse("[routing.static]\n\"10.0.0.0/24\" = { interface = \"lo1\" }\n").unwrap();
        assert!(c1.check().is_err());
        let c2 = Config::parse("[routing.static]\n\"10.0.0.1/32\" = { gateway = \"1.2.3.4\" }\n").unwrap();
        assert!(c2.check().is_err());
        let c3 = Config::parse("[routing.static]\n\"10.0.0.0/24\" = {}\n").unwrap();
        assert!(c3.check().is_err());
    }

    #[test]
    fn addr_prefix_parsing() {
        assert_eq!(parse_addr_prefix("10.1.2.3/24").unwrap().prefix, 24);
        assert!(parse_addr_prefix("10.1.2.3/33").is_none());
        assert!(parse_addr_prefix("10.1.2/24").is_none());
        assert!(parse_addr_prefix("10.1.2.999/24").is_none());
    }

    #[test]
    fn normalize_is_deterministic() {
        let a = Config::parse("[firewall]\nrules = [\"block all\"]\n").unwrap();
        let b = Config::parse("[firewall]\n\nrules = [\"block all\"]  # comment\n").unwrap();
        assert_eq!(a.normalized(), b.normalized());
    }
}
