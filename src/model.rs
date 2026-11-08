//! The canonical config model. One TOML file is the single source of truth;
//! per-daemon config files are generated artifacts.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Top-level canonical configuration (`/etc/omnid/omnid.conf`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Config {
    #[serde(default)]
    pub management: Management,
    #[serde(default)]
    pub firewall: Firewall,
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
/// prepends `set skip on lo`, the omnid marker table, and management
/// protection; everything here is emitted after those.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct Firewall {
    #[serde(default)]
    pub rules: Vec<String>,
    #[serde(default)]
    pub tables: BTreeMap<String, Vec<String>>,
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
        Ok(())
    }

    /// Canonical normalized form used for diffs (deterministic serialization).
    pub fn normalized(&self) -> String {
        toml::to_string_pretty(self).unwrap_or_else(|_| String::new())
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
        c.check().unwrap();
    }

    #[test]
    fn reject_bad_table_name() {
        let c = Config::parse("[firewall.tables]\nbad-name = [\"10.0.0.1\"]\n").unwrap();
        assert!(c.check().is_err());
    }

    #[test]
    fn normalize_is_deterministic() {
        let a = Config::parse("[firewall]\nrules = [\"block all\"]\n").unwrap();
        let b = Config::parse("[firewall]\n\nrules = [\"block all\"]  # comment\n").unwrap();
        assert_eq!(a.normalized(), b.normalized());
    }
}
