//! Static route adapter — declarative diff-apply over route(8).
//!
//! Verification form: `route -n get -net <prefix>` (exit 1 + "not in
//! table" when absent; gateway/interface lines when present). Host-form
//! `route get <addr>` falls through to the default route and is never
//! used here.

use super::ROUTE;
use crate::model::Config;
use crate::sys;
use serde_json::{json, Value};

fn get_args(prefix: &str) -> Vec<String> {
    vec!["-n".into(), "get".into(), "-net".into(), prefix.into()]
}

fn add_args(prefix: &str, gateway: &str) -> Vec<String> {
    vec!["-n".into(), "add".into(), "-net".into(), prefix.into(), gateway.into()]
}

fn delete_args(prefix: &str) -> Vec<String> {
    vec!["-n".into(), "delete".into(), "-net".into(), prefix.into()]
}

fn run_route(args: &[String]) -> (i32, String, String) {
    let refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    match sys::run(ROUTE, &refs) {
        Ok(t) => t,
        Err(e) => (-1, String::new(), e),
    }
}

/// Ok(None) = no route, Ok(Some((gateway, interface))) = present.
pub fn get(prefix: &str) -> Result<Option<(String, String)>, String> {
    let (code, out, err) = run_route(&get_args(prefix));
    if code != 0 {
        if code < 0 {
            // Helper died to a signal: classic pledge violation in the
            // child (routing socket needs the "route" promise).
            return Err(format!("route get {}: helper killed by signal (check pledge)", prefix));
        }
        // NOTE: route(8) prints "not in table" on STDOUT (stderr is
        // empty) — check both.
        if out.contains("not in table") || err.contains("not in table") {
            return Ok(None);
        }
        return Err(format!("route get {}: {}", prefix, err.trim()));
    }
    let mut gateway = String::new();
    let mut interface = String::new();
    for line in out.lines() {
        let t = line.trim();
        if let Some(g) = t.strip_prefix("gateway: ") {
            gateway = g.trim().to_string();
        } else if let Some(i) = t.strip_prefix("interface: ") {
            interface = i.trim().to_string();
        }
    }
    Ok(Some((gateway, interface)))
}

/// Deterministic one-line form for hashing.
pub fn get_line(prefix: &str) -> Result<String, String> {
    Ok(match get(prefix)? {
        Some((g, i)) => format!("{}:{}", g, i),
        None => "absent".to_string(),
    })
}

pub fn union_prefixes<'a>(cfg: &'a Config, old: &'a Config) -> Vec<&'a str> {
    let mut ps: Vec<&str> = cfg.routing.static_routes.keys().map(|s| s.as_str()).collect();
    for p in old.routing.static_routes.keys() {
        if !ps.contains(&p.as_str()) {
            ps.push(p.as_str());
        }
    }
    ps.sort();
    ps
}
/// Model-level checks already ran; nothing extra to probe pre-flight.
pub fn validate(_cfg: &Config) -> Result<(), String> {
    Ok(())
}

/// Diff-apply: ensure desired routes present with the right gateway;
/// delete routes that were in the old config but not the new one.
/// Routes never mentioned by omnid are left alone.
pub fn apply(cfg: &Config, old: &Config) -> Result<(), String> {
    for (prefix, route) in &cfg.routing.static_routes {
        let gateway = route.gateway.as_deref().unwrap_or("");
        match get(prefix)? {
            Some((g, _)) if g == gateway => continue,
            Some(_) => {
                let (code, _o, err) = run_route(&delete_args(prefix));
                if code != 0 {
                    return Err(format!("route delete {} (replace): {}", prefix, err.trim()));
                }
            }
            None => {}
        }
        let (code, _o, err) = run_route(&add_args(prefix, gateway));
        if code != 0 {
            return Err(format!("route add {}: {}", prefix, err.trim()));
        }
    }
    for prefix in old.routing.static_routes.keys() {
        if !cfg.routing.static_routes.contains_key(prefix) {
            if get(prefix)?.is_some() {
                let (code, _o, err) = run_route(&delete_args(prefix));
                if code != 0 {
                    return Err(format!("route delete {}: {}", prefix, err.trim()));
                }
            }
        }
    }
    Ok(())
}

pub fn verify(cfg: &Config) -> Result<(), String> {
    for (prefix, route) in &cfg.routing.static_routes {
        let gateway = route.gateway.as_deref().unwrap_or("");
        match get(prefix)? {
            Some((g, _)) if g == gateway => {}
            Some((g, _)) => {
                return Err(format!("verify route {}: gateway {} != {}", prefix, g, gateway));
            }
            None => {
                return Err(format!("verify route {}: missing", prefix));
            }
        }
    }
    Ok(())
}

pub fn drift(cfg: &Config, old: &Config) -> Value {
    let mut out = Vec::new();
    for prefix in union_prefixes(cfg, old) {
        let desired = cfg.routing.static_routes.get(prefix).and_then(|r| r.gateway.clone());
        let actual = get(prefix).ok().flatten().map(|(g, _)| g);
        match (&desired, &actual) {
            (Some(d), Some(a)) if d == a => {}
            (None, None) => {}
            _ => out.push(json!({"prefix": prefix, "desired_gateway": desired, "actual_gateway": actual})),
        }
    }
    Value::Array(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_get_output() {
        // (parsing happens inline in get(); this covers the strip logic)
        let out = "   route to: 10.98.0.0\ndestination: 10.98.0.0\n       mask: 255.255.255.0\n    gateway: 127.0.1.1\n  interface: lo1\n";
        let mut gateway = String::new();
        let mut interface = String::new();
        for line in out.lines() {
            let t = line.trim();
            if let Some(g) = t.strip_prefix("gateway: ") {
                gateway = g.trim().to_string();
            } else if let Some(i) = t.strip_prefix("interface: ") {
                interface = i.trim().to_string();
            }
        }
        assert_eq!(gateway, "127.0.1.1");
        assert_eq!(interface, "lo1");
    }
}
