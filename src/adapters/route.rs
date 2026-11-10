//! Static route adapter — declarative diff-apply over route(8).
//!
//! v0.4.1: three route forms, all semantics verified against route(8)
//! on OpenBSD 8.0:
//! - **gateway routes** (`gateway = "a.b.c.d"`): `route -n add -net
//!   <prefix> <gw>` — RTF_GATEWAY set; `route get` shows a `gateway:`
//!   line.
//! - **/32 host routes** (any /32 key): `-net X/32` is REJECTED by
//!   route(8) ("netmask missing"), so these use the `-host` form
//!   throughout: `route -n add -host <addr> <gw>`.
//! - **interface routes** (`interface = "wg0"`): "destination directly
//!   reachable" — `route -n add -iface -net <prefix> <addr-on-if>`.
//!   `-iface` is a FLAG (clears RTF_GATEWAY); the gateway token must
//!   be an ADDRESS ON the interface (the bare interface name is
//!   parsed as a hostname → "bad address"). omnid resolves the
//!   interface's primary IPv4 address itself; `route get` then shows
//!   `interface:` + ` if address:` and NO `gateway:` line.
//!
//! Verification form: `route -n get -net|-host <prefix>` (exit 1 +
//! "not in table" when absent; gateway/interface/if-address lines
//! when present). Host-form `route get <addr>` falls through to the
//! default route and is never used here.
//!
//! v0.10.2 source-verified semantics (rtsock.c RTM_GET ->
//! rtable_lookup(), sys/net/rtable.c): a query WITH a netmask
//! (every `-net X/24` form) does art_lookup(addr, plen) — an EXACT
//! prefix-length lookup returning ESRCH ("not in table", exit 1)
//! when that exact prefix is absent, EVEN IF a covering route
//! exists. Only a mask-less query (-host, mask == NULL) falls
//! through via the covering art_match() — which is why the /32
//! host form needs the destination exact-match guard below and the
//! net form needs none. (The empirical T12 suite result — get
//! failing for an absent net route on a box with a default route —
//! matches this exactly.)

use crate::model::{Config, StaticRoute};
use crate::ops;
use serde_json::{json, Value};

/// Ok(None) = no route; Ok(Some((gateway, interface, if_addr))) =
/// present. gateway is None for interface routes (route(8) prints the
/// `gateway:` line only for RTF_GATEWAY routes); if_addr is the
/// `if address:` line — the address the route was installed via.
///
/// /32 (host-form) lookups need a fall-through guard: `route get
/// -host <addr>` NEVER says "not in table" — when the exact host
/// route is absent it happily reports the default route, or any
/// covering net route, with exit 0. The `destination:` line names the
/// MATCHED route, not the query, so an exact-match requirement on it
/// is the only reliable absence test for /32s.
pub fn get(prefix: &str) -> Result<Option<(Option<String>, String, Option<String>)>, String> {
    let (code, out, err) = ops::get().route_get(prefix)?;
    let host_form = prefix.ends_with("/32");
    let want_addr = prefix.trim_end_matches("/32");
    if code != 0 {
        if code < 0 {
            // Helper died to a signal — parent-side pledge problem.
            return Err(format!("route get {}: helper killed by signal", prefix));
        }
        // NOTE: route(8) prints "not in table" on STDOUT (stderr is
        // empty) — check both.
        if out.contains("not in table") || err.contains("not in table") {
            return Ok(None);
        }
        return Err(format!("route get {}: {}", prefix, err.trim()));
    }
    let mut destination = String::new();
    let mut gateway = None;
    let mut interface = String::new();
    let mut if_addr = None;
    for line in out.lines() {
        let t = line.trim();
        if let Some(d) = t.strip_prefix("destination: ") {
            destination = d.trim().to_string();
        } else if let Some(g) = t.strip_prefix("gateway: ") {
            gateway = Some(g.trim().to_string());
        } else if let Some(i) = t.strip_prefix("interface: ") {
            interface = i.trim().to_string();
        } else if let Some(a) = t.strip_prefix("if address: ") {
            if_addr = Some(a.trim().to_string());
        }
    }
    if host_form && destination != want_addr {
        // Fell through to the default (or a covering) route.
        return Ok(None);
    }
    Ok(Some((gateway, interface, if_addr)))
}

/// Deterministic one-line form for hashing. v0.4.1 format (adds the
/// if-address component; the format change re-baselines once via the
/// next commit or `audit --fix`).
pub fn get_line(prefix: &str) -> Result<String, String> {
    Ok(match get(prefix)? {
        Some((g, i, a)) => format!("{}:{}:{}", g.unwrap_or_default(), i, a.unwrap_or_default()),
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

/// Validate: model::check covered structure; the live check is
/// interface routes — the named interface must exist and hold an
/// IPv4 address (route(8) needs that address as the -iface gateway),
/// OR be declared in `[interfaces.X]` with `create = true` and at
/// least one address, since the interfaces adapter runs BEFORE this
/// one in the apply order and will have created it by then.
pub fn validate(cfg: &Config) -> Result<(), String> {
    for (prefix, route) in &cfg.routing.static_routes {
        if let Some(ifn) = &route.interface {
            let will_exist = cfg
                .interfaces
                .get(ifn)
                .map(|i| i.create && !i.ips.is_empty())
                .unwrap_or(false);
            match crate::adapters::iface::state(ifn) {
                Ok(st) if !st.addrs.is_empty() => {}
                Ok(_) | Err(_) if will_exist => {}
                Ok(_) => {
                    return Err(format!(
                        "routing.static {}: interface {} has no IPv4 address (needed as the -iface gateway)",
                        prefix, ifn
                    ));
                }
                Err(_) => {
                    return Err(format!(
                        "routing.static {}: interface {} does not exist (declare [interfaces.{}] with create = true, or fix the name)",
                        prefix, ifn, ifn
                    ));
                }
            }
        }
    }
    Ok(())
}

/// The primary (first-listed) IPv4 address of an interface, used as
/// the -iface gateway token.
fn primary_addr(ifn: &str) -> Result<String, String> {
    let st = crate::adapters::iface::state(ifn)?;
    st.addrs
        .first()
        .map(|(a, _)| a.clone())
        .ok_or_else(|| format!("routing: interface {} has no IPv4 address", ifn))
}

/// Does the live route match the desired one?
///
/// Gateway routes compare the gateway address. Interface routes
/// compare (no gateway line) + interface + `if address` — the last
/// one is what makes an interface renumber converge: the kernel
/// flushes dependent routes on address deletion, and if it did not,
/// the stale ifa comparison forces a re-add via the new address.
/// `expected_ifa` is the interface's primary IPv4 address (computed
/// by the caller from the same source as the add path).
fn matches(
    live: &(Option<String>, String, Option<String>),
    route: &StaticRoute,
    expected_ifa: Option<&str>,
) -> bool {
    match (&route.gateway, &route.interface) {
        (Some(gw), _) => live.0.as_deref() == Some(gw.as_str()),
        (None, Some(ifn)) => {
            live.0.is_none() && live.1 == *ifn && live.2.as_deref() == expected_ifa
        }
        _ => false,
    }
}

/// The expected `if address` for a route (None for gateway routes).
fn expected_ifa(route: &StaticRoute) -> Option<String> {
    route.interface.as_deref().and_then(|ifn| primary_addr(ifn).ok())
}

/// The (gateway-token, iface?) pair for `route add`: the configured
/// gateway address, or the resolved interface address for interface
/// routes.
fn add_gateway(route: &StaticRoute) -> Result<(String, bool), String> {
    if let Some(gw) = &route.gateway {
        return Ok((gw.clone(), false));
    }
    let ifn = route
        .interface
        .as_deref()
        .ok_or_else(|| "route has neither gateway nor interface".to_string())?;
    Ok((primary_addr(ifn)?, true))
}

/// Diff-apply: ensure desired routes present in the desired form;
/// delete routes that were in the old config but not the new one.
/// Routes never mentioned by omnid are left alone (managed-subset).
pub fn apply(cfg: &Config, old: &Config) -> Result<(), String> {
    for (prefix, route) in &cfg.routing.static_routes {
        let exp_ifa = expected_ifa(route);
        match get(prefix)? {
            Some(ref live) if matches(live, route, exp_ifa.as_deref()) => continue,
            Some(_) => {
                let (code, _o, err) = ops::get().route_delete(prefix)?;
                if code != 0 {
                    return Err(format!("route delete {} (replace): {}", prefix, err.trim()));
                }
            }
            None => {}
        }
        let (gw, iface) = add_gateway(route)?;
        let (code, _o, err) = ops::get().route_add(prefix, &gw, iface)?;
        if code != 0 {
            return Err(format!("route add {}: {}", prefix, err.trim()));
        }
    }
    for prefix in old.routing.static_routes.keys() {
        if !cfg.routing.static_routes.contains_key(prefix) {
            if get(prefix)?.is_some() {
                let (code, _o, err) = ops::get().route_delete(prefix)?;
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
        let exp_ifa = expected_ifa(route);
        match get(prefix)? {
            Some(live) if matches(&live, route, exp_ifa.as_deref()) => {}
            Some((g, i, _)) => {
                return Err(format!(
                    "verify route {}: live gateway={:?} interface={} != desired",
                    prefix, g, i
                ));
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
        let route = cfg.routing.static_routes.get(prefix);
        let live = get(prefix).ok().flatten();
        let ok = match (route, &live) {
            (Some(r), Some(l)) => matches(l, r, expected_ifa(r).as_deref()),
            (None, None) => true,
            _ => false,
        };
        if !ok {
            out.push(json!({
                "prefix": prefix,
                "desired": route.map(|r| json!({"gateway": r.gateway, "interface": r.interface})),
                "actual": live.map(|(g, i, a)| json!({"gateway": g, "interface": i, "if_address": a})),
            }));
        }
    }
    Value::Array(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_gateway_route_get_output() {
        let out = "   route to: 10.98.0.0\ndestination: 10.98.0.0\n       mask: 255.255.255.0\n    gateway: 127.0.1.1\n  interface: lo1\n";
        let mut gateway = None;
        let mut interface = String::new();
        for line in out.lines() {
            let t = line.trim();
            if let Some(g) = t.strip_prefix("gateway: ") {
                gateway = Some(g.trim().to_string());
            } else if let Some(i) = t.strip_prefix("interface: ") {
                interface = i.trim().to_string();
            }
        }
        assert_eq!(gateway.as_deref(), Some("127.0.1.1"));
        assert_eq!(interface, "lo1");
    }

    #[test]
    fn parse_iface_route_get_output() {
        // An -iface route shows interface + if address and NO gateway
        // line (route(8) prints `gateway:` only for RTF_GATEWAY).
        // Note the single leading space on "if address:" — trim first.
        let out = "   route to: 10.99.1.0\ndestination: 10.99.1.0\n       mask: 255.255.255.0\n  interface: wg0\n if address: 10.99.9.1\n   priority: 8 (static)\n      flags: <UP,DONE,STATIC>\n";
        let mut gateway = None;
        let mut interface = String::new();
        let mut if_addr = None;
        for line in out.lines() {
            let t = line.trim();
            if let Some(g) = t.strip_prefix("gateway: ") {
                gateway = Some(g.trim().to_string());
            } else if let Some(i) = t.strip_prefix("interface: ") {
                interface = i.trim().to_string();
            } else if let Some(a) = t.strip_prefix("if address: ") {
                if_addr = Some(a.trim().to_string());
            }
        }
        assert!(gateway.is_none());
        assert_eq!(interface, "wg0");
        assert_eq!(if_addr.as_deref(), Some("10.99.9.1"));
    }

    #[test]
    fn matches_gateway_and_iface_routes() {
        let gw_route = StaticRoute { gateway: Some("127.0.1.1".into()), interface: None };
        assert!(matches(
            &(Some("127.0.1.1".into()), "lo1".into(), Some("127.0.1.1".into())),
            &gw_route,
            None
        ));
        assert!(!matches(&(Some("1.2.3.4".into()), "lo1".into(), None), &gw_route, None));
        // an iface route where a gateway route is wanted
        assert!(!matches(&(None, "lo1".into(), None), &gw_route, None));

        let if_route = StaticRoute { gateway: None, interface: Some("wg0".into()) };
        assert!(matches(
            &(None, "wg0".into(), Some("10.99.9.1".into())),
            &if_route,
            Some("10.99.9.1")
        ));
        // gateway line must be ABSENT for iface routes
        assert!(!matches(
            &(Some("10.99.9.1".into()), "wg0".into(), Some("10.99.9.1".into())),
            &if_route,
            Some("10.99.9.1")
        ));
        assert!(!matches(&(None, "lo1".into(), None), &if_route, Some("10.99.9.1")));
        // stale ifa (interface renumbered) must NOT match
        assert!(!matches(
            &(None, "wg0".into(), Some("10.99.9.1".into())),
            &if_route,
            Some("10.99.9.2")
        ));
    }
}
