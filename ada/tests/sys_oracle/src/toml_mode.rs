//  toml_mode — the W4.7a TOML RENDER differential oracle: toml
//  0.8.23's to_string_pretty (via VERBATIM model.rs Config::normalized)
//  vs the Ada Omnid.Toml.Render port.  Every case here is built as a
//  Config RECORD on both sides (no parsing involved — that is
//  W4.7b); the transcript is pure text, no fixture roots, so the
//  diff is direct byte comparison.
//
//  CORPUS (probe-pinned 2026-12-06; the quoting-tree cases each
//  exercise one branch of toml_edit's string-encoder decision tree).

use crate::model::*;
use std::collections::BTreeMap;

fn show(label: &str, c: &Config) {
    println!("=== {} NORM<<<\n{}>>>", label, c.normalized());
}

fn rule_cfg(content: &str) -> Config {
    let mut c = Config::empty();
    c.firewall = Firewall { rules: vec![content.to_string()], tables: Default::default() };
    c
}

fn maximal() -> Config {
    let mut c = Config::empty();
    c.management = Management { protect: true, ports: vec![22, 2222, 65535], nets: vec!["10.0.0.0/8".into(), "192.168.1.0/24".into()] };
    c.firewall = Firewall {
        rules: vec!["block log all".into(), "pass out keep state".into(), "pass in on egress proto tcp to any".into()],
        tables: { let mut t = BTreeMap::new();
                  t.insert("martians".to_string(), vec!["0.0.0.0/8".into(), "10.0.0.0/8".into()]);
                  t.insert("with-dash".to_string(), vec![]);
                  t },
    };
    c.interfaces = { let mut m = BTreeMap::new();
        let lo1 = InterfaceCfg { ips: vec!["127.0.1.1/32".into()], description: Some("has \"quotes\" and \\ backslash".into()), mtu: Some(9000), up: Some(true), strict: false, create: true, dhcp: false, wireless: None };
        let wlan = InterfaceCfg { ips: vec![], description: Some("".into()), mtu: None, up: None, strict: false, create: false, dhcp: false, wireless: Some(WirelessCfg { nwid: "ssid with spaces".into(), wpakey: None, wpakey_file: Some("wlan-secret".into()), chan: 6, mode: Some("11ac".into()), hostap: true }) };
        let xvl = InterfaceCfg { ips: vec!["10.9.9.9/32".into()], description: None, mtu: Some(4294967295), up: Some(false), strict: true, create: false, dhcp: true, wireless: None };
        m.insert("lo1".into(), lo1);
        m.insert("wlan0-dash".into(), wlan);
        m.insert("xvlan9".into(), xvl);
        m };
    c.routing = { let mut m = BTreeMap::new();
        m.insert("10.99.0.0/24".into(), StaticRoute { gateway: Some("127.0.1.1".into()), interface: None });
        m.insert("0.0.0.0/0".into(), StaticRoute { gateway: None, interface: Some("vio0".into()) });
        Routing { static_routes: m } };
    c.wireguard = { let mut m = BTreeMap::new();
        let wg0 = WgCfg {
            private_key: Some("k".repeat(44)), private_key_file: None, listen_port: Some(51820), strict: true,
            peers: vec![
                WgPeer { public_key: "p".repeat(44), allowed_ips: vec!["10.10.0.2/32".into()], endpoint: Some("1.2.3.4:51820".into()), preshared_key: None, preshared_key_file: None, persistent_keepalive: Some(25), description: Some("peer one".into()) },
                WgPeer { public_key: "q".repeat(44), allowed_ips: vec!["10.10.0.3/32".into(), "10.10.0.4/32".into()], endpoint: None, preshared_key: None, preshared_key_file: Some("psk-file".into()), persistent_keepalive: None, description: None },
            ] };
        let wg9 = WgCfg { private_key: None, private_key_file: Some("sec-key".into()), listen_port: None, strict: false, peers: vec![] };
        m.insert("wg0".into(), wg0);
        m.insert("wg9".into(), wg9);
        m };
    c.dhcpd = Some(DhcpdCfg {
        enabled: true, listen: vec!["vether0".into()], domain: Some("edge.test".into()), dns: vec!["10.10.0.1".into()],
        default_lease_time: Some(86400), max_lease_time: Some(172800),
        subnets: { let mut m = BTreeMap::new();
            m.insert("10.10.0.0/24".into(), DhcpdSubnet { router: Some("10.10.0.1".into()), dns: vec![], range: vec!["10.10.0.100".into(), "10.10.0.200".into()], shared_network: None });
            m },
        hosts: { let mut m = BTreeMap::new();
            m.insert("printer".into(), DhcpdHost { mac: "aa:bb:cc:dd:ee:ff".into(), address: "10.10.0.50".into() });
            m },
    });
    c.unbound = Some(UnboundCfg { enabled: false, listen: vec!["127.0.0.1".into()], access: vec!["127.0.0.0/8".into()], forwarders: vec!["9.9.9.9".into()], dnssec: true, tls_upstream: false, records: { let mut m = BTreeMap::new(); m.insert("box.edge.test".into(), "10.10.0.1".into()); m } });
    c.bgpd = Some(BgpdCfg {
        enabled: true, router_id: "192.0.2.1".into(), local_as: 65000, fib_update: false,
        neighbors: vec![BgpdNeighbor { remote: "203.0.113.1".into(), remote_as: 65001, description: Some("upstream".into()), md5_key_file: None, multihop: Some(2), local_address: None, route_reflector: false, cluster_id: None, md5_password_file: None, extra: vec!["set localpref 200".into()] }],
        networks: vec!["203.0.113.0/24".into()],
        policy: BgpdPolicy { defines: vec!["UPSTREAM".into()], rules: vec!["match from neighbor UPSTREAM".into()] },
    });
    c.iked = Some(IkedCfg { enabled: true, globals: vec!["set fragmentation yes".into()], policies: vec![IkedPolicy { name: "tunnel".into(), proto: Some("esp".into()), from: "any".into(), to: "any".into(), local: Some("10.10.0.1".into()), peer: Some("10.20.0.1".into()), srcid: None, dstid: None, psk_file: Some("ike-psk".into()), extra: vec![] }] });
    c.sysctl = { let mut m = BTreeMap::new();
        m.insert("net.inet.ip.forwarding".into(), "1".into());
        m.insert("empty".into(), "".into());
        m };
    c
}

pub fn run() {
    //  -- composite cases --
    let mut rescue = Config::empty();
    rescue.firewall = Firewall { rules: vec!["block log all".to_string()], tables: Default::default() };
    rescue.management = Management::default();
    show("rescue", &rescue);
    show("empty", &Config::empty());
    show("maximal", &maximal());
    let mut nosections = maximal();
    nosections.dhcpd = None; nosections.unbound = None; nosections.bgpd = None; nosections.iked = None;
    nosections.wireguard.clear();
    show("nosections", &nosections);
    let mut singletons = maximal();
    singletons.management = Management { protect: true, ports: vec![22], nets: vec!["10.0.0.0/8".into()] };
    show("singletons", &singletons);

    //  -- the string-quoting tree (one rule each) --
    show("q:plain", &rule_cfg("plain ascii"));
    show("q:apos-only", &rule_cfg("it's fine"));
    show("q:dq-only", &rule_cfg("has \"dq\""));
    show("q:dq-bs", &rule_cfg("has \"quotes\" and \\ backslash"));
    show("q:bs-only", &rule_cfg("back\\slash"));
    show("q:tab-only", &rule_cfg("a\tb"));
    show("q:tab-dq", &rule_cfg("a\t\"b"));
    show("q:triple-dq", &rule_cfg("a\"\"\"b"));
    show("q:ends-dq", &rule_cfg("ends with \""));
    show("q:ctrl-1", &rule_cfg("a\u{1}b"));
    show("q:cr", &rule_cfg("a\rb"));
    show("q:del-mid", &rule_cfg("a\u{7f}b"));
    show("q:unicode", &rule_cfg("é-unicode"));
    show("q:empty-str", &rule_cfg(""));
    show("q:nl", &rule_cfg("nl\nhere"));
    show("q:trailing-lf", &rule_cfg("a\n"));
    show("q:leading-lf", &rule_cfg("\na"));
    show("q:lf-dq", &rule_cfg("nl\nwith \"q\""));
    show("q:lf-apos", &rule_cfg("nl\nit's"));
    show("q:lf-tab", &rule_cfg("nl\ntab\there"));
    show("q:lf-both", &rule_cfg("nl\n\"dq\" and 'sq'"));
    show("q:dq-sq", &rule_cfg("has \"dq\" and 'sq'"));
    show("q:dq-sq-tab", &rule_cfg("a\tb\"c'd"));
    show("q:triple-apos", &rule_cfg("a\"\"\"b'c"));

    //  -- map keys needing quoting --
    let mut qk = Config::empty();
    let mut t = BTreeMap::new();
    t.insert("key.with.dots".to_string(), vec!["a".into()]);
    t.insert("with-dash".to_string(), vec![]);
    t.insert("with \"quote\"".to_string(), vec!["x\"y".into()]);
    t.insert("with space".to_string(), vec![]);
    t.insert("".to_string(), vec![]);
    t.insert("it's \"x\"".to_string(), vec!["a".into()]);
    t.insert("a.b".to_string(), vec!["a".into()]);
    qk.firewall.tables = t;
    show("quotedkeys", &qk);

    //  -- escapes batch (multiline array with mixed styles) --
    let mut esc = Config::empty();
    esc.firewall = Firewall { rules: vec![
        "tab\there".into(), "nl\nhere".into(), "é-unicode".into(),
        "back\\slash".into(), "del\u{7f}".into(),
    ], tables: Default::default() };
    show("escapes", &esc);

    //  -- W4.7b: the PARSE corpus (file-driven; both sides read the
    //  SAME ada/tests/toml_corpus.txt — see the corpus header)
    if let Some(path) = std::env::args().nth(2) {
        corpus(&path);
    }
}

fn corpus(path: &str) {
    let text = std::fs::read_to_string(path).expect("corpus file");
    let mut it = text.lines().peekable();
    loop {
        //  the next "### label" line
        let label = loop {
            match it.next() {
                None => return,
                Some(l) if l.starts_with("### ") => break l.to_string(),
                Some(_) => {}
            }
        };
        let mut input = String::new();
        let mut any = false;
        loop {
            match it.next() {
                None | Some("@@@") => break,
                Some(l) => {
                    if any { input.push('\n'); }
                    input.push_str(l);
                    any = true;
                }
            }
        }
        if any && !label.ends_with("!nonl") {
            input.push('\n');
        }
        println!("=== {}", label);
        match Config::parse(&input) {
            Ok(c) => println!("PARSE-OK<<<\n{}>>>OK", c.normalized()),
            Err(e) => println!("PARSE-ERR<<<\n{}>>>ERR", e),
        }
    }
}
