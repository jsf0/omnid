// W4.6.3 RPC oracle. PrivReq/PrivRsp are mounted VERBATIM by main.rs;
// this file only builds the variant corpus and replays it through serde.
use crate::privsep::{PrivReq, PrivRsp};

fn requests() -> Vec<PrivReq> {
    use PrivReq::*;
    vec![
        Bootstrap,
        Ping,
        PfValidate {
            path: "/var/omnid/artifacts/pf.conf".into(),
        },
        PfLoad {
            path: "/var/omnid/artifacts/pf.conf".into(),
        },
        PfRules,
        PfInfo,
        IfShow {
            iface: "em0".into(),
        },
        IfCreate {
            iface: "veb0".into(),
        },
        IfDestroy {
            iface: "veb0".into(),
        },
        IfUp {
            iface: "em0".into(),
        },
        IfDown {
            iface: "em0".into(),
        },
        IfAlias {
            iface: "em0".into(),
            addr: "192.0.2.1".into(),
            prefix: 24,
        },
        IfDelAddr {
            iface: "em0".into(),
            addr: "192.0.2.1".into(),
        },
        IfMtu {
            iface: "em0".into(),
            mtu: 1500,
        },
        IfDesc {
            iface: "em0".into(),
            desc: "uplink \"east\" \\ \n".into(),
        },
        RouteGet {
            prefix: "10.0.0.0/8".into(),
        },
        RouteAdd {
            prefix: "10.0.0.0/8".into(),
            gw: "192.0.2.254".into(),
            iface: false,
        },
        RouteDelete {
            prefix: "10.0.0.0/8".into(),
        },
        WgSetKey {
            iface: "wg0".into(),
            path: "/var/omnid/tmp/wg-key-t123".into(),
        },
        WgSetPort {
            iface: "wg0".into(),
            port: 51820,
        },
        WgSetPeer {
            iface: "wg0".into(),
            peer: "8kQ2J7k4a2j0n7v5n1o8p3s6r9t2u5w8y1x4z7a+b/c=".into(),
            psk_path: Some("/var/omnid/tmp/wg-psk-t123".into()),
            endpoint: Some(("vpn.example.com".into(), 51820)),
            aips: vec!["10.0.0.0/8".into(), "192.0.2.0/24".into()],
            pka: Some(25),
        },
        WgSetPeer {
            iface: "wg1".into(),
            peer: "peer-without-options".into(),
            psk_path: None,
            endpoint: None,
            aips: vec![],
            pka: None,
        },
        WgPeerRemove {
            iface: "wg0".into(),
            peer: "peer-key".into(),
        },
        WgSetDescr {
            iface: "wg0".into(),
            peer: "peer-key".into(),
            descr: "branch office".into(),
        },
        DhcpdTest {
            path: "/var/omnid/artifacts/dhcpd.conf".into(),
        },
        DhcpdRunning,
        DhcpdStop,
        DhcpdStart {
            ifaces: vec!["em0".into(), "vlan10".into()],
        },
        UnboundTest {
            path: "/var/omnid/artifacts/unbound.conf".into(),
        },
        UnboundRunning,
        UnboundStop,
        UnboundStart,
        BgpdTest {
            path: "/var/omnid/artifacts/bgpd.conf".into(),
        },
        BgpdRunning,
        BgpdStop,
        BgpdStart,
        BgpdReload,
        BgpdNeighborReset {
            peer: "203.0.113.5".into(),
        },
        IkedTest {
            content: "ikev2 \"east\" {\n}\n".into(),
        },
        IkedDeploy {
            content: "ikev2 \"east\" {\n}\n".into(),
        },
        IkedShow,
        IkedRunning,
        IkedStop,
        IkedStart,
        IkedReload,
        SysctlSet {
            name: "net.inet.ip.forwarding".into(),
            value: "1".into(),
        },
        SysctlShow {
            name: "net.inet.ip.forwarding".into(),
        },
        IfAutoconf {
            iface: "em0".into(),
            on: true,
        },
        IfWlanApply {
            iface: "athn0".into(),
            path: "/var/omnid/artifacts/hostname.athn0".into(),
        },
        DhcpLeasedRunning,
        ResolvDeploy {
            path: "/var/omnid/artifacts/resolv.conf".into(),
        },
        ResolvShow,
    ]
}

fn responses() -> Vec<PrivRsp> {
    vec![
        PrivRsp::Bootstrap { uid: 666, gid: 666 },
        PrivRsp::Ok,
        PrivRsp::Output {
            code: 0,
            stdout: "value\n".into(),
            stderr: "".into(),
        },
        PrivRsp::Output {
            code: -1,
            stdout: "quote \" and slash \\".into(),
            stderr: "signalled".into(),
        },
        PrivRsp::Error {
            detail: "parent rejected: bad path \"/tmp/x\"".into(),
        },
    ]
}

pub fn generate() {
    for r in requests() {
        println!("Q {}", serde_json::to_string(&r).unwrap());
    }
    for r in responses() {
        println!("R {}", serde_json::to_string(&r).unwrap());
    }
}

fn invalid(path: &str) {
    for line in std::fs::read_to_string(path).unwrap().lines() {
        if let Some(s) = line.strip_prefix("!Q ") {
            println!(
                "!Q {}",
                if serde_json::from_str::<PrivReq>(s).is_err() {
                    "bad"
                } else {
                    "ACCEPTED"
                }
            );
        } else if let Some(s) = line.strip_prefix("!R ") {
            println!(
                "!R {}",
                if serde_json::from_str::<PrivRsp>(s).is_err() {
                    "bad"
                } else {
                    "ACCEPTED"
                }
            );
        } else {
            panic!("bad invalid-corpus line: {line:?}");
        }
    }
}

pub fn check(path: &str, invalid_path: &str) {
    for line in std::fs::read_to_string(path).unwrap().lines() {
        if let Some(w) = line.strip_prefix("Q ") {
            let r: PrivReq = serde_json::from_str(w).unwrap();
            println!("Q {}", serde_json::to_string(&r).unwrap());
        } else if let Some(w) = line.strip_prefix("R ") {
            let r: PrivRsp = serde_json::from_str(w).unwrap();
            println!("R {}", serde_json::to_string(&r).unwrap());
        } else {
            panic!("bad corpus line: {line:?}");
        }
    }
    invalid(invalid_path);
}
