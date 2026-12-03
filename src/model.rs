//! The canonical config model. One TOML file is the single source of
//! truth; per-daemon config files are generated artifacts.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use crate::crypto::valid_wg_key;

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
    /// WireGuard interfaces (v0.4). Each entry owns the wg-specific
    /// state of the interface (private key, listen port, peers). The
    /// interface itself — existence, addresses, mtu, link state — is
    /// managed by the `[interfaces]` adapter; a `[wireguard.X]`
    /// section therefore requires an `[interfaces.X]` section.
    #[serde(default)]
    pub wireguard: BTreeMap<String, WgCfg>,
    /// The LAN DHCP server (dhcpd(8), v0.4). Absent = omnid does not
    /// touch the service at all; present with `enabled = false` =
    /// manage it but keep it stopped.
    #[serde(default)]
    pub dhcpd: Option<DhcpdCfg>,
    /// The DNS forwarder (unbound(8), v0.5). Same managed-subset
    /// semantics as dhcpd: absent = never touched; `enabled = false`
    /// = artifact managed, daemon kept stopped.
    #[serde(default)]
    pub unbound: Option<UnboundCfg>,
    /// The BGP daemon (`bgpd(8)`, v0.10.0). Same managed-subset
    /// semantics as dhcpd/unbound; config changes apply by SIGHUP
    /// RELOAD (sessions survive).
    #[serde(default)]
    pub bgpd: Option<BgpdCfg>,
    /// The IKEv2 daemon (`iked(8)`, v0.12.0). Same managed-subset
    /// semantics; config changes apply by `ikectl reload` (established
    /// SAs survive).
    #[serde(default)]
    pub iked: Option<IkedCfg>,
    /// Kernel sysctls (v0.6), keyed by name ("net.inet.ip.forwarding").
    /// Values are numeric (decimal). Empty/absent = the section is
    /// unmanaged and the artifact (the installer-seeded
    /// /etc/sysctl.conf) is left alone. Knobs removed from the config
    /// keep their runtime value until reboot (the regenerated
    /// artifact restores the kernel default at next boot).
    #[serde(default)]
    pub sysctl: BTreeMap<String, String>,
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
    /// WAN-style interface: get the IPv4 address from dhcpleased(8)
    /// via `ifconfig <if> inet autoconf` (v0.6). Requires `ips` to be
    /// empty (the DHCP address is volatile and must not be managed).
    /// Verification arms the autoconf flag only — delivering the
    /// lease is dhcpleased's job. Removed from the config ⇒ autoconf
    /// is disarmed.
    #[serde(default)]
    pub dhcp: bool,
    /// Wireless (ieee80211) parameters (v0.6; boot-applied via the
    /// managed /etc/hostname.<if> artifact since v0.7.2). The wpakey
    /// is a secret: it is written ONLY into the 0600 artifact that
    /// netstart consumes at boot, and never crosses the runtime RPC
    /// surface or any process argv (OpenBSD exposes argv to all local
    /// users via ps(1) — audit H1). The nwid may not contain spaces:
    /// netstart splits hostname.if lines on raw whitespace.
    #[serde(default)]
    pub wireless: Option<WirelessCfg>,
}

/// Wireless parameters for `[interfaces.<name>.wireless]`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WirelessCfg {
    /// Access point name (nwid), 1-32 bytes printable ASCII.
    pub nwid: String,
    /// WPA passphrase (wpakey), 8-63 bytes printable ASCII. Exactly
    /// one of wpakey / wpakey_file (v0.9.0: the file form keeps the
    /// secret out of the config blob, history and every output).
    #[serde(default)]
    pub wpakey: Option<String>,
    /// Reference to a 0600 secret file under /var/omnid/secrets/
    /// (create with `omnid secret set <name>`). The child reads it
    /// when generating the boot artifact.
    #[serde(default)]
    pub wpakey_file: Option<String>,
    /// Channel number.
    pub chan: u16,
    /// e.g. "11n" (`ifconfig ... mode 11n`); omit for the card default.
    #[serde(default)]
    pub mode: Option<String>,
    /// Set mediaopt hostap (access point mode). Default true — this
    /// section exists to run an AP.
    #[serde(default = "yes")]
    pub hostap: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct Routing {
    /// Static routes, keyed by prefix ("10.99.0.0/24"). Managed-subset:
    /// routes previously in the committed config but absent from the
    /// candidate are deleted; kernel routes never mentioned by omnid
    /// are left alone. v0.4.1: /32 host routes and interface routes
    /// are supported (semantics verified against route(8)).
    #[serde(default, rename = "static")]
    pub static_routes: BTreeMap<String, StaticRoute>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct StaticRoute {
    /// Next-hop gateway address (RTF_GATEWAY routes: `route add
    /// -net|-host <prefix> <gw>`). Exactly one of gateway/interface.
    #[serde(default)]
    pub gateway: Option<String>,
    /// Interface route ("destination directly reachable", no gateway):
    /// `route add -iface -net|-host <prefix> <addr-on-if>`, where the
    /// address is the interface's primary IPv4 address, resolved by
    /// omnid at validate/apply time (route(8) needs an address, not
    /// the name — "-iface wg0" is the classic bad-address trap).
    #[serde(default)]
    pub interface: Option<String>,
}

/// Parsed "a.b.c.d/N".
#[derive(Debug, Clone, PartialEq)]
pub struct AddrPrefix {
    pub addr: String,
    pub prefix: u8,
}

/// One WireGuard interface (the `[wireguard.<name>]` section).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WgCfg {
    /// Interface private key, base64 (32 bytes). Write-only against
    /// the kernel: verification derives the public key (X25519) and
    /// compares it to the kernel-reported `wgpubkey`. Exactly one of
    /// private_key / private_key_file (v0.9.0: the file form keeps
    /// the secret out of the config blob and history).
    #[serde(default)]
    pub private_key: Option<String>,
    /// Reference to a 0600 secret file under /var/omnid/secrets/
    /// (create with `omnid secret set <name>`). wg(8) reads it
    /// directly — the key material never enters the config, the RPC
    /// or any argv.
    #[serde(default)]
    pub private_key_file: Option<String>,
    /// UDP listen port (`wgport`).
    #[serde(default)]
    pub listen_port: Option<u16>,
    /// When true, the peer list is authoritative: live peers that are
    /// not in the config are removed even if omnid never managed them.
    #[serde(default)]
    pub strict: bool,
    #[serde(default)]
    pub peers: Vec<WgPeer>,
}

/// One WireGuard peer (`[[wireguard.<name>.peers]]`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WgPeer {
    /// Peer public key, base64 (32 bytes). The peer's identity.
    pub public_key: String,
    /// Cryptokey-routing prefixes routed to this peer. At least one
    /// required; /32 host prefixes are allowed here (unlike static
    /// routes, these are wg aips, not kernel routes).
    #[serde(default)]
    pub allowed_ips: Vec<String>,
    /// Optional endpoint "a.b.c.d:port". Peers without an endpoint
    /// are road-warriors (they initiate; we never can).
    #[serde(default)]
    pub endpoint: Option<String>,
    /// Optional preshared key, base64 (32 bytes). Write-only: the
    /// kernel only reports its presence ("wgpsk (present)"). Exactly
    /// one of preshared_key / preshared_key_file.
    #[serde(default)]
    pub preshared_key: Option<String>,
    /// Reference to a 0600 secret file under /var/omnid/secrets/
    /// (v0.9.0). wg(8) reads it directly per-apply.
    #[serde(default)]
    pub preshared_key_file: Option<String>,
    #[serde(default)]
    pub persistent_keepalive: Option<u32>,
    #[serde(default)]
    pub description: Option<String>,
}

/// The LAN DHCP server section (`[dhcpd]`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DhcpdCfg {
    /// Start (and keep running) dhcpd when true; manage the config
    /// artifact but keep the daemon stopped when false.
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Interfaces dhcpd listens on (argv to dhcpd(8)); validated as
    /// interface names. Required when enabled.
    #[serde(default)]
    pub listen: Vec<String>,
    /// `option domain-name`.
    #[serde(default)]
    pub domain: Option<String>,
    /// Global `option domain-name-servers`.
    #[serde(default)]
    pub dns: Vec<String>,
    #[serde(default)]
    pub default_lease_time: Option<u64>,
    #[serde(default)]
    pub max_lease_time: Option<u64>,
    /// Subnets, keyed by prefix ("10.10.0.0/24").
    #[serde(default)]
    pub subnets: BTreeMap<String, DhcpdSubnet>,
    /// Host reservations (fixed-address), keyed by host name
    /// ("printer"). v0.4.1.
    #[serde(default)]
    pub hosts: BTreeMap<String, DhcpdHost>,
}

/// The DNS forwarder section (`[unbound]`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UnboundCfg {
    /// Start (and keep running) unbound when true; manage the config
    /// artifact but keep the daemon stopped when false.
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Interfaces unbound listens on (`interface:` lines). unbound
    /// accepts interface NAMES and binds their addresses at (re)start
    /// — renumbering an interface therefore needs a service restart
    /// (any listen change triggers one). The loopback listener
    /// (127.0.0.1) is always present. Empty = localhost-only.
    #[serde(default)]
    pub listen: Vec<String>,
    /// Client networks allowed to query (`access-control: ... allow`).
    /// Anything not listed (and not localhost) is refused.
    #[serde(default)]
    pub access: Vec<String>,
    /// Upstream recursive servers, forwarded for all zones
    /// (`forward-zone: name "."`). Each entry is "ip" or "ip#tls-name"
    /// (v0.8.0: the TLS server name used for certificate validation
    /// when `tls_upstream` is set). Required when enabled.
    #[serde(default)]
    pub forwarders: Vec<String>,
    /// Validate answers with DNSSEC (v0.8.0): emits
    /// `auto-trust-anchor-file` pointing at the root KSK anchor
    /// (/var/unbound/db/root.key, seeded by install.sh via
    /// unbound-anchor(8); KSK rollovers are rare — re-run install.sh
    /// to refresh the anchor). The upstream must pass DNSSEC records.
    #[serde(default)]
    pub dnssec: bool,
    /// Forward over TLS (DoT, v0.8.0): every forwarder must carry a
    /// "#tls-name" (unbound without a name does not validate the
    /// server certificate — a silent MITM downgrade; rejected at
    /// model check). Requires tls-cert-bundle (base CA bundle).
    #[serde(default)]
    pub tls_upstream: bool,
    /// Static A records, keyed by FQDN ("printer.edge.lan"). The
    /// record's zone (last two labels) becomes a `local-zone ...
    /// static` so the LAN namespace is fully authoritative here.
    #[serde(default)]
    pub records: BTreeMap<String, String>,
}

/// One DHCP subnet (`[dhcpd.subnets."<prefix>"]`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct DhcpdSubnet {
    #[serde(default)]
    pub router: Option<String>,
    #[serde(default)]
    pub dns: Vec<String>,
    /// Dynamic pool bounds; omit for a reservations-only subnet.
    #[serde(default)]
    pub range: Vec<String>,
    /// Optional shared-network membership (v0.8.0): subnets sharing a
    /// physical network are grouped into one `shared-network <name>`
    /// block in the generated dhcpd.conf. Members must genuinely share
    /// L2 — dhcpd -n remains the semantic gate.
    #[serde(default)]
    pub shared_network: Option<String>,
}

/// One host reservation (`[dhcpd.hosts."<name>"]`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DhcpdHost {
    /// Hardware (MAC) address, "aa:bb:cc:dd:ee:ff" (normalized to
    /// lowercase on validation).
    pub mac: String,
    /// Reserved IPv4 address; must fall inside a configured subnet.
    pub address: String,
}

/// Raw bgpd.conf policy surface (v0.11): operator-authored top-level
/// defines (prefix-set/as-set/roa-set/rtr blocks) and filter rules,
/// emitted verbatim into the generated artifact. The contract is the
/// pf one ([firewall] rules + `pfctl -n`): omnid guarantees the
/// config PARSES (`bgpd -n`), LOADS, the daemon runs it, and every
/// change has a verified rollback. POLICY INTENT is the operator's —
/// exactly the big-iron contract (Junos `commit check` / IOS XR
/// `commit confirmed` check the same things and nothing more).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct BgpdPolicy {
    /// Top-level statements, one per entry, single line. Emitted
    /// BEFORE the typed globals: bgpd.conf(5) orders the sections
    /// sets/macros -> globals -> neighbors -> filter, and a filter
    /// referencing a set needs it defined first. `neighbor`, `AS`,
    /// `router-id`, `network` and `fib-update` first-tokens are
    /// REJECTED here — those clauses are owned by the typed sections
    /// (single ownership keeps managed-subset and rollback reasoning
    /// sound; bgpd's own parser only WARNs on some duplicates).
    #[serde(default)]
    pub defines: Vec<String>,
    /// Filter rules (allow/deny/match), one per entry. Emitted AFTER
    /// the generated defaults: bgpd evaluates filters first-to-last
    /// and the LAST matching allow/deny wins (bgpd.conf(5) FILTER),
    /// so operator rules override the generated minimal policy while
    /// bgpd's default-deny stays the floor.
    #[serde(default)]
    pub rules: Vec<String>,
}

/// The IKEv2 daemon section (`[iked]`, v0.12.0). Site-to-site IPsec in
/// the transactional control plane — the last daemon of the original
/// adapter contract. Same managed-subset semantics as dhcpd/unbound/
/// bgpd: absent = never touched; `enabled = false` = artifact managed,
/// daemon kept stopped; section removed after being managed = stopped.
///
/// Config changes on a running daemon apply by `ikectl reload`
/// (iked's parent handles the re-read; established SAs are not
/// dropped — re-auth happens at rekey, unlike TCP-MD5 where every
/// segment is signed, so no session reset is needed).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct IkedCfg {
    /// Start (and keep running) iked when true; manage the config
    /// artifact but keep the daemon stopped when false.
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Raw top-level iked.conf lines (v0.12.0): listen/set/couple/
    /// fragmentation/... — one per entry, `iked -n` gated. `user`
    /// (EAP credentials — plaintext passwords), `psk` (use
    /// policies[].psk_file + the secret store), `include` (single
    /// source of truth) and `ikev2` (policies are typed) are banned
    /// first-tokens at load time.
    #[serde(default)]
    pub globals: Vec<String>,
    /// Automatic keying policies (traffic selectors + PSK auth).
    #[serde(default)]
    pub policies: Vec<IkedPolicy>,
}

/// One IKEv2 policy (`[[iked.policies]]`). Emitted as a single-line
/// `ikev2 "<name>" [proto] from <src> to <dst> [local ..] [peer ..]
/// [srcid ..] [dstid ..] [extras...] [psk 0x<hex>]` statement — the
/// same contract as bgpd policy rules: `iked -n` is the semantic
/// gate, intent is the operator's. One traffic selector per policy
/// (from/to); selectors accept the iked.conf(5) forms — CIDR,
/// hostnames, interface and group names, `any`, `dynamic`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct IkedPolicy {
    /// Policy name; unique in the config (iked.conf(5): "The name
    /// should only occur once").
    pub name: String,
    /// `esp` (the default) or `ah`.
    #[serde(default)]
    pub proto: Option<String>,
    /// Traffic selector source (`from`).
    pub from: String,
    /// Traffic selector destination (`to`).
    pub to: String,
    /// Local endpoint address or FQDN (`local`).
    #[serde(default)]
    pub local: Option<String>,
    /// Remote endpoint address or FQDN (`peer`).
    #[serde(default)]
    pub peer: Option<String>,
    /// Local identity (`srcid`).
    #[serde(default)]
    pub srcid: Option<String>,
    /// Peer identity (`dstid`).
    #[serde(default)]
    pub dstid: Option<String>,
    /// PSK secret from the store (v0.12.0): the file must contain an
    /// even-length HEX string (iked.conf(5) keyspec: hex PSKs take the
    /// 0x prefix). The literal goes ONLY into the 0600 artifact — the
    /// bgpd md5 pattern; the config blob and history carry the path.
    #[serde(default)]
    pub psk_file: Option<String>,
    /// Raw policy clauses (ikesa/childsa proposal blocks, tag, tap,
    /// ikecfg, ...): one clause per entry, single line (continuations
    /// are not needed — the generator emits one-line policies),
    /// `iked -n` gated.
    #[serde(default)]
    pub extra: Vec<String>,
}

/// The BGP daemon section (`[bgpd]`, v0.10.0). Config generation +
/// service lifecycle like dhcpd/unbound, with one crucial
/// difference: a config change is applied by SIGHUP RELOAD, not a
/// restart — bgpd re-reads the config without dropping established
/// sessions (VM-verified: all four bgpd processes survive the HUP).
/// md5sig neighbor keys are HEX strings (bgpd requirement) stored in
/// the secret store; the literal goes only into the 0600 artifact.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BgpdCfg {
    /// Start (and keep running) bgpd when true; manage the config
    /// artifact but keep the daemon stopped when false.
    #[serde(default = "yes")]
    pub enabled: bool,
    /// BGP router ID (an IPv4 of this box).
    pub router_id: String,
    /// Local autonomous system number.
    pub local_as: u32,
    /// Let bgpd install learned routes into the kernel FIB (default
    /// true — bgpd's own default).
    #[serde(default = "yes")]
    pub fib_update: bool,
    /// Neighbors (sessions to configure).
    #[serde(default)]
    pub neighbors: Vec<BgpdNeighbor>,
    /// Prefixes to originate (`network` statements).
    #[serde(default)]
    pub networks: Vec<String>,
    /// Raw policy surface (v0.11): defines + filter rules, `bgpd -n`
    /// gated. See BgpdPolicy.
    #[serde(default)]
    pub policy: BgpdPolicy,
}

/// One BGP neighbor (`[[bgpd.neighbors]]`). deny_unknown_fields: a
/// key placed after a `[[bgpd.neighbors]]` table in TOML lands on the
/// NEIGHBOR, not [bgpd] — silently dropped keys (a config that looks
/// right but does nothing) must fail the load instead.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BgpdNeighbor {
    /// Neighbor address (IPv4 for v0.10).
    pub remote: String,
    pub remote_as: u32,
    #[serde(default)]
    pub description: Option<String>,
    /// Optional TCP-MD5 neighbor key, referenced from the secret
    /// store; the file must contain a HEX string (bgpd parses
    /// `tcp md5sig key` as hex — even length, hex digits only).
    #[serde(default)]
    pub md5_key_file: Option<String>,
    /// eBGP multihop TTL (omit for directly connected peers).
    #[serde(default)]
    pub multihop: Option<u32>,
    /// Source address for the session (needed for multihop or
    /// shared-transfer networks).
    #[serde(default)]
    pub local_address: Option<String>,
    /// Act as an RFC 4456 route-reflector for this neighbor
    /// (`route-reflector` clause; the optional cluster ID stays
    /// unmodeled — the BGP ID is used, per bgpd.conf(5)).
    #[serde(default)]
    pub route_reflector: bool,
    /// Route-reflector cluster ID (bgpd.conf(5): "An optional cluster
    /// ID can be specified; otherwise the BGP ID will be used").
    /// An IPv4; only meaningful with route_reflector = true.
    #[serde(default)]
    pub cluster_id: Option<String>,
    /// TCP-MD5 secret in the PASSWORD form: bgpd.conf(5) accepts
    /// `tcp md5sig password <secret>` alongside the hex `key` form.
    /// The referenced secret file may hold any printable passphrase
    /// (not hex-checked). Exactly one of md5_key_file /
    /// md5_password_file.
    #[serde(default)]
    pub md5_password_file: Option<String>,
    /// Raw neighbor-block clauses (v0.11.1) — the long tail of bgpd
    /// neighbor options (max-prefix, announce, holdtime, add-path,
    /// per-neighbor allow/deny filter rules, ...): one clause per
    /// entry, `bgpd -n` gated, same lexeme discipline as
    /// [bgpd.policy]. Clauses owned by the typed fields (remote-as,
    /// descr, local-address, multihop, route-reflector) and any
    /// md5sig secret are rejected at load time.
    #[serde(default)]
    pub extra: Vec<String>,
}

/// Validate and normalize a MAC address ("aa:bb:cc:dd:ee:ff").
///
/// Under feature `spark-core` (default ON) the ACCEPT/REJECT decision
/// and the normalized image come from the GNATprove-proved core
/// (Omnid.Valid.Valid_Mac via the C ABI); on any boundary error the
/// retained Rust reference runs instead.
pub fn valid_mac(s: &str) -> Option<String> {
    #[cfg(feature = "spark-core")]
    {
        match crate::spark_glue::valid_mac(s) {
            Some(Some(t)) => return Some(t),
            // Proved reject — decision final, no fallback.
            Some(None) => return None,
            None => {} // outside the proved domain — reference path
        }
    }
    valid_mac_rust(s)
}

/// v1.x reference implementation, retained VERBATIM: the fallback and
/// the live oracle for the spark-core differential (see the
/// feature-gated tests below and spark-core/README.md).
fn valid_mac_rust(s: &str) -> Option<String> {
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

/// Strict IPv6 literal via the std parser (full and compressed forms,
/// v4-mapped tails; no scope zones — bgpd(8) neighbor addresses take
/// none). Used for [bgpd] neighbors and local addresses (v0.11.1).
pub fn parse_ipv6(s: &str) -> Option<std::net::Ipv6Addr> {
    s.parse().ok()
}

/// IPv4 or IPv6 literal (bgpd(8) accepts both for neighbors).
pub fn valid_ip46(s: &str) -> bool {
    parse_ipv4(s).is_some() || parse_ipv6(s).is_some()
}

/// "a.b.c.d:port" or "hostname:port" (WireGuard peer endpoint form,
/// v0.8.0: the host may be an IPv4 address or a resolvable hostname —
/// wg(8) resolves it via getaddrinfo at apply time under the parent's
/// pledge/unveil set; the kernel stores the resolved address).
///
/// Under feature `spark-core` (default ON) the decision comes from the
/// proved core. v2.0 liberty L1 SHIPS LIVE here: the core's strict
/// port grammar rejects the '+5'/'05' forms and its strict IPv4 host
/// grammar rejects '+1.2.3.4' — v1.x u32::from_str accepted all three;
/// the feature-gated tests assert those divergences against goldens.
pub fn parse_endpoint(s: &str) -> Option<(String, u16)> {
    #[cfg(feature = "spark-core")]
    {
        match crate::spark_glue::parse_endpoint(s) {
            Some(Some((colon, port))) => {
                // colon = 0-based byte offset of the LAST ':'; the
                // host is the ORIGINAL text before it (v1 semantics).
                return Some((s[..colon].to_string(), port));
            }
            // Proved reject — decision final (the L1 divergences are
            // the point, not a fallback case).
            Some(None) => return None,
            None => {} // outside the proved domain — reference path
        }
    }
    parse_endpoint_rust(s)
}

/// v1.x reference implementation, retained VERBATIM except one
/// internal callee swap (valid_hostname → valid_hostname_rust, so the
/// reference oracle stays pure Rust): the fallback and the live
/// oracle for the spark-core differential.
fn parse_endpoint_rust(s: &str) -> Option<(String, u16)> {
    let (host, port) = s.rsplit_once(':')?;
    if parse_ipv4(host).is_none() && !valid_hostname_rust(host) {
        return None;
    }
    let p: u32 = port.parse().ok()?;
    if p == 0 || p > 65535 {
        return None;
    }
    Some((host.to_string(), p as u16))
}

/// Is an endpoint host an IPv4 literal (vs a resolvable hostname)?
/// Hostname-configured peers verify by port only — the kernel holds
/// the last-resolved address, which legitimately moves (dynamic DNS).
pub fn endpoint_host_is_ip(s: &str) -> bool {
    parse_ipv4(s).is_some()
}

/// RFC 1123-ish hostname: alnum-start/end labels (max 63) separated by
/// dots, letters/digits/hyphen inside, 1..=253 bytes total. Single
/// labels are allowed (resolver search domains apply). Used for wg
/// peer endpoint hosts and unbound DoT TLS server names — both flow
/// into exec'd argv (no shell), so the charset also bounds argv.
///
/// Under feature `spark-core` (default ON) the decision comes from
/// the proved core (Omnid.Valid.Valid_Hostname).
pub fn valid_hostname(s: &str) -> bool {
    #[cfg(feature = "spark-core")]
    {
        if let Some(ok) = crate::spark_glue::valid_hostname(s) {
            return ok;
        }
    }
    valid_hostname_rust(s)
}

/// v1.x reference implementation, retained VERBATIM: the fallback and
/// the live oracle for the spark-core differential.
fn valid_hostname_rust(s: &str) -> bool {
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

/// Shared lexeme discipline for every raw per-daemon surface (bgpd
/// policy defines/rules, bgpd neighbor extras, iked globals/policy
/// extras): single line, printable ASCII, 1..=512 bytes, no
/// comments. `secret_word` additionally bans a secret-bearing keyword
/// anywhere in the line (None = no per-line secret ban here).
pub(crate) fn raw_line_lexeme(line: &str, what: &str, secret_word: Option<&str>) -> Result<(), String> {
    if line.is_empty() || line.len() > 512 {
        return Err(format!("{}: must be 1..=512 bytes (got {})", what, line.len()));
    }
    if line.contains('\n') || line.contains('\r') {
        return Err(format!("{}: one statement per entry (no embedded newlines)", what));
    }
    if !line.chars().all(|c| c.is_ascii_graphic() || c == ' ') {
        return Err(format!("{}: printable ASCII only", what));
    }
    if line.starts_with('#') || line.starts_with('-') {
        return Err(format!("{}: no comment or dash-leading lines", what));
    }
    if let Some(w) = secret_word {
        if line.contains(w) {
            return Err(format!(
                "{}: the {:?} keyword is banned in raw lines — secrets travel via the secret store only",
                what, w
            ));
        }
    }
    Ok(())
}

/// Validate one raw bgpd policy line (v0.11, [bgpd.policy]). The
/// discipline: single line, printable ASCII, bounded; no comments.
/// `bgpd -n` is the semantic gate — this is the load-time front line
/// so a bad line fails with a clean error instead of mid-commit, per
/// the house rule (audit M9). Ownership beyond syntax:
/// - `neighbor` / `AS` / `router-id` / `network` / `fib-update`
///   first-tokens are owned by the typed sections (defines only).
pub fn bgpd_raw_line_check(line: &str, is_rule: bool) -> Result<(), String> {
    // TCP-MD5 secrets can appear in neighbor AND rtr blocks in
    // bgpd.conf; the secret store is the only path.
    raw_line_lexeme(line, "bgpd raw line", Some("md5sig"))?;
    let first = line.split_whitespace().next().unwrap_or("");
    if is_rule {
        // bgpd.conf(5) FILTER: the actions are allow, deny and match.
        if !matches!(first, "allow" | "deny" | "match") {
            return Err(format!(
                "bgpd.policy rules must start with allow|deny|match (bgpd.conf(5) FILTER), got {:?}",
                first
            ));
        }
    } else if matches!(first, "neighbor" | "AS" | "router-id" | "network" | "fib-update") {
        return Err(format!(
            "bgpd.policy defines: {:?} is owned by the typed [bgpd] sections",
            first
        ));
    }
    Ok(())
}

/// Validate one raw iked global line ([iked].globals): lexeme
/// discipline; `user` (EAP plaintext credentials), `psk` (secret
/// store only), `include` (single source of truth) and `ikev2`
/// (policies are typed) are banned first-tokens.
pub fn iked_global_check(line: &str) -> Result<(), String> {
    raw_line_lexeme(line, "iked globals", None)?;
    let first = line.split_whitespace().next().unwrap_or("");
    if matches!(first, "user" | "psk" | "include" | "ikev2") {
        return Err(format!(
            "iked.globals: {:?} is not allowed as a raw global (user/psk are secrets — use the secret store; policies are typed)",
            first
        ));
    }
    Ok(())
}

/// Validate one raw iked policy clause (policies[].extra): lexeme
/// discipline plus the `psk` secret ban (the secret store is the only
/// PSK path), and a POSITIVE first-token list — iked.conf(5) is
/// strictly positional (parse.y ikev2rule), so only clauses with a
/// known grammar position are accepted; the adapter buckets and
/// orders them. Typed clauses (ikev2/from/to/local/peer/srcid/dstid/
/// proto) are excluded by the same list.
pub fn iked_extra_check(line: &str) -> Result<(), String> {
    raw_line_lexeme(line, "iked policy clause", Some("psk"))?;
    let first = line.split_whitespace().next().unwrap_or("");
    if !matches!(first, "ikesa" | "childsa" | "lifetime" | "config" | "iface" | "tag" | "tap") {
        return Err(format!(
            "iked.policies extra: {:?} is not a known iked policy clause position (want ikesa|childsa|lifetime|config|iface|tag|tap)",
            first
        ));
    }
    Ok(())
}

/// Resolve an iked PSK from the secret store: the file must contain
/// an even-length HEX string (iked.conf(5) keyspec — hex PSKs take the
/// `0x` prefix in the artifact; the store holds the bare hex). The
/// decoded key is bounded by iked's IKED_PSK_SIZE (1024 bytes), so the
/// hex form is 2..=2048 chars. Fail-closed at generate time.
pub fn resolve_iked_psk(f: &str) -> Result<String, String> {
    let v = read_secret_file(f)?;
    if v.len() % 2 != 0 || v.len() > 2048 {
        return Err(format!("{}: psk must be an even-length hex string of up to 2048 chars ({} got)", f, v.len()));
    }
    if !v.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("{}: psk must contain only hex digits (bare hex; the 0x prefix is added by omnid)", f));
    }
    Ok(v)
}

/// Validate one raw neighbor-block clause (v0.11.1,
/// `neighbors[].extra`): same lexeme discipline; clauses owned by the
/// typed neighbor fields are rejected so single ownership (and with
/// it managed-subset/rollback reasoning) holds. Everything else —
/// max-prefix, announce, holdtime, add-path, per-neighbor
/// allow/deny/match filter rules, ... — is passed through verbatim
/// and gated by `bgpd -n`.
pub fn bgpd_neighbor_extra_check(line: &str) -> Result<(), String> {
    raw_line_lexeme(line, "bgpd raw line", Some("md5sig"))?;
    let first = line.split_whitespace().next().unwrap_or("");
    if matches!(first, "remote-as" | "descr" | "local-address" | "multihop" | "route-reflector") {
        return Err(format!(
            "bgpd.neighbors extra: {:?} is owned by the typed neighbor fields",
            first
        ));
    }
    Ok(())
}

/// Resolve a neighbor's TCP-MD5 key from the secret store: the file
/// must contain a HEX string (bgpd parses `tcp md5sig key` as hex —
/// even length, hex digits only; "test-md5-secret" is REJECTED by
/// `bgpd -n` with "key must be of even length", VM-verified).
pub fn resolve_md5_key(f: &str) -> Result<String, String> {
    let v = read_secret_file(f)?;
    if v.is_empty() || v.len() > 128 || v.len() % 2 != 0 {
        return Err(format!("{}: md5 key must be a non-empty even-length hex string", f));
    }
    if !v.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("{}: md5 key must contain only hex digits", f));
    }
    Ok(v)
}

/// Validate md5 password CONTENT (pure, unit-testable — the same
/// split as valid_md5_content): printable graphic ASCII, no
/// quotes/backslashes (emitted inside a quoted bgpd.conf string),
/// 1..=80 bytes (the RFC 2385 key bound).
///
/// Under feature `spark-core` (default ON) the ACCEPT/REJECT decision
/// comes from the proved core (Omnid.Valid.Valid_Md5_Password). By
/// the decision-boundary contract the shell renders the error text:
/// on a proved reject the message is the retained reference's (the
/// two share the accept language exactly — no L1 liberty here — so
/// the reference's Err IS the message; a reference accept at that
/// point would be a parity bug, and the core's reject still stands).
pub fn valid_md5_password(v: &str) -> Result<(), String> {
    #[cfg(feature = "spark-core")]
    {
        match crate::spark_glue::valid_md5_password(v) {
            Some(true) => return Ok(()),
            // Result::and: reference Err(e) => Err(e); reference Ok
            // (unreachable parity bug) => fail closed on the core's
            // reject with a plain message.
            Some(false) => {
                return valid_md5_password_rust(v)
                    .and(Err("md5 password must be 1..=80 bytes".to_string()));
            }
            None => {} // outside the proved domain — reference path
        }
    }
    valid_md5_password_rust(v)
}

/// v1.x reference implementation, retained VERBATIM: the fallback and
/// the live oracle for the spark-core differential.
fn valid_md5_password_rust(v: &str) -> Result<(), String> {
    if v.is_empty() || v.len() > 80 {
        return Err("md5 password must be 1..=80 bytes".to_string());
    }
    if !v.chars().all(|c| c.is_ascii_graphic() && c != '"' && c != '\\') {
        return Err("md5 password must be printable ASCII without quotes or backslashes".to_string());
    }
    Ok(())
}

/// Resolve a neighbor's TCP-MD5 secret in the PASSWORD form
/// (bgpd.conf(5): `tcp md5sig password <secret>` — any passphrase,
/// unlike the hex-only `key` form). The secret store path is enforced
/// by read_secret_file; content by valid_md5_password.
pub fn resolve_md5_password(f: &str) -> Result<String, String> {
    let v = read_secret_file(f)?;
    valid_md5_password(&v).map_err(|e| format!("{}: {}", f, e))?;
    Ok(v)
}

/// The managed secret store (v0.9.0): 0600 files under this
/// directory, owned by the child. Config references them by path;
/// the key material never enters the config blob, the transaction
/// history, or any CLI output. Created by install.sh / Store::ensure.
pub const SECRETS_DIR: &str = "/var/omnid/secrets";

/// Validate a secret FILE NAME (the part after the directory): used
/// by the `omnid secret set/ls/rm` ops. Alphanumeric start, then
/// alnum . _ -, 1..=48 bytes, no slash, no dot-dot.
///
/// Under feature `spark-core` (default ON) the decision comes from
/// the proved core (Omnid.Valid.Valid_Secret_Name); error text is
/// rendered by the retained reference (identical accept language).
pub fn valid_secret_name(s: &str) -> Result<(), String> {
    #[cfg(feature = "spark-core")]
    {
        match crate::spark_glue::valid_secret_name(s) {
            Some(true) => return Ok(()),
            Some(false) => {
                return valid_secret_name_rust(s)
                    .and(Err(format!("bad secret name {:?}", s)));
            }
            None => {} // outside the proved domain — reference path
        }
    }
    valid_secret_name_rust(s)
}

/// v1.x reference implementation, retained VERBATIM: the fallback and
/// the live oracle for the spark-core differential.
fn valid_secret_name_rust(s: &str) -> Result<(), String> {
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
///
/// Under feature `spark-core` (default ON) the decision comes from
/// the proved core (Omnid.Valid.Valid_Secret_Path — the v1.0.2
/// traversal fence, now proved); error text is rendered by the
/// retained reference (identical accept language).
pub fn valid_secret_path(s: &str) -> Result<(), String> {
    #[cfg(feature = "spark-core")]
    {
        match crate::spark_glue::valid_secret_path(s) {
            Some(true) => return Ok(()),
            Some(false) => {
                return valid_secret_path_rust(s).and(Err(format!(
                    "secret path must be under {} (got {:?})",
                    SECRETS_DIR, s
                )));
            }
            None => {} // outside the proved domain — reference path
        }
    }
    valid_secret_path_rust(s)
}

/// v1.x reference implementation, retained VERBATIM except one
/// internal callee swap (valid_secret_name → valid_secret_name_rust,
/// so the reference oracle stays pure Rust): the fallback and the
/// live oracle for the spark-core differential.
fn valid_secret_path_rust(s: &str) -> Result<(), String> {
    let rest = s
        .strip_prefix(SECRETS_DIR)
        .and_then(|r| r.strip_prefix('/'))
        .ok_or_else(|| format!("secret path must be under {} (got {:?})", SECRETS_DIR, s))?;
    valid_secret_name_rust(rest)
}

/// Read a secret file (apply/verify context only, not check time):
/// trimmed of trailing whitespace, non-empty, bounded.
pub fn read_secret_file(path: &str) -> Result<String, String> {
    valid_secret_path(path)?;
    // v1.0.2: guarded read — a planted FIFO at a secret path must
    // fail the commit CLOSED (live-proven: it wedged the commit
    // thread instead, holding the control-plane flock).
    let content = match crate::sys::read_regfile(std::path::Path::new(path)) {
        Ok(Some(c)) => c,
        Ok(None) => {
            return Err(format!("secret file {} missing (create it with `omnid secret set`)", path))
        }
        Err(e) => return Err(e),
    };
    let t = content.trim();
    if t.is_empty() {
        return Err(format!("secret file {} is empty", path));
    }
    if t.len() > 4096 {
        return Err(format!("secret file {} too large", path));
    }
    Ok(t.to_string())
}

/// Resolve the wg interface private key: embedded value or secret
/// file (read at apply/verify time).
pub fn resolve_private_key(w: &WgCfg) -> Result<String, String> {
    match (&w.private_key, &w.private_key_file) {
        (Some(k), None) => Ok(k.clone()),
        (None, Some(p)) => read_secret_file(p),
        _ => Err("wireguard: exactly one of private_key / private_key_file required".into()),
    }
}

/// Resolve a peer preshared key (Ok(None) = no PSK configured).
pub fn resolve_psk(p: &WgPeer) -> Result<Option<String>, String> {
    match (&p.preshared_key, &p.preshared_key_file) {
        (Some(k), None) => Ok(Some(k.clone())),
        (None, Some(f)) => Ok(Some(read_secret_file(f)?)),
        (None, None) => Ok(None),
        _ => Err("peers: exactly one of preshared_key / preshared_key_file required".into()),
    }
}

/// Resolve the wireless section to a config whose wpakey holds the
/// literal value (embedded or read from the secret file). The
/// hostname.<if> artifact needs the literal; with wpakey_file the
/// value lives ONLY in the secret file and the artifact, never in
/// the config blob.
pub fn resolve_wireless(w: &WirelessCfg) -> Result<WirelessCfg, String> {
    let mut out = w.clone();
    let wpakey = match (&w.wpakey, &w.wpakey_file) {
        (Some(k), None) => k.clone(),
        (None, Some(f)) => {
            let v = read_secret_file(f)?;
            if v.len() < 8 || v.len() > 63 || !v.chars().all(|c| c.is_ascii_graphic()) {
                return Err(format!("{}: bad wpakey content (8-63 printable bytes)", f));
            }
            v
        }
        _ => return Err("wireless: exactly one of wpakey / wpakey_file required".into()),
    };
    out.wpakey = Some(wpakey);
    out.wpakey_file = None;
    Ok(out)
}

/// Does `addr` fall inside `net/plen`?
pub fn ip_in_prefix(addr: u32, net: u32, plen: u8) -> bool {
    if plen == 0 {
        return true;
    }
    let mask: u32 = if plen >= 32 { u32::MAX } else { u32::MAX << (32 - plen) };
    addr & mask == net & mask
}

/// WireGuard clone naming: "wg" + digits (wg0, wg1, ...).
///
/// Under feature `spark-core` (default ON) the decision comes from
/// the proved core (Omnid.Valid.Valid_Wg_Iface_Name).
pub fn valid_wg_iface_name(s: &str) -> bool {
    #[cfg(feature = "spark-core")]
    {
        if let Some(ok) = crate::spark_glue::valid_wg_iface_name(s) {
            return ok;
        }
    }
    valid_wg_iface_name_rust(s)
}

/// v1.x reference implementation, retained VERBATIM: the fallback and
/// the live oracle for the spark-core differential.
fn valid_wg_iface_name_rust(s: &str) -> bool {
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
///
/// Under feature `spark-core` (default ON) the decision comes from
/// the proved core (Omnid.Valid.Valid_Pf_Table_Entry); error text is
/// rendered by the retained reference (identical accept language).
pub fn valid_pf_table_entry(s: &str) -> Result<(), String> {
    #[cfg(feature = "spark-core")]
    {
        match crate::spark_glue::valid_pf_table_entry(s) {
            Some(true) => return Ok(()),
            Some(false) => {
                return valid_pf_table_entry_rust(s)
                    .and(Err(format!("bad pf table address {:?}", s)));
            }
            None => {} // outside the proved domain — reference path
        }
    }
    valid_pf_table_entry_rust(s)
}

/// v1.x reference implementation, retained VERBATIM: the fallback and
/// the live oracle for the spark-core differential.
fn valid_pf_table_entry_rust(s: &str) -> Result<(), String> {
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
///
/// Under feature `spark-core` (default ON) the decision comes from
/// the proved core (Omnid.Valid.Valid_Pf_Net); error text is
/// rendered by the retained reference (identical accept language).
pub fn valid_pf_net(s: &str) -> Result<(), String> {
    #[cfg(feature = "spark-core")]
    {
        match crate::spark_glue::valid_pf_net(s) {
            Some(true) => return Ok(()),
            Some(false) => {
                return valid_pf_net_rust(s)
                    .and(Err(format!("bad management net {:?}", s)));
            }
            None => {} // outside the proved domain — reference path
        }
    }
    valid_pf_net_rust(s)
}

/// v1.x reference implementation, retained VERBATIM: the fallback and
/// the live oracle for the spark-core differential.
fn valid_pf_net_rust(s: &str) -> Result<(), String> {
    if s.is_empty() || s.len() > 64 {
        return Err(format!("bad management net {:?}", s));
    }
    if !s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '/')) {
        return Err(format!("bad management net {:?}", s));
    }
    Ok(())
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
            // Audit M7: addresses are interpolated into the generated
            // artifact — injection-proof by charset, semantics by pfctl.
            for a in addrs {
                valid_pf_table_entry(a)?;
            }
        }
        if self.management.protect && self.management.ports.is_empty() {
            return Err("management.protect is true but no ports configured".into());
        }
        // Audit M7: nets go into the injected management-protection rule.
        for n in &self.management.nets {
            valid_pf_net(n)?;
        }
        for (name, icfg) in &self.interfaces {
            if name.is_empty() || name.len() > 15 || !name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()) {
                return Err(format!("invalid interface name {:?}", name));
            }
            // Audit M9: interface descriptions reach ifconfig argv —
            // the same argv-injection rules the parent enforces
            // (privsep::valid_desc, one implementation), checked here
            // so a bad value fails load instead of mid-commit.
            if let Some(d) = &icfg.description {
                crate::privsep::valid_desc(d)
                    .map_err(|_| format!("interfaces.{}: bad description", name))?;
            }
            if icfg.dhcp && !icfg.ips.is_empty() {
                return Err(format!(
                    "interfaces.{}: dhcp = true requires empty ips (the DHCP address is volatile and owned by dhcpleased)",
                    name
                ));
            }
            if let Some(w) = &icfg.wireless {
                // v0.7.2: wireless is applied at BOOT via the managed
                // /etc/hostname.<if> artifact (netstart) — the wpakey
                // never crosses the runtime RPC or any argv. netstart
                // tokenizes hostname.if lines on raw whitespace (no
                // quote processing — parse_hn_line $_line), so an nwid
                // may NOT contain spaces; wpakey never could.
                let nwid_ok = !w.nwid.is_empty()
                    && w.nwid.len() <= 32
                    && !w.nwid.starts_with('-')
                    && w.nwid.chars().all(|c| c.is_ascii_graphic());
                if !nwid_ok {
                    return Err(format!("interfaces.{}.wireless: bad nwid (1-32 printable bytes, no spaces)", name));
                }
                // v0.9.0: wpakey may be embedded or referenced from
                // the secret store — exactly one of the two. The file
                // form keeps the passphrase out of the config blob
                // and history entirely.
                match (&w.wpakey, &w.wpakey_file) {
                    (Some(k), None) => {
                        let key_ok = k.len() >= 8 && k.len() <= 63 && k.chars().all(|c| c.is_ascii_graphic());
                        if !key_ok {
                            return Err(format!("interfaces.{}.wireless: bad wpakey (8-63 printable bytes)", name));
                        }
                    }
                    (None, Some(f)) => {
                        if let Err(e) = valid_secret_path(f) {
                            return Err(format!("interfaces.{}.wireless: {}", name, e));
                        }
                    }
                    _ => {
                        return Err(format!(
                            "interfaces.{}.wireless: exactly one of wpakey / wpakey_file required",
                            name
                        ));
                    }
                }
                if w.chan == 0 || w.chan > 255 {
                    return Err(format!("interfaces.{}.wireless: bad chan {}", name, w.chan));
                }
                if let Some(m) = &w.mode {
                    if m.is_empty() || m.len() > 8 || !m.chars().all(|c| c.is_ascii_alphanumeric()) {
                        return Err(format!("interfaces.{}.wireless: bad mode {:?}", name, m));
                    }
                }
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
            match (&route.gateway, &route.interface) {
                (Some(g), None) => {
                    if parse_ipv4(g).is_none() {
                        return Err(format!("routing.static {}: bad gateway {:?}", prefix, g));
                    }
                }
                (None, Some(ifn)) => {
                    if ifn.is_empty()
                        || ifn.len() > 15
                        || !ifn.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
                    {
                        return Err(format!("routing.static {}: bad interface name {:?}", prefix, ifn));
                    }
                }
                _ => {
                    return Err(format!(
                        "routing.static {}: exactly one of gateway or interface required",
                        prefix
                    ));
                }
            }
            let _ = ap.prefix; // /32 allowed (host routes, -host form)
        }
        for (name, w) in &self.wireguard {
            if !valid_wg_iface_name(name) {
                return Err(format!("wireguard: bad interface name {:?} (expected wgN)", name));
            }
            if !self.interfaces.contains_key(name) {
                return Err(format!(
                    "wireguard.{}: no matching [interfaces.{}] section (existence and addresses are managed there; add it with create = true)",
                    name, name
                ));
            }
            // v0.9.0: private_key embedded or private_key_file —
            // exactly one. check() validates the PATH only for the
            // file form (existence/content fail-closed at apply).
            match (&w.private_key, &w.private_key_file) {
                (Some(k), None) => {
                    if !valid_wg_key(k) {
                        return Err(format!("wireguard.{}: bad private key (want 44-char base64, 32 bytes)", name));
                    }
                }
                (None, Some(f)) => {
                    if let Err(e) = valid_secret_path(f) {
                        return Err(format!("wireguard.{}: {}", name, e));
                    }
                }
                _ => {
                    return Err(format!(
                        "wireguard.{}: exactly one of private_key / private_key_file required",
                        name
                    ));
                }
            }
            // A peer whose public key equals the interface's OWN public key
            // is silently dropped by the kernel (VM-verified on 8.0: wg(8)
            // and even ifconfig exit 0 with no error) — reject it here so
            // it surfaces as a clean load error, not a verify-time mystery.
            // (For the file form the value is unavailable at check time;
            // the wg adapter re-checks after resolving the key.)
            if let Some(k) = &w.private_key {
                if let Some(own_pub) = crate::crypto::wg_public_from_private(k) {
                    for (i, peer) in w.peers.iter().enumerate() {
                        if peer.public_key == own_pub {
                            return Err(format!(
                                "wireguard.{}.peers[{}]: peer public key equals the interface's own public key (self-peer; the kernel drops it)",
                                name, i
                            ));
                        }
                    }
                }
            }
            if let Some(p) = w.listen_port {
                if p == 0 {
                    return Err(format!("wireguard.{}: listen_port must be 1-65535", name));
                }
            }
            let mut seen: Vec<&str> = Vec::new();
            for (i, peer) in w.peers.iter().enumerate() {
                if !valid_wg_key(&peer.public_key) {
                    return Err(format!("wireguard.{}.peers[{}]: bad public key", name, i));
                }
                if seen.contains(&peer.public_key.as_str()) {
                    return Err(format!("wireguard.{}.peers[{}]: duplicate public key", name, i));
                }
                seen.push(&peer.public_key);
                if peer.allowed_ips.is_empty() {
                    return Err(format!("wireguard.{}.peers[{}]: at least one allowed_ips entry required", name, i));
                }
                for aip in &peer.allowed_ips {
                    match parse_addr_prefix(aip) {
                        Some(ap) if ap.prefix <= 32 => {}
                        _ => return Err(format!("wireguard.{}.peers[{}]: bad allowed_ip {:?}", name, i, aip)),
                    }
                }
                if let Some(ep) = &peer.endpoint {
                    if parse_endpoint(ep).is_none() {
                        return Err(format!("wireguard.{}.peers[{}]: bad endpoint {:?} (want \"a.b.c.d:port\" or \"hostname:port\")", name, i, ep));
                    }
                }
                // v0.9.0: PSK embedded or referenced — exactly one
                // (or neither: no PSK at all).
                match (&peer.preshared_key, &peer.preshared_key_file) {
                    (Some(psk), None) => {
                        if !valid_wg_key(psk) {
                            return Err(format!("wireguard.{}.peers[{}]: bad preshared_key", name, i));
                        }
                    }
                    (None, Some(f)) => {
                        if let Err(e) = valid_secret_path(f) {
                            return Err(format!("wireguard.{}.peers[{}]: {}", name, i, e));
                        }
                    }
                    (None, None) => {}
                    _ => {
                        return Err(format!(
                            "wireguard.{}.peers[{}]: exactly one of preshared_key / preshared_key_file (both set)",
                            name, i
                        ));
                    }
                }
                if let Some(pka) = peer.persistent_keepalive {
                    if pka == 0 || pka > 3600 {
                        return Err(format!("wireguard.{}.peers[{}]: persistent_keepalive must be 1-3600", name, i));
                    }
                }
                if let Some(d) = &peer.description {
                    if d.is_empty() || d.len() > 128 || d.starts_with('-')
                        || !d.chars().all(|c| c.is_ascii_graphic() || c == ' ')
                    {
                        return Err(format!("wireguard.{}.peers[{}]: bad description", name, i));
                    }
                }
            }
        }
        // bgpd (v0.10.0): path/charset validation only — md5 key
        // CONTENT (hex, even length) is enforced at generate/apply
        // time via resolve_md5_key + `bgpd -n` (fail-closed), keeping
        // check() I/O-free.
        if let Some(b) = &self.bgpd {
            if parse_ipv4(&b.router_id).is_none() {
                return Err(format!("bgpd: bad router_id {:?} (want an IPv4)", b.router_id));
            }
            if b.local_as == 0 {
                return Err(format!("bgpd: bad local_as {}", b.local_as));
            }
            let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
            for (i, n) in b.neighbors.iter().enumerate() {
                if !valid_ip46(&n.remote) {
                    return Err(format!("bgpd.neighbors[{}]: bad remote address {:?} (want IPv4 or IPv6)", i, n.remote));
                }
                if n.remote_as == 0 {
                    return Err(format!("bgpd.neighbors[{}]: bad remote_as {}", i, n.remote_as));
                }
                if !seen.insert(n.remote.clone()) {
                    return Err(format!("bgpd.neighbors[{}]: duplicate neighbor {}", i, n.remote));
                }
                if let Some(d) = &n.description {
                    if d.is_empty() || d.len() > 64
                        || !d.chars().all(|c| c.is_ascii_graphic() || c == ' ')
                        || d.contains('"')
                        || d.contains('\\')
                    {
                        return Err(format!("bgpd.neighbors[{}]: bad description", i));
                    }
                }
                // TCP-MD5: exactly one of md5_key_file (hex) /
                // md5_password_file (any passphrase). Both set is a
                // config error; neither is fine.
                match (&n.md5_key_file, &n.md5_password_file) {
                    (Some(k), None) => {
                        if let Err(e) = valid_secret_path(k) {
                            return Err(format!("bgpd.neighbors[{}]: {}", i, e));
                        }
                    }
                    (None, Some(p)) => {
                        if let Err(e) = valid_secret_path(p) {
                            return Err(format!("bgpd.neighbors[{}]: {}", i, e));
                        }
                    }
                    (None, None) => {}
                    (Some(_), Some(_)) => {
                        return Err(format!(
                            "bgpd.neighbors[{}]: exactly one of md5_key_file / md5_password_file (both set)",
                            i
                        ));
                    }
                }
                if let Some(t) = n.multihop {
                    if t == 0 || t > 255 {
                        return Err(format!("bgpd.neighbors[{}]: multihop must be 1-255", i));
                    }
                }
                if let Some(a) = &n.local_address {
                    if !valid_ip46(a) {
                        return Err(format!("bgpd.neighbors[{}]: bad local_address {:?} (want IPv4 or IPv6)", i, a));
                    }
                }
                if let Some(cid) = &n.cluster_id {
                    if parse_ipv4(cid).is_none() {
                        return Err(format!("bgpd.neighbors[{}]: bad cluster_id {:?} (want an IPv4)", i, cid));
                    }
                    if !n.route_reflector {
                        return Err(format!(
                            "bgpd.neighbors[{}]: cluster_id is only meaningful with route_reflector = true",
                            i
                        ));
                    }
                }
                for (j, e) in n.extra.iter().enumerate() {
                    bgpd_neighbor_extra_check(e).map_err(|err| format!("bgpd.neighbors[{}].extra[{}]: {}", i, j, err))?;
                }
            }
            for (i, p) in b.networks.iter().enumerate() {
                if parse_addr_prefix(p).is_none() {
                    return Err(format!("bgpd.networks[{}]: bad prefix {:?}", i, p));
                }
            }
            // v0.11 raw policy surface: ownership + secret-path checks
            // at load time (clean errors, audit M9); `bgpd -n` remains
            // the semantic gate at commit time.
            for (i, d) in b.policy.defines.iter().enumerate() {
                bgpd_raw_line_check(d, false).map_err(|e| format!("bgpd.policy.defines[{}]: {}", i, e))?;
            }
            for (i, r) in b.policy.rules.iter().enumerate() {
                bgpd_raw_line_check(r, true).map_err(|e| format!("bgpd.policy.rules[{}]: {}", i, e))?;
            }
        }
        // iked (v0.12.0): path/charset validation only — PSK CONTENT
        // (even-length hex) is enforced at generate/apply time via
        // resolve_psk + `iked -n` (fail-closed), keeping check()
        // I/O-free.
        if let Some(i) = &self.iked {
            for (j, g) in i.globals.iter().enumerate() {
                iked_global_check(g).map_err(|e| format!("iked.globals[{}]: {}", j, e))?;
            }
            let mut names: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
            // iked.conf(5) selector forms: CIDR, hostnames, interface
            // and group names, any, dynamic — bounded charset, `iked -n`
            // is the semantic gate.
            let selector_ok = |s: &str| -> Result<(), String> {
                if s.is_empty() || s.len() > 64 || s.starts_with('-') {
                    return Err(format!("bad selector {:?}", s));
                }
                if !s
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '/' | '-' | '_'))
                {
                    return Err(format!("bad selector {:?}", s));
                }
                Ok(())
            };
            for (k, pol) in i.policies.iter().enumerate() {
                if pol.name.is_empty()
                    || pol.name.len() > 64
                    || !pol.name.chars().all(|c| c.is_ascii_graphic() && c != '"')
                {
                    return Err(format!("iked.policies[{}]: bad name {:?}", k, pol.name));
                }
                if !names.insert(pol.name.clone()) {
                    return Err(format!("iked.policies[{}]: duplicate policy name {:?}", k, pol.name));
                }
                match &pol.proto {
                    Some(p) if p != "esp" && p != "ah" => {
                        return Err(format!("iked.policies[{}]: proto must be \"esp\" or \"ah\"", k));
                    }
                    _ => {}
                }
                selector_ok(&pol.from).map_err(|e| format!("iked.policies[{}]: from: {}", k, e))?;
                selector_ok(&pol.to).map_err(|e| format!("iked.policies[{}]: to: {}", k, e))?;
                for field in ["local", "peer", "srcid", "dstid"] {
                    let v = match field {
                        "local" => &pol.local,
                        "peer" => &pol.peer,
                        "srcid" => &pol.srcid,
                        _ => &pol.dstid,
                    };
                    if let Some(v) = v {
                        selector_ok(v).map_err(|e| format!("iked.policies[{}]: {}: {}", k, field, e))?;
                    }
                }
                if let Some(f) = &pol.psk_file {
                    if let Err(e) = valid_secret_path(f) {
                        return Err(format!("iked.policies[{}]: {}", k, e));
                    }
                }
                for (j, e) in pol.extra.iter().enumerate() {
                    iked_extra_check(e).map_err(|err| format!("iked.policies[{}].extra[{}]: {}", k, j, err))?;
                }
            }
        }
        if let Some(d) = &self.dhcpd {
            if d.enabled {
                if d.listen.is_empty() {
                    return Err("dhcpd: enabled but no listen interfaces configured".into());
                }
                if d.subnets.is_empty() {
                    return Err("dhcpd: enabled but no subnets configured".into());
                }
            }
            for ifn in &d.listen {
                if ifn.is_empty() || ifn.len() > 15 || !ifn.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()) {
                    return Err(format!("dhcpd: bad listen interface {:?}", ifn));
                }
            }
            if let Some(dom) = &d.domain {
                if dom.is_empty() || dom.len() > 128
                    || !dom.chars().all(|c| c.is_ascii_graphic() && c != '"' && c != '\\' && c != '\'' && !c.is_ascii_whitespace())
                {
                    return Err(format!("dhcpd: bad domain {:?}", dom));
                }
            }
            for ns in &d.dns {
                if parse_ipv4(ns).is_none() {
                    return Err(format!("dhcpd: bad dns server {:?}", ns));
                }
            }
            if let (Some(a), Some(b)) = (d.default_lease_time, d.max_lease_time) {
                if a < 10 || b < 10 || a > b {
                    return Err("dhcpd: lease times must be >= 10 and default <= max".into());
                }
            }
            for (prefix, sub) in &d.subnets {
                let ap = parse_addr_prefix(prefix)
                    .ok_or_else(|| format!("dhcpd.subnets: bad prefix {:?}", prefix))?;
                let net = parse_ipv4(&ap.addr).unwrap_or(0);
                // v0.8.0: shared-network membership name.
                if let Some(sn) = &sub.shared_network {
                    if sn.is_empty()
                        || sn.len() > 24
                        || !sn.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
                        || sn.starts_with('-')
                        || sn.ends_with('-')
                    {
                        return Err(format!("dhcpd.subnets {}: bad shared_network name {:?}", prefix, sn));
                    }
                }
                if let Some(r) = &sub.router {
                    match parse_ipv4(r) {
                        Some(ip) if ip_in_prefix(ip, net, ap.prefix) => {}
                        _ => return Err(format!("dhcpd.subnets {}: router {} not inside the subnet", prefix, r)),
                    }
                }
                for ns in &sub.dns {
                    if parse_ipv4(ns).is_none() {
                        return Err(format!("dhcpd.subnets {}: bad dns server {:?}", prefix, ns));
                    }
                }
                if !sub.range.is_empty() {
                    if sub.range.len() != 2 {
                        return Err(format!("dhcpd.subnets {}: range needs exactly two addresses", prefix));
                    }
                    let (lo, hi) = (parse_ipv4(&sub.range[0]), parse_ipv4(&sub.range[1]));
                    match (lo, hi) {
                        (Some(a), Some(b)) if a <= b && ip_in_prefix(a, net, ap.prefix) && ip_in_prefix(b, net, ap.prefix) => {}
                        (Some(_), Some(_)) => {
                            return Err(format!("dhcpd.subnets {}: range endpoints not inside the subnet", prefix))
                        }
                        _ => return Err(format!("dhcpd.subnets {}: bad range addresses", prefix)),
                    }
                }
            }
            let mut seen_macs: Vec<String> = Vec::new();
            let mut seen_addrs: Vec<&str> = Vec::new();
            for (name, host) in &d.hosts {
                if name.is_empty()
                    || name.len() > 64
                    || !name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
                {
                    return Err(format!("dhcpd.hosts: bad host name {:?}", name));
                }
                let mac = valid_mac(&host.mac)
                    .ok_or_else(|| format!("dhcpd.hosts {}: bad MAC {:?}", name, host.mac))?;
                // dhcpd accepts mixed-case hex; `mac` (normalized) is
                // used for the duplicate check only.
                if seen_macs.contains(&mac) {
                    return Err(format!("dhcpd.hosts {}: duplicate MAC {}", name, mac));
                }
                seen_macs.push(mac);
                if seen_addrs.contains(&host.address.as_str()) {
                    return Err(format!("dhcpd.hosts {}: duplicate address {}", name, host.address));
                }
                seen_addrs.push(&host.address);
                match parse_ipv4(&host.address) {
                    Some(ip) => {
                        let inside = d
                            .subnets
                            .keys()
                            .any(|p| match parse_addr_prefix(p) {
                                Some(ap) => {
                                    ip_in_prefix(ip, parse_ipv4(&ap.addr).unwrap_or(0), ap.prefix)
                                }
                                None => false,
                            });
                        if !inside {
                            return Err(format!(
                                "dhcpd.hosts {}: address {} is outside every configured subnet",
                                name, host.address
                            ));
                        }
                    }
                    None => {
                        return Err(format!("dhcpd.hosts {}: bad address {:?}", name, host.address));
                    }
                }
            }
        }
        if let Some(d) = &self.unbound {
            if d.enabled {
                if d.forwarders.is_empty() {
                    return Err("unbound: enabled but no forwarders configured".into());
                }
            }
            for ifn in &d.listen {
                if ifn.is_empty() || ifn.len() > 15 || !ifn.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()) {
                    return Err(format!("unbound: bad listen interface {:?}", ifn));
                }
                if ifn == "lo" {
                    return Err("unbound: listen interface 'lo' is not addressable; use the always-present loopback listener".into());
                }
            }
            for net in &d.access {
                if parse_addr_prefix(net).is_none() {
                    return Err(format!("unbound: bad access net {:?}", net));
                }
            }
            for fw in &d.forwarders {
                // "ip" or "ip#tls-name" (DoT)
                let (ip, tls) = match fw.split_once('#') {
                    Some((i, t)) => (i, Some(t)),
                    None => (fw.as_str(), None),
                };
                if parse_ipv4(ip).is_none() {
                    return Err(format!("unbound: bad forwarder {:?}", fw));
                }
                if let Some(t) = tls {
                    if !valid_hostname(t) {
                        return Err(format!("unbound: bad forwarder TLS name {:?} in {:?}", t, fw));
                    }
                } else if d.tls_upstream {
                    return Err(format!(
                        "unbound: tls_upstream requires a #tls-name on every forwarder (no name = no certificate validation): {:?}",
                        fw
                    ));
                }
            }
            let mut zones: Vec<String> = Vec::new();
            for (name, addr) in &d.records {
                let ok = !name.is_empty()
                    && name.len() <= 255
                    && !name.starts_with('.')
                    && !name.ends_with('.')
                    && name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.'))
                    && !name.contains("..")
                    && name.split('.').count() >= 2;
                if !ok {
                    return Err(format!("unbound.records: bad FQDN {:?}", name));
                }
                if parse_ipv4(addr).is_none() {
                    return Err(format!("unbound.records {}: bad address {:?}", name, addr));
                }
                // zone = last two labels
                let labels: Vec<&str> = name.split('.').collect();
                let zone = labels[labels.len() - 2..].join(".");
                if !zones.contains(&zone) {
                    zones.push(zone);
                }
            }
        }
        if !self.sysctl.is_empty() {
            for (name, value) in &self.sysctl {
                // v0.6.1: arbitrary sysctl entries. Names and values
                // are validated by the SAME lexical rules the parent's
                // request validator and the unpledged setter enforce
                // (privsep::valid_sysctl_name/value — one
                // implementation). Existence is NOT structural: the
                // adapter validate() reads every knob back live
                // through the setter at commit time.
                if let Err(e) = crate::privsep::valid_sysctl_name(name) {
                    return Err(format!("sysctl: {}", e));
                }
                if let Err(e) = crate::privsep::valid_sysctl_value(value) {
                    return Err(format!("sysctl {}: {}", name, e));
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
            wireguard: BTreeMap::new(),
            dhcpd: None,
            unbound: None,
            bgpd: None,
            iked: None,
            sysctl: BTreeMap::new(),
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
    fn route_form_validation() {
        // both gateway and interface -> rejected
        let c = Config::parse("[routing.static]\n\"10.0.0.0/24\" = { gateway = \"1.2.3.4\", interface = \"wg0\" }\n").unwrap();
        assert!(c.check().is_err());
        // neither -> rejected
        let c = Config::parse("[routing.static]\n\"10.0.0.0/24\" = { }\n").unwrap();
        assert!(c.check().is_err());
        // bad interface name -> rejected
        let c = Config::parse("[routing.static]\n\"10.0.0.0/24\" = { interface = \"wg0;rm\" }\n").unwrap();
        assert!(c.check().is_err());
        // /32 host routes are ALLOWED (v0.4.1)
        let c = Config::parse("[routing.static]\n\"10.0.0.5/32\" = { gateway = \"1.2.3.4\" }\n").unwrap();
        c.check().unwrap();
        // /32 interface routes are ALLOWED
        let c = Config::parse("[routing.static]\n\"10.0.0.5/32\" = { interface = \"wg0\" }\n").unwrap();
        c.check().unwrap();
    }

    // ---- v0.4.1 ----

    #[test]
    fn dhcpd_host_validation() {
        let base = "[dhcpd]\nenabled = true\nlisten = [\"vether0\"]\n[dhcpd.subnets.\"10.10.0.0/24\"]\n";
        // good reservation
        let t = format!("{}[dhcpd.hosts.\"printer\"]\nmac = \"aa:bb:cc:dd:ee:ff\"\naddress = \"10.10.0.50\"\n", base);
        Config::parse(&t).unwrap().check().unwrap();
        // address outside every subnet
        let t = format!("{}[dhcpd.hosts.\"x\"]\nmac = \"aa:bb:cc:dd:ee:ff\"\naddress = \"192.168.1.50\"\n", base);
        assert!(Config::parse(&t).unwrap().check().is_err());
        // bad MAC
        let t = format!("{}[dhcpd.hosts.\"x\"]\nmac = \"aa:bb:cc\"\naddress = \"10.10.0.50\"\n", base);
        assert!(Config::parse(&t).unwrap().check().is_err());
        // duplicate MAC (case-insensitive)
        let t = format!("{}[dhcpd.hosts.\"a\"]\nmac = \"AA:BB:CC:DD:EE:FF\"\naddress = \"10.10.0.50\"\n[dhcpd.hosts.\"b\"]\nmac = \"aa:bb:cc:dd:ee:ff\"\naddress = \"10.10.0.51\"\n", base);
        assert!(Config::parse(&t).unwrap().check().is_err());
        // duplicate address
        let t = format!("{}[dhcpd.hosts.\"a\"]\nmac = \"aa:bb:cc:dd:ee:01\"\naddress = \"10.10.0.50\"\n[dhcpd.hosts.\"b\"]\nmac = \"aa:bb:cc:dd:ee:02\"\naddress = \"10.10.0.50\"\n", base);
        assert!(Config::parse(&t).unwrap().check().is_err());
        // injection-y host name
        let t = format!("{}[dhcpd.hosts.\"x {{ bogus\"]\nmac = \"aa:bb:cc:dd:ee:ff\"\naddress = \"10.10.0.50\"\n", base);
        assert!(Config::parse(&t).unwrap().check().is_err());
    }

    #[test]
    fn mac_parsing() {
        assert_eq!(valid_mac("AA:BB:CC:DD:EE:FF").unwrap(), "aa:bb:cc:dd:ee:ff");
        assert_eq!(valid_mac("01:02:03:04:05:06").unwrap(), "01:02:03:04:05:06");
        assert!(valid_mac("aa:bb:cc:dd:ee").is_none()); // 5 parts
        assert!(valid_mac("aa:bb:cc:dd:ee:f").is_none()); // short part
        assert!(valid_mac("aa:bb:cc:dd:ee:gg").is_none()); // non-hex
        assert!(valid_mac("aabbccddeeff").is_none()); // no colons
        assert!(valid_mac("aa-bb-cc-dd-ee-ff").is_none()); // dashes
    }

    // ---- v0.5: unbound model tests ----

    #[test]
    fn parse_unbound() {
        let c = Config::parse(
            "[unbound]\nenabled = true\nlisten = [\"vether0\"]\naccess = [\"10.10.0.0/24\"]\nforwarders = [\"9.9.9.9\", \"1.1.1.1\"]\n\n[unbound.records]\n\"printer.edge.lan\" = \"10.10.0.50\"\n",
        )
        .unwrap();
        let u = c.unbound.as_ref().unwrap();
        assert!(u.enabled);
        assert_eq!(u.listen, vec!["vether0"]);
        assert_eq!(u.access, vec!["10.10.0.0/24"]);
        assert_eq!(u.forwarders, vec!["9.9.9.9", "1.1.1.1"]);
        assert_eq!(u.records["printer.edge.lan"], "10.10.0.50");
        c.check().unwrap();
    }

    #[test]
    fn unbound_validation_rejections() {
        // enabled but no forwarders
        let c = Config::parse("[unbound]\nenabled = true\nlisten = [\"vether0\"]\n").unwrap();
        assert!(c.check().is_err());
        // bad listen interface
        let c = Config::parse("[unbound]\nenabled = false\nlisten = [\"veth;rm\"]\n").unwrap();
        assert!(c.check().is_err());
        // bad access net
        let c = Config::parse("[unbound]\nenabled = false\naccess = [\"10.0.0.0/99\"]\n").unwrap();
        assert!(c.check().is_err());
        // bad forwarder
        let c = Config::parse("[unbound]\nenabled = false\nforwarders = [\"dns.example.com\"]\n").unwrap();
        assert!(c.check().is_err());
        // record with a single label (no zone derivable)
        let c = Config::parse("[unbound]\nenabled = false\n[unbound.records]\n\"printer\" = \"10.10.0.50\"\n").unwrap();
        assert!(c.check().is_err());
        // record FQDN with trailing dot
        let c = Config::parse("[unbound]\nenabled = false\n[unbound.records]\n\"printer.edge.lan.\" = \"10.10.0.50\"\n").unwrap();
        assert!(c.check().is_err());
        // injection-y record name
        let c = Config::parse("[unbound]\nenabled = false\n[unbound.records]\n\"x { junk\" = \"10.10.0.50\"\n").unwrap();
        assert!(c.check().is_err());
        // disabled + empty is fine
        let c = Config::parse("[unbound]\nenabled = false\n").unwrap();
        c.check().unwrap();
    }

    // ---- v0.6: sysctl, dhcp ifaces, wireless ----

    #[test]
    fn sysctl_validation() {
        let c = Config::parse("[sysctl]\n\"net.inet.ip.forwarding\" = \"1\"\n").unwrap();
        c.check().unwrap();
        assert_eq!(c.sysctl["net.inet.ip.forwarding"], "1");
        // v0.6.1: arbitrary (non-curated) knobs pass the structural
        // check — existence is verified live at commit time
        let c = Config::parse("[sysctl]\n\"kern.somaxconn\" = \"512\"\n").unwrap();
        c.check().unwrap();
        // string values pass (sysctl(8) applies the kernel's own type
        // parsing; read-back verification is live)
        let c = Config::parse("[sysctl]\n\"kern.hostname\" = \"r1.example.com\"\n").unwrap();
        c.check().unwrap();
        // injection-shaped name
        let c = Config::parse("[sysctl]\n\"net.inet.ip.forwarding;reboot\" = \"1\"\n").unwrap();
        assert!(c.check().is_err());
        // leading-dash value (argv discipline)
        let c = Config::parse("[sysctl]\n\"net.inet.ip.forwarding\" = \"-1\"\n").unwrap();
        assert!(c.check().is_err());
        // '=' inside a value would make the name=value split ambiguous
        let c = Config::parse("[sysctl]\n\"kern.hostname\" = \"a=b\"\n").unwrap();
        assert!(c.check().is_err());
        // space inside a value would not survive the sysctl -f boot path
        let c = Config::parse("[sysctl]\n\"kern.hostname\" = \"a b\"\n").unwrap();
        assert!(c.check().is_err());
        // single label
        let c = Config::parse("[sysctl]\n\"kern\" = \"1\"\n").unwrap();
        assert!(c.check().is_err());
        // empty label
        let c = Config::parse("[sysctl]\n\"net..forwarding\" = \"1\"\n").unwrap();
        assert!(c.check().is_err());
    }

    #[test]
    fn dhcp_iface_validation() {
        let c = Config::parse("[interfaces.em0]\ndhcp = true\nup = true\n").unwrap();
        c.check().unwrap();
        assert!(c.interfaces["em0"].dhcp);
        // dhcp with static ips is contradictory
        let c = Config::parse("[interfaces.em0]\ndhcp = true\nips = [\"10.0.0.1/24\"]\n").unwrap();
        assert!(c.check().is_err());
    }

    #[test]
    fn wireless_validation() {
        let c = Config::parse(
            "[interfaces.athn0]\nips = [\"192.168.2.1/24\"]\nup = true\n\n[interfaces.athn0.wireless]\nnwid = \"AccessPointName\"\nwpakey = \"VeryLongPassword\"\nchan = 1\nmode = \"11n\"\n",
        )
        .unwrap();
        c.check().unwrap();
        let w = c.interfaces["athn0"].wireless.as_ref().unwrap();
        assert_eq!(w.nwid, "AccessPointName");
        assert!(w.hostap); // default
        assert_eq!(w.chan, 1);
        // short wpakey
        let t = "[interfaces.athn0]\n[interfaces.athn0.wireless]\nnwid = \"x\"\nwpakey = \"short\"\nchan = 1\n";
        assert!(Config::parse(t).unwrap().check().is_err());
        // bad chan
        let t = "[interfaces.athn0]\n[interfaces.athn0.wireless]\nnwid = \"x\"\nwpakey = \"longenough\"\nchan = 0\n";
        assert!(Config::parse(t).unwrap().check().is_err());
        // injection-y mode
        let t = "[interfaces.athn0]\n[interfaces.athn0.wireless]\nnwid = \"x\"\nwpakey = \"longenough\"\nchan = 1\nmode = \"11n mediaopt\"\n";
        assert!(Config::parse(t).unwrap().check().is_err());
        // v0.7.2: nwid with a space is rejected — netstart splits
        // hostname.if lines on raw whitespace (no quote processing).
        let t = "[interfaces.athn0]\n[interfaces.athn0.wireless]\nnwid = \"my net\"\nwpakey = \"longenough\"\nchan = 1\n";
        assert!(Config::parse(t).unwrap().check().is_err());
        // v0.7.3: leading-dash nwid rejected — the live-apply path
        // refuses dash-prefixed tokens (ifconfig flag-lookalikes).
        let t = "[interfaces.athn0]\n[interfaces.athn0.wireless]\nnwid = \"-F\"\nwpakey = \"longenough\"\nchan = 1\n";
        assert!(Config::parse(t).unwrap().check().is_err());
        // hostap can be turned off explicitly
        let t = "[interfaces.athn0]\n[interfaces.athn0.wireless]\nnwid = \"x\"\nwpakey = \"longenough\"\nchan = 1\nhostap = false\n";
        Config::parse(t).unwrap().check().unwrap();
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

    // ---- v0.4: wireguard + dhcpd model tests ----

    /// RFC 7748 §6.1 Alice's private key (base64) — a real, valid
    /// WireGuard-format key so parse tests exercise real values.
    const PRIV_A: &str = "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=";

    fn wg_toml() -> String {
        format!(
            "[interfaces.wg0]\ncreate = true\n\n\
             [wireguard.wg0]\nprivate_key = \"{}\"\nlisten_port = 51820\n\n\
             [[wireguard.wg0.peers]]\npublic_key = \"{}\"\nallowed_ips = [\"10.99.1.0/24\", \"10.99.2.7/32\"]\nendpoint = \"203.0.113.10:51820\"\npersistent_keepalive = 25\n",
            PRIV_A,
            "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXd7ulHbksJ="
        )
    }

    #[test]
    fn pf_interpolated_strings_are_injection_proof() {
        // Audit M7: table addresses must not be able to escape the
        // `table <x> const { ... }` wrapper in the generated artifact.
        let c = Config::parse(
            "[firewall.tables]\nmartians = [\"192.0.2.0/24\", \"198.51.100.0/24\", \"example.com\"]\n",
        )
        .unwrap();
        c.check().unwrap();
        // IPv6 forms are legal table entries
        let c = Config::parse("[firewall.tables]\nv6 = [\"2001:db8::/32\"]\n").unwrap();
        c.check().unwrap();
        // brace/newline/space smuggling is rejected by construction
        for bad in [
            "1.2.3.4 }\\npass in quick from any",
            "10.0.0.0/8 }",
            "192.0.2.1, 198.51.100.1", // spaces are separators — one entry per string
        ] {
            let c = Config::parse(&format!("[firewall.tables]\nbad = [\"{}\"]\n", bad.replace('"', "\\\"")))
                .unwrap();
            assert!(c.check().is_err(), "table address {:?} must be rejected", bad);
        }
        // management nets land inside the injected protection rule
        let c = Config::parse("[management]\nnets = [\"10.0.0.0/8\", \"2001:db8::/32\"]\n").unwrap();
        c.check().unwrap();
        let c = Config::parse("[management]\nnets = [\"0.0.0.0/0 }\"]\n").unwrap();
        assert!(c.check().is_err());
    }

    #[test]
    fn interface_description_is_argv_validated_at_load() {
        // Audit M9: descriptions reach ifconfig argv — the parent
        // already rejected them mid-commit; the model check must
        // reject them at load time with a clean error.
        let c = Config::parse("[interfaces.lo9]\ncreate = true\ndescription = \"uplink to dc1\"\n").unwrap();
        c.check().unwrap();
        let c = Config::parse("[interfaces.lo9]\ncreate = true\ndescription = \"-F /etc/passwd\"\n").unwrap();
        assert!(c.check().is_err());
        let c = Config::parse("[interfaces.lo9]\ncreate = true\ndescription = \"line\\nbreak\"\n").unwrap();
        assert!(c.check().is_err());
    }

    #[test]
    fn parse_wireguard() {
        let c = Config::parse(&wg_toml()).unwrap();
        let w = &c.wireguard["wg0"];
        assert_eq!(w.private_key.as_deref(), Some(PRIV_A));
        assert_eq!(w.listen_port, Some(51820));
        assert_eq!(w.peers.len(), 1);
        assert_eq!(w.peers[0].allowed_ips, vec!["10.99.1.0/24", "10.99.2.7/32"]);
        assert_eq!(w.peers[0].endpoint.as_deref(), Some("203.0.113.10:51820"));
        c.check().unwrap();
    }

    #[test]
    fn wireguard_requires_matching_interface_section() {
        let t = wg_toml().replace("[interfaces.wg0]\ncreate = true\n\n", "");
        let c = Config::parse(&t).unwrap();
        assert!(c.check().is_err());
    }

    #[test]
    fn wireguard_rejects_bad_names_keys_endpoints() {
        // non-wgN name
        let t = wg_toml().replace("wireguard.wg0", "wireguard.wlan0").replace("interfaces.wg0", "interfaces.wlan0");
        assert!(Config::parse(&t).unwrap().check().is_err());
        // bad private key
        let t = wg_toml().replace(PRIV_A, "not-a-key!!");
        assert!(Config::parse(&t).unwrap().check().is_err());
        // bad endpoint (still rejected: not an IP and not a hostname)
        let t = wg_toml().replace("203.0.113.10:51820", "vpn.example.com:5182 0");
        assert!(Config::parse(&t).unwrap().check().is_err());
        // (hostname endpoints are ALLOWED since v0.8.0 — the
        // hostname_endpoint_semantics test in the wg adapter covers
        // the accept path and the port-only verify semantics)
        // empty allowed_ips
        let t = wg_toml().replace("allowed_ips = [\"10.99.1.0/24\", \"10.99.2.7/32\"]", "allowed_ips = []");
        assert!(Config::parse(&t).unwrap().check().is_err());
        // duplicate peers
        let t = format!("{}\n[[wireguard.wg0.peers]]\npublic_key = \"dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXd7ulHbksJ=\"\nallowed_ips = [\"10.1.0.0/16\"]\n", wg_toml());
        assert!(Config::parse(&t).unwrap().check().is_err());
        // keepalive out of range
        let t = wg_toml().replace("persistent_keepalive = 25", "persistent_keepalive = 9999");
        assert!(Config::parse(&t).unwrap().check().is_err());
    }

    #[test]
    fn wireguard_rejects_self_peer() {
        // A peer whose public key equals the interface's own derived
        // public key is silently dropped by the kernel (VM-verified:
        // wg(8) exits 0 with no peer installed) — model::check must
        // reject it with a clean error instead.
        let mut c = Config::parse(&wg_toml()).unwrap();
        let own = crate::crypto::wg_public_from_private(
            c.wireguard["wg0"].private_key.as_deref().unwrap_or(""),
        )
        .unwrap();
        c.wireguard.get_mut("wg0").unwrap().peers[0].public_key = own;
        let err = c.check().unwrap_err();
        assert!(err.contains("self-peer"), "want self-peer error, got: {}", err);
    }

    #[test]
    fn parse_dhcpd() {
        let t = "\
[dhcpd]
enabled = true
listen = [\"vether0\"]
domain = \"edge.test\"
dns = [\"10.10.0.1\"]
default_lease_time = 86400
max_lease_time = 172800

[dhcpd.subnets.\"10.10.0.0/24\"]
router = \"10.10.0.1\"
range = [\"10.10.0.100\", \"10.10.0.200\"]
";
        let c = Config::parse(t).unwrap();
        let d = c.dhcpd.as_ref().unwrap();
        assert!(d.enabled);
        assert_eq!(d.listen, vec!["vether0"]);
        assert_eq!(d.subnets["10.10.0.0/24"].router.as_deref(), Some("10.10.0.1"));
        c.check().unwrap();
    }

    #[test]
    fn dhcpd_validation_rejections() {
        // enabled but no subnets
        let c = Config::parse("[dhcpd]\nenabled = true\nlisten = [\"vether0\"]\n").unwrap();
        assert!(c.check().is_err());
        // router outside subnet
        let t = "[dhcpd]\nenabled = true\nlisten = [\"vether0\"]\n[dhcpd.subnets.\"10.10.0.0/24\"]\nrouter = \"192.168.1.1\"\n";
        assert!(Config::parse(t).unwrap().check().is_err());
        // range outside subnet
        let t = "[dhcpd]\nenabled = true\nlisten = [\"vether0\"]\n[dhcpd.subnets.\"10.10.0.0/24\"]\nrange = [\"10.10.0.100\", \"10.20.0.200\"]\n";
        assert!(Config::parse(t).unwrap().check().is_err());
        // bad dns
        let t = "[dhcpd]\nenabled = true\nlisten = [\"vether0\"]\ndns = [\"not-an-ip\"]\n[dhcpd.subnets.\"10.10.0.0/24\"]\n";
        assert!(Config::parse(t).unwrap().check().is_err());
        // domain with quote (injection)
        let t = "[dhcpd]\nenabled = false\ndomain = \"x\\\"; include \\\"/etc/passwd\\\"\"\n";
        assert!(Config::parse(t).unwrap().check().is_err());
        // lease times inverted
        let t = "[dhcpd]\nenabled = false\ndefault_lease_time = 3600\nmax_lease_time = 600\n";
        assert!(Config::parse(t).unwrap().check().is_err());
        // disabled + empty is fine
        let c = Config::parse("[dhcpd]\nenabled = false\n").unwrap();
        c.check().unwrap();
    }

    #[test]
    fn endpoint_parsing() {
        assert_eq!(parse_endpoint("203.0.113.7:51820").unwrap(), ("203.0.113.7".into(), 51820));
        // v0.8.0: hostname endpoints (wg(8) resolves at apply time)
        assert_eq!(parse_endpoint("upstream.example.org:51820").unwrap(), ("upstream.example.org".into(), 51820));
        assert!(parse_endpoint("nas:51820").is_some()); // single label: search domains apply
        assert!(parse_endpoint("example.org;rm:51820").is_none());
        assert!(parse_endpoint("-F:51820").is_none());
        assert!(parse_endpoint("a..b:51820").is_none());
        assert!(parse_endpoint("-lead.org:51820").is_none());
        assert!(parse_endpoint("trail-.org:51820").is_none());
        assert!(parse_endpoint("1.2.3.4:0").is_none());
        assert!(parse_endpoint("1.2.3.4:99999").is_none());
        assert!(parse_endpoint("1.2.3.4").is_none());
        assert!(parse_endpoint("1.2.3.4:51820:6").is_none());
        // host classification drives verify semantics: IP = exact
        // match, hostname = port-only match
        assert!(endpoint_host_is_ip("1.2.3.4"));
        assert!(!endpoint_host_is_ip("one.example.org"));
    }

    #[test]
    fn wg_iface_names() {
        assert!(valid_wg_iface_name("wg0"));
        assert!(valid_wg_iface_name("wg99"));
        assert!(!valid_wg_iface_name("wg"));
        assert!(!valid_wg_iface_name("wlan0"));
        assert!(!valid_wg_iface_name("wg1x"));
        assert!(!valid_wg_iface_name("WG0"));
    }

    #[test]
    fn secret_store_validation_and_resolution() {
        // name rules
        assert!(valid_secret_name("wg0.key").is_ok());
        assert!(valid_secret_name("a-b_C.9").is_ok());
        assert!(valid_secret_name(".hidden").is_err());
        assert!(valid_secret_name("-x").is_err());
        assert!(valid_secret_name("has/slash").is_err());
        assert!(valid_secret_name("has..dot").is_err());
        // path rules: strictly under SECRETS_DIR
        assert!(valid_secret_path("/var/omnid/secrets/wg0.key").is_ok());
        assert!(valid_secret_path("/etc/wg0.key").is_err());
        assert!(valid_secret_path("/var/omnid/secrets/../../etc/master.passwd").is_err());
        assert!(valid_secret_path("/var/omnid/tmp/wg-key-1").is_err());
        // resolution: exactly-one-of is enforced structurally
        let base = "[interfaces.wg0]\ncreate = true\nup = true\n[wireguard.wg0]\nprivate_key = \"dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=\"\n";
        assert!(Config::parse(base).unwrap().check().is_ok());
        let neither = "[interfaces.wg0]\ncreate = true\nup = true\n[wireguard.wg0]\nlisten_port = 1\n";
        let err = Config::parse(neither).unwrap().check().unwrap_err();
        assert!(err.contains("exactly one of private_key"));
        let both = format!("{}private_key_file = \"/var/omnid/secrets/k\"\n", base);
        let err = Config::parse(&both).unwrap().check().unwrap_err();
        assert!(err.contains("exactly one of private_key"));
        // a bad secret path in the file form fails check
        let bad = "[interfaces.wg0]\ncreate = true\nup = true\n[wireguard.wg0]\nprivate_key_file = \"/etc/k\"\n";
        assert!(Config::parse(bad).unwrap().check().is_err());
        // the file form with a valid path passes check even though the
        // file does not exist (existence/content fail-closed at apply)
        let ok_file = "[interfaces.wg0]\ncreate = true\nup = true\n[wireguard.wg0]\nprivate_key_file = \"/var/omnid/secrets/gone.key\"\n";
        let c = Config::parse(ok_file).unwrap();
        c.check().unwrap();
        assert!(resolve_private_key(&c.wireguard["wg0"]).is_err());
        // psk exactly-one-of
        let psk_both = "[interfaces.wg0]\ncreate = true\nup = true\n[wireguard.wg0]\nprivate_key = \"dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=\"\n\
                        [[wireguard.wg0.peers]]\npublic_key = \"lIv1tv67jUMiN6PpleDqUEVZkZ+ObJ7kVcyDtGEE1wA=\"\n\
                        allowed_ips = [\"10.0.0.0/8\"]\npreshared_key = \"dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=\"\n\
                        preshared_key_file = \"/var/omnid/secrets/p\"\n";
        let err = Config::parse(psk_both).unwrap().check().unwrap_err();
        assert!(err.contains("preshared_key"));
        // wpakey exactly-one-of
        let wl_both = "[interfaces.athn0]\n[interfaces.athn0.wireless]\nnwid = \"x\"\nchan = 1\n\
                       wpakey = \"longenough\"\nwpakey_file = \"/var/omnid/secrets/w\"\n";
        let err = Config::parse(wl_both).unwrap().check().unwrap_err();
        assert!(err.contains("wpakey"));
        let wl_file = "[interfaces.athn0]\n[interfaces.athn0.wireless]\nnwid = \"x\"\nchan = 1\n\
                        wpakey_file = \"/var/omnid/secrets/w\"\n";
        assert!(Config::parse(wl_file).unwrap().check().is_ok());
        // resolvers: file form reads at apply time, missing file fails
        // (not at check time)
        let c = Config::parse(wl_file).unwrap();
        c.check().unwrap();
        assert!(resolve_wireless(&c.interfaces["athn0"].wireless.clone().unwrap()).is_err());
    }

    // ---- v0.11: bgpd raw policy surface ----

    #[test]
    fn bgpd_raw_policy_line_checks() {
        // defines: sets, macros, rtr blocks pass
        assert!(bgpd_raw_line_check("prefix-set my-imports { 203.0.113.0/24, 198.51.100.0/24 }", false).is_ok());
        assert!(bgpd_raw_line_check("rtr 192.0.2.10 port 3323", false).is_ok());
        assert!(bgpd_raw_line_check("peer1 = 192.0.2.1", false).is_ok());
        // clauses owned by the typed sections are rejected in defines
        assert!(bgpd_raw_line_check("neighbor 203.0.113.10 { remote-as 65010 }", false).is_err());
        assert!(bgpd_raw_line_check("AS 65000", false).is_err());
        assert!(bgpd_raw_line_check("router-id 192.0.2.1", false).is_err());
        assert!(bgpd_raw_line_check("network 203.0.113.0/24", false).is_err());
        assert!(bgpd_raw_line_check("fib-update yes", false).is_err());
        // rules: the three bgpd.conf(5) FILTER actions pass
        assert!(bgpd_raw_line_check("allow from 203.0.113.10 prefix-set my-imports", true).is_ok());
        assert!(bgpd_raw_line_check("deny from any AS 65020*", true).is_ok());
        assert!(bgpd_raw_line_check("match from 203.0.113.10 set community 65000:100", true).is_ok());
        // non-action first tokens are rejected (a pf rule is not a bgpd rule)
        assert!(bgpd_raw_line_check("set community 65000:100", true).is_err());
        assert!(bgpd_raw_line_check("pass in quick from any", true).is_err());
        // TCP-MD5 secrets can never enter via the raw surface (they may
        // appear in neighbor AND rtr blocks in bgpd.conf — both banned)
        assert!(bgpd_raw_line_check("allow from 1.2.3.4 tcp md5sig key deadbeef", true).is_err());
        assert!(bgpd_raw_line_check("rtr 192.0.2.10 { tcp md5sig password goat }", false).is_err());
        // line discipline
        assert!(bgpd_raw_line_check("", false).is_err());
        assert!(bgpd_raw_line_check("allow\nfrom any", true).is_err()); // embedded newline
        assert!(bgpd_raw_line_check("# comment", true).is_err());
        assert!(bgpd_raw_line_check("-F /etc/passwd", false).is_err());
        assert!(bgpd_raw_line_check("allow from aéb", true).is_err()); // non-ASCII
        let long = format!("allow from {}", "1".repeat(600));
        assert!(bgpd_raw_line_check(&long, true).is_err());
    }

    #[test]
    fn bgpd_policy_toml_parse_and_check_wiring() {
        let base = "[bgpd]\nenabled = false\nrouter_id = \"192.0.2.1\"\nlocal_as = 65000\n";
        // valid policy passes check
        let ok = format!(
            "{}[bgpd.policy]\ndefines = [\"prefix-set my-imports {{ 203.0.113.0/24 }}\"]\nrules = [\"deny from any AS 65020*\"]\n",
            base
        );
        Config::parse(&ok).unwrap().check().unwrap();
        // owned clause in defines fails check with the indexed error
        let bad = format!("{}[bgpd.policy]\ndefines = [\"neighbor 1.2.3.4 {{ remote-as 1 }}\"]\n", base);
        let err = Config::parse(&bad).unwrap().check().unwrap_err();
        assert!(err.contains("bgpd.policy.defines[0]"), "got: {}", err);
        // non-action rule fails check
        let bad = format!("{}[bgpd.policy]\nrules = [\"set community 65000:100\"]\n", base);
        assert!(Config::parse(&bad).unwrap().check().is_err());
        // md5sig smuggling fails check (defense in depth behind the model)
        let bad = format!("{}[bgpd.policy]\nrules = [\"allow from 1.2.3.4 md5sig key deadbeef\"]\n", base);
        assert!(Config::parse(&bad).unwrap().check().is_err());
        // route_reflector parses and checks
        let rr = format!(
            "{}[[bgpd.neighbors]]\nremote = \"203.0.113.10\"\nremote_as = 65010\nroute_reflector = true\n",
            base
        );
        Config::parse(&rr).unwrap().check().unwrap();
        // old configs (no policy section) still parse — serde default
        Config::parse(base).unwrap().check().unwrap();
    }

    #[test]
    fn bgpd_v6_and_completion_checks() {
        // v0.11.1: valid_ip46 accepts both families, rejects garbage
        assert!(valid_ip46("2001:db8::10"));
        assert!(valid_ip46("203.0.113.10"));
        assert!(valid_ip46("::ffff:203.0.113.10"));
        assert!(!valid_ip46("banana"));
        assert!(!valid_ip46("2001:db8::%zone0"));
        assert!(!valid_ip46("1.2.3.4:5.6.7.8"));

        let base = "[bgpd]\nenabled = false\nrouter_id = \"192.0.2.1\"\nlocal_as = 65000\n";
        // IPv6 neighbor + v6 local address passes
        let t = format!(
            "{}[[bgpd.neighbors]]\nremote = \"2001:db8::10\"\nremote_as = 65010\nlocal_address = \"2001:db8::1\"\n",
            base
        );
        Config::parse(&t).unwrap().check().unwrap();
        // bad v6 neighbor rejected
        let t = format!("{}[[bgpd.neighbors]]\nremote = \"2001:db8::zz\"\nremote_as = 65010\n", base);
        assert!(Config::parse(&t).unwrap().check().is_err());
        // md5 both forms set -> rejected
        let t = format!(
            "{}[[bgpd.neighbors]]\nremote = \"1.2.3.4\"\nremote_as = 1\nmd5_key_file = \"/var/omnid/secrets/k\"\nmd5_password_file = \"/var/omnid/secrets/p\"\n",
            base
        );
        let err = Config::parse(&t).unwrap().check().unwrap_err();
        assert!(err.contains("exactly one of md5_key_file / md5_password_file"), "got: {}", err);
        // password form alone passes (path-only check at load)
        let t = format!(
            "{}[[bgpd.neighbors]]\nremote = \"1.2.3.4\"\nremote_as = 1\nmd5_password_file = \"/var/omnid/secrets/p\"\n",
            base
        );
        Config::parse(&t).unwrap().check().unwrap();
        // cluster_id: bad IPv4, and without route_reflector -> both rejected
        let t = format!(
            "{}[[bgpd.neighbors]]\nremote = \"1.2.3.4\"\nremote_as = 1\ncluster_id = \"not-an-ip\"\nroute_reflector = true\n",
            base
        );
        assert!(Config::parse(&t).unwrap().check().is_err());
        let t = format!(
            "{}[[bgpd.neighbors]]\nremote = \"1.2.3.4\"\nremote_as = 1\ncluster_id = \"192.0.2.99\"\n",
            base
        );
        let err = Config::parse(&t).unwrap().check().unwrap_err();
        assert!(err.contains("cluster_id is only meaningful"), "got: {}", err);
        // neighbor extras: valid clauses pass, owned clause rejected
        let t = format!(
            "{}[[bgpd.neighbors]]\nremote = \"1.2.3.4\"\nremote_as = 1\nextra = [\"max-prefix 1000 restart 5\", \"announce IPv4 unicast\"]\n",
            base
        );
        Config::parse(&t).unwrap().check().unwrap();
        let t = format!(
            "{}[[bgpd.neighbors]]\nremote = \"1.2.3.4\"\nremote_as = 1\nextra = [\"remote-as 1\"]\n",
            base
        );
        let err = Config::parse(&t).unwrap().check().unwrap_err();
        assert!(err.contains("bgpd.neighbors[0].extra[0]"), "got: {}", err);
        // extras can carry per-neighbor filter rules (bgpd.conf(5)
        // NEIGHBORS), but never md5sig
        let t = format!(
            "{}[[bgpd.neighbors]]\nremote = \"1.2.3.4\"\nremote_as = 1\nextra = [\"allow from any\"]\n",
            base
        );
        Config::parse(&t).unwrap().check().unwrap();
        let t = format!(
            "{}[[bgpd.neighbors]]\nremote = \"1.2.3.4\"\nremote_as = 1\nextra = [\"tcp md5sig key deadbeef\"]\n",
            base
        );
        assert!(Config::parse(&t).unwrap().check().is_err());
    }

    #[test]
    fn md5_password_content_validation() {
        // The secret-store PATH rule is enforced by read_secret_file
        // (strictly /var/omnid/secrets — already covered by the
        // secret-store tests); here the CONTENT rules:
        assert!(valid_md5_password("mekmitasdigoat").is_ok());
        // hex is also a legal password (it is just a passphrase)
        assert!(valid_md5_password("deadbeefcafe0102").is_ok());
        // quote smuggling rejected (emitted inside a quoted string)
        assert!(valid_md5_password("goat\"junk").is_err());
        assert!(valid_md5_password("back\\slash").is_err());
        // too long (RFC 2385 bound) and empty
        assert!(valid_md5_password(&"x".repeat(81)).is_err());
        assert_eq!(valid_md5_password(&"x".repeat(80)), Ok(()));
        assert!(valid_md5_password("").is_err());
        // non-printable rejected
        assert!(valid_md5_password("with space").is_err());
    }

    // ---- spark-core differential (feature-gated) ------------------------
    //
    // Under the feature, the nine model.rs validators ARE the proved
    // SPARK path and the `*_rust` twins are the retained v1.x
    // references. These tests assert: decision parity on the shared
    // corpus (the run_valid.sh lists, minus its random shapes),
    // programmatic boundary cases, and the five v2.0 liberty-L1
    // divergences asserted against goldens (the reference must ACCEPT
    // what the proved path REJECTS — the divergence must be real).
    #[cfg(feature = "spark-core")]
    mod spark_core_valid {
        use super::*;

        fn check_all<F, G>(cases: &[&str], proved: F, reference: G, what: &str)
        where
            F: Fn(&str) -> String,
            G: Fn(&str) -> String,
        {
            for s in cases {
                assert_eq!(proved(s), reference(s), "{what} parity failed on {s:?}");
            }
        }

        #[test]
        fn valid_mac_parity() {
            let cases = [
                "AA:BB:CC:DD:EE:FF",
                "01:02:03:04:05:06",
                "aa:bb:cc:dd:ee:ff",
                "Aa:Bb:Cc:Dd:Ee:Ff",
                "01:02:03:04:05",
                "01:02:03:04:05:06:07",
                "1:2:3:4:5:6",
                "011:02:03:04:05:06",
                "01-02-03-04-05-06",
                "01:02:03:04:05:0g",
                " 01:02:03:04:05:06",
                "ff:ff:ff:ff:ff:ff",
                "FF:0F:fF:0f:A9:9a",
                "",
            ];
            check_all(
                &cases,
                |s| valid_mac(s).map(|m| format!("OK {m}")).unwrap_or("REJECT".into()),
                |s| {
                    valid_mac_rust(s)
                        .map(|m| format!("OK {m}"))
                        .unwrap_or("REJECT".into())
                },
                "vmac",
            );
        }

        #[test]
        fn valid_hostname_parity() {
            let mut cases: Vec<String> = [
                "edge-1.lan",
                "edge.lan",
                "a",
                "a-b",
                "a-b-c.lan",
                "x9.y8",
                "9x",
                "-x.lan",
                "x-.lan",
                "-a",
                "a-",
                ".ab",
                "ab.",
                "a..b",
                "a.-b",
                "a-.b",
                "..",
                "-bad-.lan",
                "edge-1-.lan",
                "e dge.lan",
                "edge .lan",
                "",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect();
            // boundary lengths: 253/254 total, 63/64 label
            cases.push("a".repeat(253));
            cases.push("a".repeat(254));
            cases.push("a".repeat(63));
            cases.push("a".repeat(64));
            cases.push(vec!["a".repeat(63); 4].join("."));
            let mut five = vec!["a".repeat(63); 4];
            five.push("x".into());
            cases.push(five.join("."));
            let refs: Vec<&str> = cases.iter().map(|s| s.as_str()).collect();
            check_all(
                &refs,
                |s| valid_hostname(s).to_string(),
                |s| valid_hostname_rust(s).to_string(),
                "vhost",
            );
        }

        #[test]
        fn parse_endpoint_parity_and_l1_goldens() {
            // Agreement corpus: accept and reject shapes that the
            // strict and v1 grammars treat identically.
            let cases = [
                "10.0.0.1:51820",
                "edge.lan:53",
                "a:1",
                "1.2.3.4:65535",
                "1.2.3.4:1",
                "1.2.3.4:65536",
                "1.2.3.4:0",
                "1.2.3.4:",
                "edge.lan:",
                "1.2.3.4:53:54",
                "edge.lan:53:54",
                "no-colon",
                "1.2.3.4:99999",
                "-x.lan:53",
                "1.2.3.4: 53",
            ];
            check_all(
                &cases,
                |s| {
                    parse_endpoint(s)
                        .map(|(h, p)| format!("OK {h}:{p}"))
                        .unwrap_or("REJECT".into())
                },
                |s| {
                    parse_endpoint_rust(s)
                        .map(|(h, p)| format!("OK {h}:{p}"))
                        .unwrap_or("REJECT".into())
                },
                "vendpoint",
            );

            // L1 divergences: v1.x u32::from_str accepted these;
            // the proved strict grammar rejects. Assert BOTH the
            // golden and that the divergence is real (reference
            // accepts).
            for s in [
                "1.2.3.4:+5",
                "1.2.3.4:05",
                "edge.lan:+53",
                "edge.lan:053",
                "+1.2.3.4:51820",
            ] {
                assert!(parse_endpoint(s).is_none(), "L1 golden: {s} must reject");
                assert!(
                    parse_endpoint_rust(s).is_some(),
                    "{s} must be a real divergence (reference accepts)"
                );
            }
        }

        #[test]
        fn valid_md5_password_parity() {
            let cases: Vec<String> = vec![
                "a".into(),
                "pass word".into(),
                "p@ss\"skip".into(),
                "p\\ss".into(),
                "pa$$w0rd!".into(),
                "a".repeat(80),
                "a".repeat(81),
                " tab-in?here".into(),
                "".into(),
            ];
            let refs: Vec<&str> = cases.iter().map(|s| s.as_str()).collect();
            check_all(
                &refs,
                |s| valid_md5_password(s).map(|_| "OK".to_string()).unwrap_or_else(|e| e),
                |s| valid_md5_password_rust(s)
                    .map(|_| "OK".to_string())
                    .unwrap_or_else(|e| e),
                "vmd5",
            );
        }

        #[test]
        fn valid_secret_name_and_path_parity() {
            let mut names: Vec<String> = [
                "wg-peer",
                "wg.peer",
                "wg-peer_1",
                "9lead",
                "-lead",
                ".lead",
                "a..b",
                "a/b",
                "a b",
                "a.",
                "a_",
                "a-",
                "",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect();
            names.push("a".repeat(48));
            names.push("a".repeat(49));
            let refs: Vec<&str> = names.iter().map(|s| s.as_str()).collect();
            check_all(
                &refs,
                |s| valid_secret_name(s).map(|_| "OK".to_string()).unwrap_or_else(|e| e),
                |s| valid_secret_name_rust(s)
                    .map(|_| "OK".to_string())
                    .unwrap_or_else(|e| e),
                "vsecname",
            );

            let paths = [
                "/var/omnid/secrets/wg-peer",
                "/var/omnid/secrets/a",
                "/var/omnid/secrets/",
                "/var/omnid/secrets",
                "/etc/wg",
                "/var/omnid/secrets/../etc",
                "/var/omnid/secretsx/a",
                "/var/omnid/secrets/a..b",
                "/var/omnid/secrets/-x",
            ];
            check_all(
                &paths,
                |s| valid_secret_path(s).map(|_| "OK".to_string()).unwrap_or_else(|e| e),
                |s| valid_secret_path_rust(s)
                    .map(|_| "OK".to_string())
                    .unwrap_or_else(|e| e),
                "vsecpath",
            );
        }

        #[test]
        fn valid_wg_iface_parity() {
            let cases = [
                "wg0",
                "wg1",
                "wg12",
                "wg1234567890123",
                "wg12345678901234",
                "wg",
                "wg0a",
                "wg_x",
                "wgx0",
                "eth0",
                "WG0",
                "wg007",
                "",
            ];
            check_all(
                &cases,
                |s| valid_wg_iface_name(s).to_string(),
                |s| valid_wg_iface_name_rust(s).to_string(),
                "vwg",
            );
        }

        #[test]
        fn valid_pf_table_and_net_parity() {
            let mut tab: Vec<String> = [
                "10.0.0.1",
                "10.0.0.0/8",
                "2001:db8::/32",
                "host.example.com",
                "-x",
                "a_b",
                "a:b/c",
                "a b",
                "a{b}",
                "a\"b",
                "",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect();
            tab.push("a".repeat(255));
            tab.push("a".repeat(256));
            let refs: Vec<&str> = tab.iter().map(|s| s.as_str()).collect();
            check_all(
                &refs,
                |s| {
                    valid_pf_table_entry(s)
                        .map(|_| "OK".to_string())
                        .unwrap_or_else(|e| e)
                },
                |s| {
                    valid_pf_table_entry_rust(s)
                        .map(|_| "OK".to_string())
                        .unwrap_or_else(|e| e)
                },
                "vpftab",
            );

            let mut nets: Vec<String> = [
                "10.0.0.0/8",
                "2001:db8::/32",
                "::/0",
                "0.0.0.0/0",
                "-x",
                "a_b",
                "a b",
                "",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect();
            nets.push("a".repeat(64));
            nets.push("a".repeat(65));
            let refs: Vec<&str> = nets.iter().map(|s| s.as_str()).collect();
            check_all(
                &refs,
                |s| valid_pf_net(s).map(|_| "OK".to_string()).unwrap_or_else(|e| e),
                |s| valid_pf_net_rust(s)
                    .map(|_| "OK".to_string())
                    .unwrap_or_else(|e| e),
                "vpnet",
            );
        }

        #[test]
        fn proved_path_engagement_smoke() {
            // The dispatchers must actually RUN the core (not just
            // compile against it): exercise one accept + one reject per
            // validator through the public fns. If the ABI were dead
            // (missing adainit, wrong link order), the in-suite
            // redact/rollback tests would already fail — these pins
            // the valid path the same way.
            assert_eq!(valid_mac("AA:BB:CC:DD:EE:FF").as_deref(), Some("aa:bb:cc:dd:ee:ff"));
            assert!(valid_hostname("edge-1.lan"));
            assert!(!valid_hostname("-x.lan"));
            assert_eq!(
                parse_endpoint("edge.lan:53").map(|(h, p)| (h, p)),
                Some(("edge.lan".into(), 53u16))
            );
            assert!(valid_md5_password("mekmitasdigoat").is_ok());
            assert!(valid_secret_name("wg-peer").is_ok());
            assert!(valid_secret_path("/var/omnid/secrets/wg-peer").is_ok());
            assert!(valid_wg_iface_name("wg0"));
            assert!(valid_pf_table_entry("10.0.0.0/8").is_ok());
            assert!(valid_pf_net("2001:db8::/32").is_ok());
        }
    }
}
