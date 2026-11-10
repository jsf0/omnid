# omnid

Transactional unified control plane for OpenBSD. One TOML file is the
entire box configuration; every apply is validate-then-atomic-apply,
health-verified, and auto-reverted (and the revert itself is verified)
if anything fails. See `DESIGN.md` for the architecture.

Adapters: **pf** (firewall), **interfaces** (addresses/MTU/link
state/creation, WAN DHCP via dhcpleased, wireless hostap), **static
routes** (gateway routes, /32 host routes, interface routes),
**WireGuard** (keys — embedded or secret-file references — listen
port, peer set, aips, endpoints — IPv4
literals or resolvable hostnames, PSKs,
keepalives), **DHCP server** (dhcpd subnets/ranges/options, shared
networks, host
reservations, with service control), **DNS forwarder** (unbound:
listen ACLs, upstream forwarders — plain UDP or DNS-over-TLS with
per-forwarder certificate names, DNSSEC validation, static LAN
records, with service
control), **BGP daemon** (bgpd: router-id/AS, neighbors — IPv4 or
IPv6 — with multihop/local-address, route-reflector with cluster
ID, secret-store TCP-MD5 keys in hex or password form, and raw
neighbor clauses; originated networks; a raw policy surface —
`[bgpd.policy]` defines and filter rules, `bgpd -n` gated, merged
after the generated defaults under last-match-wins; md5 rotations
auto-reset the affected sessions via bgpctl — config changes apply
by SIGHUP reload, sessions survive), **IKEv2 daemon** (iked: raw
globals, automatic-keying policies — traffic selectors, local/peer,
srcid/dstid, ikesa/childsa clauses via raw extras — with PSKs from
the secret store, `iked -n` gated; config changes apply by
`ikectl reload`, established SAs survive), **a managed secret store** (`omnid secret set/ls/rm`;
0600 files under /var/omnid/secrets referenced as
`private_key_file` / `preshared_key_file` / `wpakey_file`, so key
material never enters the config blob or the transaction history),
**kernel sysctls** (arbitrary entries — any knob sysctl(8)
can resolve, applied live by the unpledged setter and at boot via the
managed artifact), and the **box resolver** (resolv.conf +
dhcpleased.conf, so the router itself resolves through its own
unbound).

One TOML file turns a fresh OpenBSD box into a fully functional
router (the OpenBSD FAQ "Building a Router" example in its entirety):
sysctl forwarding, NAT + port-forward rules, LAN interfaces, DHCP
with reservations, DNS with LAN records, and the box resolver — all
in a single verified transaction.

## Quick start (on the OpenBSD target, as root)

```sh
pkg_add rust            # and wireguard-tools if not present;
                         # install.sh checks and installs it (wg(8)
                         # applies WireGuard secrets via files, never
                         # ps(1)-visible argv)
./install.sh            # builds release, installs /usr/local/sbin/omnidd
                         # + /usr/local/bin/omnid, writes /etc/rc.d/omnid,
                         # rcctl enable + start; /etc/pf.conf AND
                         # /etc/dhcpd.conf become managed symlinks

# daily workflow
cat > /root/edge.toml <<'EOF'
[firewall]
rules = [
  "block all",
  "pass out keep state",
]

[interfaces.lo1]
ips = ["127.0.1.1/32"]
description = "services loopback"
create = true
up = true

[routing.static]
"10.99.0.0/24" = { gateway = "127.0.1.1" }
"10.99.1.0/24" = { interface = "wg0" }   # route directly out wg0
"10.98.0.5/32" = { gateway = "127.0.1.1" }  # /32 host route

[interfaces.wg0]
ips = ["10.99.9.1/24"]
create = true
up = true

[wireguard.wg0]
private_key = "<44-char base64>"
listen_port = 51820

[[wireguard.wg0.peers]]
public_key = "<peer 44-char base64>"
allowed_ips = ["10.99.1.0/24", "10.99.2.7/32"]
endpoint = "203.0.113.10:51820"
preshared_key = "<optional 44-char base64>"
persistent_keepalive = 25
description = "dc1 uplink"

[interfaces.vether0]
ips = ["10.10.0.1/24"]
create = true
up = true

[dhcpd]
enabled = true
listen = ["vether0"]
domain = "edge.lan"
dns = ["10.10.0.1"]
default_lease_time = 86400
max_lease_time = 172800

[dhcpd.subnets."10.10.0.0/24"]
router = "10.10.0.1"
range = ["10.10.0.100", "10.10.0.200"]

[dhcpd.hosts."printer"]
mac = "AA:BB:CC:DD:EE:FF"
address = "10.10.0.50"

[unbound]
enabled = true
listen = ["vether0"]
access = ["10.10.0.0/24"]
forwarders = ["9.9.9.9#dns.quad9.net"]
tls_upstream = true      # DNS-over-TLS; every forwarder needs a #name
dnssec = true            # validate answers (anchor seeded by install.sh)

[unbound.records]
"printer.edge.lan" = "10.10.0.50"
"nas.edge.lan" = "10.10.0.51"

[sysctl]
"net.inet.ip.forwarding" = "1"
"kern.somaxconn" = "512"
EOF
omnid load /root/edge.toml    # becomes the candidate
omnid diff                    # see what would change
omnid check                   # validate (pfctl -n, dhcpd -n, ifaces exist)
omnid commit --comment "edge baseline"
omnid commit --confirm 5 --comment "risky change"   # auto-revert in 5s unless confirmed
omnid confirm                 # keep it
omnid status                  # committed / pending / live-vs-committed / drift
omnid rollback 1              # revert one commit (verified)
omnid audit                   # drift report (pf file/running, ifaces, wg, routes, dhcpd)
omnid audit --fix             # re-deploy the committed config
omnid history
# hand edits of /etc/pf.conf, /etc/dhcpd.conf or /etc/omnid/omnid.conf
# are detected (and reverted) by the watcher within seconds; canonical
# hand edits are stashed to /var/omnid/quarantine/ and can be adopted
# via `omnid load <stash>`
```

## The guarantee

A commit either lands verified (marker table live, pf enabled, wg
state re-read from the kernel, dhcpd in the requested state with the
exact artifact installed) or the system converges back to a
*verified* known-good config — previous config first, rescue
default-deny+management as the bottom rung. The commit-confirm
deadline lives on-disk, so the revert fires even if your SSH session
or the daemon dies.

## Notes on the v0.4+ adapters

- **WireGuard keys are verified against the kernel**: the private key
  is write-only, but ifconfig reports the derived public key
  (`wgpubkey`), so omnid derives it itself (RFC 7748 X25519,
  dependency-free) and a commit only succeeds if it matches what
  wg(4) reports. A PSK is verified by presence only (the kernel never
  discloses it); its value shows up as failed handshakes at runtime.
- **WireGuard secrets never appear in `ps` output (v0.7)**: omnid
  applies keys and PSKs through `wg(8)` (the **wireguard-tools**
  package — omnid's one dependency), which reads them from 0600
  files. OpenBSD exposes any process's argv to every local user via
  `ps(1)`, so the old `ifconfig wgX wgkey <key>` path was a live
  secret leak; `wg set <if> private-key <file>` is not. Peer
  descriptions stay on ifconfig (not secret). The wireless `wpakey`
  was the same class of leak and is closed by a different route
  (v0.7.2/v0.7.3): wireless config lives in the managed
  `/etc/hostname.<if>` artifact, which netstart applies at boot and
  omnid applies immediately on a live radio (the per-line action of
  `sh /etc/netstart <if>`, executed directly from the artifact — no
  shell, tokens re-validated). The wpakey therefore never crosses
  the runtime RPC surface; it appears in the applying ifconfig's argv
  only inside the brief apply window, exactly as under netstart.
- **dhcpd has no reload**: a config change means a stop+start through
  the privileged parent (bounded wait, SIGKILL fallback). An unchanged
  config re-deploy (audit --fix, watcher, boot) never bounces the
  service; a *listen-set* change does (the listen set is argv, not
  artifact content, and is not observable in the running process).
- `[wireguard.X]` requires `[interfaces.X]` (the interfaces adapter
  owns existence/addresses); `create = true` there gives full
  create/destroy lifecycle for the tunnel.
- `[dhcpd]` absent = the service is never touched. Present with
  `enabled = false` = artifact managed, daemon kept stopped.

## Layout

- `/etc/omnid/omnid.conf` — the one canonical config (back this up)
- `/etc/pf.conf`, `/etc/dhcpd.conf`, `/etc/sysctl.conf`,
  `/etc/dhcpleased.conf`, `/var/unbound/etc/unbound.conf` — symlinks to
  managed artifacts (created by install.sh); boot parity is unchanged,
  and the daemon never writes into `/etc`
- `/etc/resolv.conf` — managed in place by the privileged parent (NOT a
  symlink; resolvd renames over the path); the operator's original is
  saved as the restore seed at install time
- `/var/omnid/` — history, WAL, pending, state, socket, artifacts
- `/var/db/dhcpd.leases` — dhcpd's lease database (touched at
  install; dhcpd owns it afterwards)

## Tests

- `cargo test` — unit tests (crypto RFC 7748 vectors, model, store,
  adapters, privsep validators)
- `tests/integration.sh` — root integration suite on a live pf system
  (253 assertions); independently verifies via `pfctl`, `ifconfig`,
  `route`, `sysctl` and `pgrep` that every claim holds — including
  end-to-end WireGuard key agreement against the wg(4) driver,
  interface-route renumber convergence, dhcpd works-or-reverts, unbound
  restart-only-on-change semantics, sysctl live + artifact parity
  (including non-curated knobs like `kern.somaxconn`), and resolver
  convergence with restore-on-unmanage
