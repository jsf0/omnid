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
                         # + /usr/local/bin/omnid + /usr/local/sbin/omnid_control,
                         # writes/enables rc.d/omnid + rc.d/omnid_control;
                         # /etc/pf.conf AND /etc/dhcpd.conf become managed symlinks
                         # v1.4.0: Ada daemon/CLI/control listener by default;
                         # Rust rollback binaries = *-rust, prior = *.previous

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
# endpoint grammar is STRICT since v1.2.0 (proved core, liberty L1):
# canonical decimal ports only — "+5", "05" and "+1.2.3.4" hosts are
# rejected at check time (v1.x accepted them).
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

## Logging: the 3am contract

omnid logs for a tired engineer who just got paged: every event has a
stable token, a one-line human message, and (when a human action is
possible) the next action. No heartbeats — clean cycles log nothing.

`omnid log [N] [-f] [-j] [-w|-e|-c]` renders the structured event log
(`/var/omnid/log/events.jsonl`, rotated at 1 MiB x 5). `-f` follows,
`-j` prints raw JSONL, `-w/-e/-c` filter to warn/err/crit and above.
The same events are mirrored to syslog with `EV=<TOKEN>` so
`grep EV=APPLY_FAIL /var/log/daemon` works from any shell.

Severity discipline (what pages you vs what you can read at brunch):

| sev  | token (examples)                                              |
|------|---------------------------------------------------------------|
| crit | REVERT_FAILED_ALL, AUTO_REVERT_FAILED — console intervention  |
| err  | APPLY_FAIL, ROLLBACK_FAIL, EXPIRY_REVERT_FAILED, DRIFT_REPAIR_FAILED |
| warn | DRIFT_DETECTED (names the artifact + sha prefixes), CONFIRM_EXPIRED, AUDIT_FIX, QUARANTINE, CRASH_RECOVERY |
| note | COMMIT_OK (seq + state hash + duration), REVERT_OK, AUTO_REVERTED ("no action needed"), ROLLBACK_OK, REPAIR_OK |
| info | CONFIRM_ARMED, CONFIRM_ACK, DAEMON_UP, WATCHER_ARMED, SECRET_SET/SECRET_RM (names only) |

Secret hygiene is enforced in the design: artifact contents are NEVER
logged (managed configs carry PSK/MD5 literals) — drift events carry
names and 12-char sha256 prefixes only, and the integration suite
greps the event log for known test secrets as a hard assertion.

The pledged parent/supervisor writes syslog only (its veil on
/var/omnid is read-only) — lifecycle lines like supervisor respawn
and crash-loop backoff live in /var/log/daemon, not in `omnid log`;
every business event (commit, revert, drift, repair, secrets) is
emitted by the child and lands in both places.

## Layout

- `/etc/omnid/omnid.conf` — the one canonical config (back this up)
- `/etc/pf.conf`, `/etc/dhcpd.conf`, `/etc/sysctl.conf`,
  `/etc/dhcpleased.conf`, `/var/unbound/etc/unbound.conf` — symlinks to
  managed artifacts (created by install.sh); boot parity is unchanged,
  and the daemon never writes into `/etc`
- `/etc/resolv.conf` — managed in place by the privileged parent (NOT a
  symlink; resolvd renames over the path); the operator's original is
  saved as the restore seed at install time
- `/var/omnid/` — history, WAL, pending, state, socket, artifacts, event log (`log/events.jsonl`)
- `/var/omnid-control/` — root-owned 0700 authentication island containing the
  fixed-text control listener's 0600 socket and token (kept outside the
  child-writable `/var/omnid` tree so `_omnid` cannot replace either path)
- `/var/db/dhcpd.leases` — dhcpd's lease database (touched at
  install; dhcpd owns it afterwards)

## Boot behavior (power-cycle verified)

At boot the system comes up from the artifacts (pf via the /etc/pf.conf
symlink — management access is protected by an always-injected pf rule,
so a commit can never sever SSH); when omnidd starts it runs ONE full
drift sweep with repair, so a power-cycled box converges to the
committed config within about a minute — interfaces, routes, and every
managed daemon included (a leftover WAL from a commit that died
mid-apply triggers the same re-deploy). The watcher then enforces
continuously: artifact contents every 3s, full live state every 30s.
`omnid log` shows the boot story: DAEMON_UP carries
"converge repaired drift in: iface+route+dhcpd+bgpd+iked".

## Making the log reach you (remote 3am)

`omnid log` and the event JSONL live on the box. Two small operator
recipes push them off it (verified end-to-end on r1: an EV=COMMIT_OK
datagram arrived at a remote collector, facility daemon):

1. **Forward the syslog mirror.** omnid already writes every event
   to syslog with an `EV=<TOKEN>` prefix, so plain syslogd forwarding
   carries the whole event stream — no omnid code involved:

       # /etc/syslog.conf — forward the daemon facility only
       daemon.* @loghost:514        # or TLS: @tls://loghost:6514
       # /etc/rc.conf.local — add the hostname to forwarded lines
       syslogd_flags="-h"
       # then: rcctl restart syslogd

   Your collector alerts on `EV=.*FAIL`, `REVERT_FAILED_ALL`,
   `DRIFT_DETECTED`, severity crit/err, etc. — the tokens are stable
   and grep-friendly.

   **Trust boundary (v1.0.4 pentest finding): the syslog mirror is
   FORGEABLE by any local user.** /dev/log is a world-writable
   socket, and OpenBSD syslogd performs no sender authentication —
   live-proven: an unprivileged user injected indistinguishable
   `omnid[pid]:` lines (a fake `EV=COMMIT_OK`, a fake
   `EV=REVERT_FAILED_ALL ... MANUAL CONSOLE INTERVENTION`, a fake
   supervisor crash-loop line) into /var/log/daemon, the
   world-readable /var/log/messages, and any forwarded stream. Treat
   the mirror as ADVISORY: alert on it, but VERIFY a page before
   acting — the authoritative stream is `omnid log` (the 0600
   daemon-written events.jsonl), reachable unforgeably through the
   authenticated gNMI gateway:

       T=$(ssh root@router cat /var/omnid/gnmi-token)
       ssh -L 57400:127.0.0.1:57400 root@router
       gnmic -a 127.0.0.1:57400 --insecure -u omnid -p "$T" \
           get --path /log/50

   A high-integrity collector polls that path instead of (or in
   addition to) trusting raw forwarded syslog. Also assume local
   users can READ the event stream: `*.notice` routes it to the
   world-readable /var/log/messages — the events are deliberately
   secrets-free (names, tokens, sha prefixes only), so this is by
   design, but nothing in the stream should be treated as private.

2. **Nightly drift check that mails you only when it matters.**
   `omnid audit --quiet` is the cron shape: silent + exit 0 on a
   clean box (cron sends no mail); the full report + exit 1 on drift;
   `--fix --quiet` reports a repair and exits 0 (you learn a repair
   happened):

       # root crontab — daily 03:30, mail only on drift/repair
       30 3 * * * /usr/local/bin/omnid audit --fix --quiet

## Local fixed-text automation (omnid_control)

v1.4.0 installs and enables `omnid_control`, a root-only Unix-socket listener
for local automation. It accepts the bounded OMNID/1 netstring protocol in
`docs/CONTROL-PROTOCOL.md`, authenticates every request through the proved
constant-iteration token compare, and forwards accepted operations through
the **same** daemon call and renderer as the `omnid` CLI—there is no second
privileged dispatch path. Responses carry outcome, operation, exit code,
stdout, and stderr in the same framing. Version 1 is one half-closed
request/response per connection; `log follow=1` is rejected rather than
pretending to stream, and TCP/TLS remain deferred in favor of native SSH.

The listener socket is `/var/omnid-control/sock`; its token is
`/var/omnid-control/token`. `install.sh` generates the token once, preserves
it across upgrades, and normalizes root-owned 0600 permissions on every run.
The parent directory is root-owned 0700 and deliberately **outside**
`/var/omnid`: the unprivileged child can write that directory and must never
be able to replace the listener and harvest an operator's token. The listener
also refuses stale/occupied paths, checks root peer credentials, and pledges
`stdio unix rpath` after binding. Its rc script removes a socket only after a
confirmed stop or during boot-time stale-socket recovery; a manual start
preserves bind-conflict evidence.

`ada/tests/control_client.py` is the reference file-token client, and
`ada/tests/run_control_live.sh` verifies the installed service without
changing router configuration. See `omnid_control(8)` for operations and
security notes.

## gNMI northbound (omnid-gnmi)

`omnid-gnmi` is a SEPARATE gateway process speaking the canonical
openconfig/gnmi proto (Capabilities/Get/Set/Subscribe, JSON
encoding) — the fat gRPC stack deliberately stays out of the pledged,
network-silent daemon. The gateway talks to the daemon over the
root-only control socket (the same JSON protocol as the CLI), pledges
itself, unveils only the socket and its token file, and binds
127.0.0.1:57400 by default. Remote automation reaches it through
`ssh -L 57400:127.0.0.1:57400` (v1 is plaintext — the tunnel is the
transport; the token gates authorization, the tunnel gates
confidentiality).

**Every RPC requires the gateway token** (pentest-driven: the
unauthenticated v0.13.5 surface was a root-equivalent bypass — a
probe user's unauthenticated Set changed the committed config,
live-proven). The token is read at startup from a root-owned 0600
file (never argv — ps(1) exposes argv), compared constant-time, and
the gateway refuses to serve if the file is missing, group/world
readable, or non-root-owned.

The schema is the omnid-native path tree (vendor-defined; omnid does
not pretend to be OpenConfig-complete):

    # every RPC requires the gateway token (root-only file; install.sh
    # generates /var/omnid/gnmi-token). gnmic carries it as metadata:
    T=$(cat /var/omnid/gnmi-token)
    gnmic -a 127.0.0.1:57400 --insecure --username omnid --password "$T" capabilities
    gnmic -a ... get --path /status
    gnmic -a ... get --path /config          # secret-redacted reads
    gnmic -a ... get --path /log/50
    gnmic -a ... subscribe --path /events --mode once
    gnmic -a ... set --update-path /config --update-file edge.toml

**Set maps to `load` + `commit --confirm N`** (default 300s): a push
lands with omnid's native revert-on-lockout — if the pushed config
breaks your management path, it rolls back automatically. This is
the reason the gateway exists: programmatic pushes with the safety
net built in. Reads never disclose secret values (embedded keys are
redacted at the op layer).

Enable: `rcctl enable omnidgnmi` (after install.sh; not started at
boot by default). Proto bindings are vendored — target hosts never
need protoc (see gateway/README-gnmi.md). SECURITY: 57400 is an
unprivileged port — anyone local can impersonate a stopped gateway
and harvest tokens (live-proven); the refusal on bind-conflict says
so; rotate the token on any surprise bind failure.

See `DESIGN.md` for the architecture; the release docs are the man
pages, installed by `install.sh` to /usr/local/man:
`omnid(8)`, `omnidd(8)`, `omnid.conf(5)`, `omnid-gnmi(8)`, `omnid_control(8)`.
See `CHANGELOG.md` for the release history.

## Tests

- `cargo test` — unit tests (crypto RFC 7748 vectors, model, store,
  adapters, privsep validators)
- `tests/integration.sh` — root integration suite on a live pf system
  (392 assertions); independently verifies via `pfctl`, `ifconfig`,
  `route`, `sysctl` and `pgrep` that every claim holds — including
  end-to-end WireGuard key agreement against the wg(4) driver,
  interface-route renumber convergence, dhcpd works-or-reverts, unbound
  restart-only-on-change semantics, sysctl live + artifact parity
  (including non-curated knobs like `kern.somaxconn`), and resolver
  convergence with restore-on-unmanage
