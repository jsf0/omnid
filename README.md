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
control), **BGP daemon** (bgpd: typed router-id/AS, neighbors — IPv4 or
IPv6 — with multihop/local-address, route-reflector with cluster
ID, secret-store TCP-MD5 keys in hex or password form, and raw
neighbor clauses; originated networks; a raw policy surface —
`[bgpd.policy]` defines and filter rules, `bgpd -n` gated, merged
after the generated defaults under last-match-wins; typed-to-typed
changes use SIGHUP reload, with MD5 rotations resetting only affected
sessions; a complete verbatim whole-document native alternative uses
stop/start convergence), **IKEv2 daemon** (iked: raw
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
./install.sh            # builds ONLY Ada: daemon, CLI, and omnid_control;
                         # no Cargo/Rust compiler or runtime is used
                         # (GNAT is required; wireguard-tools is checked/
                         # installed for file-only WireGuard secret handling)
                         # writes/enables rc.d/omnid + rc.d/omnid_control;
                         # /etc/pf.conf AND /etc/dhcpd.conf become managed symlinks
                         # v1.5.0/W6.1: old Rust + gNMI artifacts are removed;
                         # prior Ada defaults remain at *.previous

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

### History retention

History retention is a manual root-only operation; omnid never schedules
deletion or rewrites a configuration blob:

```sh
omnid history prune --keep 20 --archive /root/history-archive
# Optional read-only validation of the same retained tail (a pending recovery
# is refused rather than being performed in read-only mode):
omnid history prune --keep 20 --archive /root/history-archive --check
# Restore the complete archive, preserving the pruned generation:
omnid history restore --archive /root/history-archive --replaced /root/pruned-history
```

The archive parent must already exist, be root-owned mode 0700, and be on the
same filesystem as `/var/omnid/history`. Pruning takes the exclusive store lock,
verifies every retained regular/single-link blob and SHA-256, requires the
newest retained blob to equal committed, and writes/fsyncs a replacement
generation before swapping directory identities. The complete original
generation remains in a root-only archive with original sequence numbers,
filenames, transaction IDs, comments, and exact blob bytes. A journal in
`/var/omnid-priv` makes interruption recoverable on the next invocation.
Restore verifies the entire archive, including legacy oversized comments, and
preserves the current pruned generation at `--replaced` instead of deleting it.

### Unbound whole-document native mode

The `[unbound]` example above uses the default **typed** mode. For native
clauses outside that schema, set `mode = "native"` and put the complete
Unbound document in `config`:

```toml
[unbound]
enabled = true
mode = "native"
config = '''
server:
    interface: 127.0.0.1
    do-ip6: yes
    local-zone: "edge.lan." static
    local-data: "printer.edge.lan. 86400 IN AAAA 2001:db8::50"

stub-zone:
    name: "internal.example."
    stub-addr: 192.0.2.53
'''
```

`enabled` keeps its normal service and box-resolver behavior. Native mode
does not require typed forwarders, and typed-only fields (`listen`, `access`,
`forwarders`, `dnssec`, `tls_upstream`, and `records`) are rejected even when
explicitly empty. The native body follows omnid's generated-file banner and
is normalized to a final newline; canonical TOML round-trips preserve it,
including comments containing triple quotes. The production `check` path runs
`unbound-checkconf` on the resulting artifact, and apply/verify/drift use the
same artifact and service machinery as typed mode.

Managed include resources use `{{resource:name}}` in place of an external
include path:

```toml
[unbound]
enabled = true
mode = "native"
config = '''
server:
    interface: 127.0.0.1
include: {{resource:stub-zones}}
include: "{{resource:forward-zones}}"
'''

[unbound.resources]
stub-zones = '''
stub-zone:
    name: "internal.example."
    stub-addr: 192.0.2.53
'''
forward-zones = '''
forward-zone:
    name: "example."
    forward-addr: 192.0.2.54
'''
```

The resource content is expanded **inline** at each include position before
validation and apply. The resulting primary `unbound.conf` contains no
`include:` directive, so the existing artifact hash, drift repair, and rollback
cover the complete expanded configuration without a new external-file write
surface. Resource names are 1–64 alphanumeric, dot, underscore, or hyphen
characters and must start alphanumeric. Unknown references, unmanaged include
paths, invalid names, and nested includes are rejected. Expansion is capped at
15 MiB to bound repeated-reference amplification.

Non-secret external files use `{{file:name}}` references and `[unbound.files]`:

```toml
[unbound]
enabled = false
mode = "native"
config = '''
auth-zone:
    name: "edge.lan."
    zonefile: "{{file:edge-zone}}"
'''

[unbound.files]
edge-zone = '''
$TTL 60
@ IN SOA ns.edge.lan. hostmaster.edge.lan. 1 3600 600 86400 60
printer IN A 10.10.0.50
'''
```

`check` writes candidate files into its private staging directory before
running `unbound-checkconf`. Commit publishes the generated zone above as
`/var/unbound/etc/unbound-file-edge-zone`, owned by `root:wheel` with mode
`0644`; the staged and omnid-artifact copies are `0600`. Names follow the same
closed grammar as resource names. Malformed/unknown references and traversal
names are rejected, and arbitrary source or destination paths cannot cross
the privileged RPC boundary.

Published content participates in apply, verify, drift detection, state
hashes, repair, and rollback. Removing a file declaration deletes both managed
copies. File changes trigger normal Unbound service convergence even when the
primary artifact text is unchanged. This surface is **not for private keys or
other secrets**: published files are deliberately non-secret and `0644`.
Other literal external filenames embedded in native text (certificates, keys,
trust anchors, and similar paths) remain operator-managed and outside omnid's
transactional hash/rollback coverage.

### BGP whole-document native mode

`[bgpd]` defaults to **typed** mode. Set `mode = "native"` to supply a
complete, verbatim `bgpd.conf(5)` document instead:

```toml
[bgpd]
enabled = true
mode = "native"
config = '''
peer_as = "65020"
AS 65001
router-id 127.0.0.1
fib-update no
listen on 127.0.0.1 port 11790

neighbor 203.0.113.10 {
    remote-as $peer_as
}
'''
```

`enabled` is shared with typed mode. Native mode rejects the typed-only
`router_id`, `local_as`, `fib_update`, `neighbors`, `networks`, and `policy`
fields even when explicitly empty or set to defaults. `config` without native
mode, unknown modes, and the former `[bgpd.resources]` preprocessing surface
are rejected. Omnid does not add typed globals, neighbors, networks, filters,
macros, includes, or resource directives.

If upgrading from the development build with `[bgpd.resources]`, inline the
resource bodies (in include order), remove that table, and commit the converted
configuration **before** upgrading. History entries that still use that table
must be converted before they can be reapplied by the new build.

The artifact is the normal generated-file banner followed by the exact native
bytes, plus one final LF when it is missing. The complete artifact (including
banner and final LF) must fit the 1 MiB state-hash limit. Canonical TOML
round-trips preserve the document, including embedded triple-double quotes.
Native `include`, macro, `md5sig`, `ipsec`, `socket`, and `dump` syntax is left
for bgpd to interpret; omnid does not pre-parse, expand, or rewrite it.
The production `check` path stages the generated artifact and uses
`bgpd -n -f <artifact>` as the syntax authority.

Versioning needs no separate native-file side channel:

1. The exact native source remains in the protected committed TOML/history.
2. Generation is deterministic, so the committed source always produces the
   same artifact bytes.
3. `Bgpd.State_Line` hashes those installed bytes with SHA-256 and combines the
   result with requested process state; history records the committed blob and
   combined state hashes.
4. Status/audit recompute the expected artifact and report drift. `audit --fix`
   restores it from the committed source, while rollback restores the prior
   committed version through the normal transaction path.

Native documents are opaque on display because they may contain native
credentials. `omnid diff` and the daemon's `config` RPC replace the document
with `config = "<native-sha256:<digest>">`; they never print the native source.
A changed document therefore remains visible as a changed fingerprint without
exposing an MD5 key, macro value, or include path. Canonical storage and
artifact generation still use the exact source, and typed-config display is
unchanged. Native bgpd validator and startup errors returned by omnid omit raw
daemon diagnostics; for details, run `bgpd -n -f` on a protected copy of the
native document. Native credentials are still stored on disk as plaintext.

**The hash covers the root generated artifact, not external dependencies.**
Native include targets such as `/etc/bgpd/peers.conf` are read by `bgpd -n` and
bgpd but are operator-managed. Use trusted absolute paths such as
`include "/etc/bgpd/peers.conf"`; editing an included file does not change
omnid's root-artifact hash and does not by itself request a restart.
Socket/control files, MRT dump output, RTR caches/sessions, `rpki-client`
output, `isakmpd` state, and similar external runtime state are likewise
outside the transaction. Parser acceptance is not a policy-intent,
runtime-dependency, or hermeticity proof.

A changed native artifact, including a comment-only change, and either
typed/native transition use stop/start. Unchanged native content does not
restart bgpd. A failed stop leaves the previous artifact intact so a later
repair can retry. Typed-to-typed SIGHUP reload and MD5 session-reset behavior
are unchanged.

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
   daemon-written events.jsonl), reachable through native SSH or through
   the authenticated control listener with the file-token reference client:

       ssh root@router 'omnid log 50 -j'
       ssh root@router python3 /root/omnid/ada/tests/control_client.py \
           /var/omnid-control/sock /var/omnid-control/token 4 log 50 1 '' 0
       # streaming equivalent; Ctrl-C closes only the follow connection:
       ssh root@router python3 /root/omnid/ada/tests/control_client.py \
           /var/omnid-control/sock /var/omnid-control/token 4 log 50 1 '' 1

   A high-integrity collector polls or follows that path instead of (or in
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
stdout, and stderr in the same framing. Non-follow requests are one
half-closed request/response per connection. Since v1.6.0/W5.4,
`log follow=1` keeps the connection open and emits one framed result per
poll, including empty heartbeat frames when no new lines exist; the reference
client renders each frame immediately and applies the same seen-line
deduplication as local `omnid log -f`. Eight persistent workers and a bounded
64-fd queue keep an active follow from serializing other control operations.
TCP/TLS remain deferred in favor of native SSH.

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

## Retired gNMI gateway (v1.x)

W6.1 retires `omnid-gnmi` from the production artifact, and v2.0 removes the
`gateway/` source and its regeneration notes entirely. Use native SSH or the
authenticated `omnid_control` fixed-text interface above. The v1.x security
history remains in `DESIGN.md` and `CHANGELOG.md`; the final Rust-backed source
checkpoint is preserved at tag `v1.6.1`.

See `DESIGN.md` for the architecture; the release docs are the man
pages, installed by `install.sh` to /usr/local/man:
`omnid(8)`, `omnidd(8)`, `omnid.conf(5)`, `omnid_control(8)`.
See `CHANGELOG.md` for the release history.

## Tests

v2.0 contains no Rust or Cargo sources and requires neither tool for its build
or test program. Thirteen host suites run under `spark-core/tests/run_*.sh` (invoke
them with `bash`; the fixed shell-RNG goldens are not POSIX-`sh` portable);
`sh ada/tests/runall.sh` runs the 26-suite target battery on r1. The legacy
differential suites replay checked-in golden behavior captured from the final
verbatim Rust references at tag `v1.6.1`; native increments add separate
focused conformance while preserving those oracles. Replay misses fail loudly.
See `docs/GOLDEN-ORACLES.md` for the provenance and regeneration procedure.
`bash spark-core/tests/run_abi.sh`
checks the proved ABI count/capacity contracts over 1,347 adversarial cases;
`sh ada/tests/run_security_abiio.sh` exercises the typed runtime wrapper,
file-cap boundaries, and kqueue request bounds on r1.
`sh ada/tests/run_security_redact.sh` and `sh ada/tests/run_security_b64.sh`
retain the tasked 1 MiB redaction, fail-closed error, and decoder-capacity
regressions that closed M1, M2, and M4.
`sh ada/tests/run_security_robustness.sh` retains the second-pass N1–N8
regressions: wire-sized names, history sequence attacks, injected read/EOF/
FIFO/kqueue failures, malformed store JSON, and the JSON node budget.
`sh ada/tests/run_reliability.sh` runs the
additional isolated reliability fixtures (history corruption, event
rotation, transaction durability, audit failure handling, confirm overflow,
canonical-file type confusion, and RPC late-response desynchronization).
`sh ada/tests/run_native_syntax.sh` checks every source-derived semantic
`Omnid.Cfg` field against the production model and native OpenBSD validators
(103 fields, 52 cases, including negative controls) without committing a
candidate. `sh ada/tests/run_bgpd_native.sh` is the focused parser/model/
renderer/staged-validation/restart/drift suite for verbatim BGP native mode.
`sh ada/tests/run_bgpd_native_txn.sh` runs actual `bgpd -n` and exercises commit,
hashing, drift repair, and rollback in a private store on OpenBSD (root; no
live service changes).
`sh ada/tests/run_command_syntax_live.sh` is the separate 19-assertion,
destructive-but-reversible command-side lab check for interfaces, routes,
WireGuard, strict mode, and wireless artifacts; see `SYNTAX-AUDIT.md` for the
scope, findings, and exact restoration contract.
`ksh ada/tests/run_reliability_live.sh` is the separate destructive-but-reversible
parent-watchdog drill for the dedicated r1 lab; do not run it concurrently with
other validation or operator changes. See `RELIABILITY.md` for the completed
fault findings, exact final r1 evidence, deployment hashes, and residual
operational limits. `MEMORY-SAFETY.md` records the follow-up memory/resource
audit, the deployed ABI validation layer, and the verified remediation of all
M1–M4 findings with their original and final probe evidence.
`ROBUSTNESS-AUDIT.md` records the second-pass audit and follow-up deployment:
N1–N8 are remediated with permanent regressions, while N9 is explicitly
retracted as an invalid Ada `String` fixture.

- [SPARK I/O boundary](docs/IO-BOUNDARY.md) — exact interface command plans, checked observations, and the release dependency gate. Run `sh tests/run_io_boundary.sh` without installing a daemon.
- `tests/integration.sh` — root integration suite on a live pf system
  (399 assertions); independently verifies via `pfctl`, `ifconfig`,
  `route`, `sysctl` and `pgrep` that every claim holds — including
  end-to-end WireGuard key agreement against the wg(4) driver,
  interface-route renumber convergence, dhcpd works-or-reverts, unbound
  restart-only-on-change semantics, sysctl live + artifact parity
  (including non-curated knobs like `kern.somaxconn`), and resolver
  convergence with restore-on-unmanage
