# omnid — design (v1.0)

A transactional, unified control plane for OpenBSD: one canonical config
file, atomic works-or-reverts commits, health-verified applies, verified
rollback with an escalation ladder, continuous drift enforcement
(kqueue watcher + audit), adapters for pf, interfaces, static
routes, WireGuard, the DHCP server, the DNS forwarder, kernel sysctls,
and the box resolver, and OpenSSH-style privilege separation.
`mgd`-shaped, built on OpenBSD primitives.

## The five requirements (from the product discussion, Nov 2026)

1. **No config drift.** One canonical TOML file is the only source of
   truth; per-daemon configs are generated artifacts (banner, atomic
   tmp+rename writes), regenerated at every boot via rc ordering; drift
   is detectable with `omnid audit` and reverted with `--fix`.
2. **Instantly verified changes + auto rollback.** Commit pipeline:
   parse -> validate (`pfctl -n`) -> snapshot (live ruleset hash) -> WAL
   -> apply (`pfctl -f`, in-kernel two-phase swap) -> verify (marker
   table + enabled check) -> record. `commit --confirm N` arms an
   on-box timer whose deadline lives in `pending.json` — it survives SSH
   loss *and* daemon restarts.
3. **Single, simple config file, one language.** `/etc/omnid/omnid.conf`
   (TOML). Backup = copy the file. `rollback N` and `history` are free
   because every commit is archived (`/var/omnid/history/`).
4. **Protection against hand modifications.** Artifacts are disposable:
   `audit` compares `/etc/pf.conf` against a regeneration of the
   committed config (file drift) and the live kernel ruleset hash
   against the hash recorded at commit time (running drift) and
   reverts both with `--fix`. Hand edits to the canonical file are
   adopted only as the *candidate* — nothing reaches the running system
   without an explicit verified commit.
5. **Works-or-reverts, with a verified revert.** Failure at apply or
   verify triggers the revert ladder: **target rung** (previous config,
   expected to hash-match the pre-transaction snapshot), then **rescue
   rung** (default-deny + management pass — the only bottom rung that
   cannot fail to exist). Every revert re-runs the verify pipeline; a
   revert is only "successful" if the live hash matches the snapshot.

## Why each design choice

- **pf adapter first** because pfctl already gives the atomicity
  primitives: `pfctl -n` (acceptance test without loading), `-f`
  (two-phase in-kernel swap — pf never runs a partial ruleset), and
  deterministic `-sr`/`-sT` dumps for state comparison. The adapter
  pattern (`generate/validate/apply/verify/state_hash`) is the contract
  every later adapter (ifaces, rdomains, static routes, bgpd, iked)
  implements.
- **Marker table** (`table <omnid_m_<txn>>`): verification needs proof
  that *this exact* ruleset is live. A unique, transaction-bound no-op
  table checked via `pfctl -sT` gives that without parsing dumps.
- **WAL per transaction**: a leftover WAL at daemon startup means a
  commit died between apply and record; the kernel may hold an
  unrecorded ruleset, so startup reverts to the committed LKG. For a
  confirmed commit, WAL cleanup is deliberately deferred until
  `pending.json` is written, renamed, and directory-fsynced; a crash can
  therefore never leave the new committed blob live without its requested
  confirmation deadline. Non-confirmed commits clear any older pending
  timer before dropping their own WAL. WAL and pending unlinks fsync their
  containing directory before success is reported.
- **flock** (`/var/omnid/lock`) serializes all mutations; the CLI is a
  thin client over the daemon's Unix socket, so CLI == API == one code
  path.
- **Management protection by construction**: the adapter *always*
  injects the `[management]` pass rule ahead of operator rules, so a
  commit cannot sever SSH unless `management.protect = false` is set
  explicitly.

## Layout

```
/etc/omnid/omnid.conf           user-facing canonical mirror (published
                                by the daemon; hand edits are quarantined
                                by the watcher and stashed)
/etc/omnid/omnid.conf.candidate working candidate (never auto-applied)
/var/omnid/committed.conf       THE committed blob (daemon-owned,
                                authoritative; the mirror is published
                                from it — see v0.2 note below)
/etc/pf.conf                     SYMLINK -> /var/omnid/artifacts/pf-boot.conf
                                (created by install.sh; boot parity preserved)
/var/omnid/history/             every committed blob + index.json
/var/omnid/artifacts/           pf-boot.conf (live+boot artifact) + service artifacts
                                 (v0.7.1: no per-txn archives — history/ carries them)
/var/omnid/quarantine/          stashes of hand-edited canonical files
/var/omnid/wal/                 in-flight transaction journals
/var/omnid/pending.json         commit-confirm deadline (survives restarts)
/var/omnid/state.json           txn id + combined state hash + hashed universe
/var/omnid/sock                 root-only Unix socket (0600)
```

**v0.2 design fix — committed blob vs canonical mirror:** in v0.1 the
committed config lived *only* at `/etc/omnid/omnid.conf`, which made
hand-edit detection structurally impossible (the watcher compared the
file to itself). The authoritative committed blob is now
`/var/omnid/committed.conf`; the user-facing file is a published mirror
the watcher reverts (with the hand copy stashed to quarantine, so a
human edit is never lost — adopt it via `omnid load <stash>` +
`commit`).

## Privilege separation (v0.3)

Three processes, arranged around the key OpenBSD semantics that **pledge
and unveil are inherited across `fork()` and can only be tightened**:

```
supervisor (root, unpledged; forks, waits, tears down)
├─ server-parent (root; forked from clean supervisor, THEN pledged)
│   pledged: stdio rpath wpath cpath exec proc inet route unix
│            ps sendfd id getpw dns
│   unveil:  /dev/pf, /dev/null, /var/db (rwc), /var/empty,
│            /var/unbound, /etc/resolv.conf are the only
│            writable/create-reachable paths; artifacts read-only
│   ├─ child (_omnid user; forked from clean server-parent, THEN hardened)
│   │   pledged: stdio rpath wpath cpath unix flock fattr
│   │            — NO exec, NO inet, NO route
│   │   unveil:  only /etc/omnid and /var/omnid (plus /dev/null, /dev/log)
│   └─ (socketpair to child; the CHILD's fd to the sysctl-setter is
│       closed in the child branch of the fork — it must never have a
│       direct channel past the parent)
└─ sysctl-setter (root, unpledged; forked from clean supervisor)
    serves sysctl get/set for ANY lexically-valid knob (v0.6.1) over
    its own socketpair with the server-parent, re-validating every
    request (it trusts nothing, not even the pledged parent)
```

**Why the setter exists (v0.6):** kern_pledge.c `pledge_sysctl()`
rejects **every** sysctl(2) write (and every read outside a few
kern/vm mibs) from any pledged process, so the pledged parent cannot
set `net.inet.ip.forwarding` in-process. Exec'ing sysctl(8) from the
parent is no better: sysctl(8) self-unveils /dev "r" (and reads
/var/run/dev.db), and exec'd children inherit the parent's veil —
raw-device reads, a real capability escalation. The setter is
unpledged, so v0.6.1 has it exec `/sbin/sysctl` with a single
`name=value` argv — the authoritative name resolver (OpenBSD has no
sysctlnametomib(3); sysctl(8)'s name tables are compiled in from the
kernel headers) and type parser. Its attack surface is bounded by
the LEXICAL rules (privsep::valid_sysctl_name/value, shared with the
model and the parent's validator): a name is one argv element of
`[a-z0-9._]` with ≥2 non-empty labels; a value is printable-ASCII,
no leading dash, no '=' — the argv-injection discipline, not a knob
whitelist. Honest threat-model note: this is a marginal expansion of
power for a compromised parent, which already execs pfctl/ifconfig/
route; the value is the auditable setter surface, not a hard security
boundary. The setter exits on socket EOF (parent death), so rcctl
stop never orphans it, and the supervisor tears it down with each
generation.

**Why the tree is shaped this way:** the child is forked from the
server-parent *before* the parent pledges/unveils — a child forked from
an already-hardened process inherits its locked-down set and could
never establish the child's wider unveil (the first respawn attempt
died at `setuid`: privilege drop requires the `setid` promise). So
respawning is a supervisor concern: when the child dies, the
server-parent (which served it over a socketpair) exits too, and the
supervisor forks a fresh, clean server-parent, which forks a clean child.
Crash-rate limiting lives in the supervisor.

**Liveness is checked through the RPC loop, not just process existence.**
The privileged parent timestamps each completed child read; the child’s
once-per-second ping keeps that timestamp fresh during normal operation.
A parent heartbeat task emits only while the RPC-loop timestamp is fresh,
and the supervisor polls the heartbeat with nonblocking `waitpid`. If no
RPC progress is observed for 45 seconds, it emits `PARENT_WATCHDOG`, kills
the wedged parent, and starts a fresh generation. This covers a stopped or
live-wedged parent as well as a crashed child timer. Unexpected watcher or
timer task termination is fatal to the child, so drift enforcement and the
commit-confirm timer cannot silently disappear while the process looks
healthy. RPC I/O or decode failure poisons the child’s persistent channel,
preventing a late reply from being interpreted as the next request’s reply
and forcing the same clean recovery path.

**Threat model:**
- All untrusted parsing — TOML, client JSON, tool output — happens in
  the child, which **cannot exec anything** (no `exec` promise, no
  `/sbin` in its unveil). A memory-corruption bug in any parser can
  crash the child but cannot run code.
- The parent accepts only typed, field-validated messages — never raw
  argv. `PrivReq` validation enforces: interface names
  `[a-z0-9]{1,15}`, wg interface names `wg[0-9]+`, WireGuard keys
  44-char base64 decoding to 32 bytes, paths strictly under
  `/var/omnid/` with no `..`, addresses parsed as IPv4, endpoints as
  `v4:port` or RFC 1123 `hostname:port` (v0.8.0 — wg(8) resolves the
  hostname at apply time via getaddrinfo; the parent already holds
  the `dns` promise, ktrace-verified harness: no PLDG/NAMI
  violations), descriptions printable-ASCII and never flag-leading,
  MTU and keepalive bounds. Everything else is rejected and logged.
- The parent's unveil set makes /dev/pf, /dev/null, /var/db (dhcpd's
  lease database) and /var/empty (dhcpd's chroot target) its only
  writable paths: **a compromised parent cannot rewrite the committed
  config or the artifacts it loads** — worst case is network
  misconfiguration by loading artifacts it was told to load. The v0.4
  promise additions (ps/sendfd/id/getpw/cpath) exist only because
  exec'd dhcpd(8) needs them (it drops privileges, looks up `_dhcp`,
  chroots, and O_CREATs its lease file); unveil still confines every
  one of those operations.
- The child drops to `_omnid` (created by install.sh); the data
  directories are owned by that user, so the child manages all store
  state (history, WAL, pending, artifacts) without privilege.
- The commit-confirm guarantee is preserved across child crashes:
  the pending deadline is on disk, and the respawned child re-arms
  it during startup.

**Signal lifecycle:** the supervisor forwards SIGTERM down the tree
(async-signal-safe handler: `kill()` + `_exit(0)`); the child pings the
parent every second and exits when the parent dies, so rcctl stop never
orphans anything. The client socket is 0600 owned by `_omnid`; root
clients connect by bypassing DAC checks.

## C ABI validation boundary (2026-12-10)

The all-Ada runtime still crosses OpenBSD's C ABI. That boundary is split into
three explicit layers:

```text
daemon/adapters -> Omnid.Abiio -> Omnid.Csys -> libc/kernel
                         ^
                  Omnid.Abi (pure SPARK result/count validators)
```

`spark-core/src/omnid-abi.ads` is the proved contract layer. `Read_Count`
accepts exactly `0 .. capacity`, `Write_Count` accepts exactly
`1 .. remaining`, `Request_Ok` pins request capacity, `File_Size_Ok` rejects
negative or over-cap metadata, and `Add_Within_Cap` rejects `Total > Cap`
before subtraction and `Amount > Cap - Total` before addition. The hostile
result suite covers negative, over-cap, `Integer_64` extreme, and `2^64`
wrap cases (1,347 checks). The whole core is 4,581 obligations across 11 units
with no unproved entries.

`ada/src/omnid-abiio.adb` is the only production unit that performs raw
address-based variable-length `read`, `write`, and `kevent` calls. Invalid
requests fail before C. External counts are validated before conversion,
slicing, offset advancement, or event consumption; invalid writes return zero
rather than advancing. `Kevent_Add` passes an aliased local record, and
`Kevent_Read` bounds both the requested and returned counts by the actual
four-event array. Fixed-layout syscalls remain in `Omnid.Csys`; their target
layouts are checked by the r1 C ABI probe and are not mislabeled SPARK-proved.
The kernel's data truth and libc behavior remain external assumptions backed
by those probes, real-I/O controls, differentials, and ktrace.

Regular-file reads carry per-domain caps: config and event data 1 MiB, secrets
4 KiB, resolver text 64 KiB, and history/state/artifacts 16 MiB. The generic
regular-file fallback is also capped at 16 MiB. Both fstat metadata and the
actual running byte total are checked, so growing a file after fstat cannot
defeat the cap; over-cap and exception paths close the descriptor. Existing
operator-facing secret-size errors are preserved when the cap fires.

This proves omnid's count/capacity handling, not C's semantic truth or the
whole daemon. The follow-up redaction and decoder work closed the remaining
plain-Ada M1/M2/M4 findings with bounded streaming results and destination-
capacity guards; `MEMORY-SAFETY.md` records all four remediations and their
original versus final probe evidence.

## Adapters (v0.2)

Every adapter is a **declarative diff-applier**: given the desired
config section and the previously-reflected config, it computes the
minimal action set against live state and executes it. Rollback is
therefore just deploying the old config through the same machinery —
no imperative inverse-op journals to maintain.

Apply order (dependency order): **interfaces -> WireGuard -> static
routes -> pf -> dhcpd** (v0.4).

- **pf**: generate artifact (banner + marker rule + injected management
  protection + operator rules) -> `pfctl -n` (validate) -> atomic
  artifact write + `pfctl -f` (in-kernel two-phase swap) -> verify the
  txn-bound marker rule is live.
- **interfaces** (`[interfaces.<name>]`): addresses (`alias`/`delete`),
  MTU, description, link state. **Managed-subset semantics**: addresses
  managed in the previous committed config but absent now are removed;
  addresses omnid never managed are left alone (`strict = true` makes
  `ips` authoritative). `create = true` creates missing interfaces
  (loN/vlanN/gifN) and destroys them when they leave the config.
- **static routes** (`[routing.static]`): three forms, all semantics
  verified against route(8) (v0.4.1):
  - gateway routes (`gateway = "a.b.c.d"`): `route -n add -net
    <prefix> <gw>`; verification compares the `gateway:` line.
  - /32 host routes: route(8) rejects `-net X/32` ("netmask
    missing"), so /32s use the `-host` form throughout. `route get
    -host X` NEVER reports "not in table" — an absent host route
    falls through to the default (or a covering net) route with exit
    0 — so absence is detected by requiring the `destination:` line
    (which names the matched route, not the query) to equal the
    queried address.
  - interface routes (`interface = "wg0"`): "destination directly
    reachable" — `route add -iface -net <prefix> <addr-on-if>`.
    `-iface` is a FLAG (clears RTF_GATEWAY); the gateway token must
    be an address ON the interface (`-iface wg0` alone dies with
    "bad address"), so omnid resolves the interface's primary IPv4
    address. Verification compares (no gateway line) + interface +
    `if address:` — the ifa comparison is what makes an interface
    renumber converge. Managed-subset: routes previously in the
    committed config but absent now are deleted; foreign routes are
    never touched.
- **WireGuard** (`[wireguard.<name>]`, v0.4; applied via wg(8) since
  v0.7): the wg-specific state of an interface — private key, listen
  port, peer set. Since v0.7 all key-bearing operations go through
  `wg set` (wireguard-tools — omnid's ONE package dependency): the
  private key and PSKs travel as 0600 FILES under /var/omnid/tmp that
  the child writes and root wg(8) reads, because OpenBSD exposes any
  process's argv to every local user via ps(1) and the old ifconfig
  `wgkey`/`wgpsk` verbs put the secrets there (security-audit H1,
  empirically confirmed). Per-peer `wg set` (never `setconf`'s
  full-replace) preserves managed-subset semantics exactly; peer
  descriptions (OpenBSD ifconfig `wgdescr` extension, not wg(8)) are
  not secret and stay on ifconfig. The interface itself (existence,
  addresses, mtu, link state) is owned by the interfaces adapter; a
  `[wireguard.X]` section therefore requires an `[interfaces.X]`
  section (enforced at model check, which also rejects self-peers —
  the kernel silently drops a peer whose public key equals the
  interface's own). Managed-subset: live peers absent from the config
  are removed only if the previous config managed them (or
  `strict = true`).
- **WIRELESS** (`[interfaces.X.wireless]`, v0.6; artifact-based since
  v0.7.2, immediate-apply since v0.7.3): omnid writes the managed
  `/var/omnid/artifacts/hostname.X` artifact and `/etc/hostname.X`
  is a symlink to it (the pf pattern, seeded at install for
  wireless-capable interfaces). Two application paths share one
  artifact: netstart(8) applies the single `ifconfig X nwid … wpakey …
  chan … media autoselect [mode M] [mediaopt hostap] up` line at
  boot, and when the target is a LIVE wireless radio (an interface
  reporting ieee80211 state), a commit applies the same line
  immediately — the exact per-line action of `sh /etc/netstart X`,
  executed directly from the artifact with every token re-validated
  (no shell: netstart itself cannot run under the parent's static
  unveil — it reads /etc/rc.conf and a dynamic /etc/hostname.X path —
  and its exit code does not reflect per-line ifconfig failures).
  Wireless changes therefore take effect with no reboot on real
  hardware; non-radio interfaces stay boot-pending. The wpakey never
  crosses the runtime RPC surface; the parent reads it from the 0600
  artifact only inside the apply window, where it appears in the
  ifconfig argv exactly as it would under netstart itself.
  Verification and drift compare the artifact against a fresh
  regeneration AND, for live radios, the parsed ieee80211 state
  (nwid/chan/mode/hostap, wpakey by presence). Keyword order is the
  source-verified v0.6 sequence (nwid before wpakey, media before
  mode). netstart facts, all VM-verified on the target: lines are
  split on RAW whitespace with no quote processing (nwids with
  spaces are rejected at model check, as are leading-dash nwids —
  the apply path refuses dash-prefixed tokens); comment lines are
  skipped; non-inet lines are applied verbatim; netstart normalizes
  the file to root:wheel, so the _omnid-owned artifact draws a
  cosmetic "insecure, fixing permissions" boot warning and a chown —
  the supervisor's chown loop restores ownership at daemon start,
  and atomic tmp+rename lets the child replace the root-owned file
  regardless.
- **DHCP server** (`[dhcpd]`, v0.4): generated `/etc/dhcpd.conf`
  artifact (`/etc/dhcpd.conf` is a symlink, the pf pattern), validated
  by `dhcpd -n -c <artifact>`, converged by service control: dhcpd has
  no reload, so a change is stop + start through the parent, with the
  service bounced only when the artifact or listen set changed or the
  service state is wrong (audit/repair re-deploys are not restarts).
  Host reservations (`[dhcpd.hosts."<name>"]` with `mac` + `address`,
  validated case-insensitively against the configured subnets, emitted
  as `host <name> { hardware ethernet ...; fixed-address ...; }`).
  Shared networks (v0.8.0): a subnet may declare
  `shared_network = "<name>"`; members are grouped into one
  `shared-network <name>` block in the artifact (subnets sharing a
  physical network — `dhcpd -n` remains the semantic gate; the
  host-reservation address check is unchanged). Absent section =
  never touched; `enabled = false` = managed but stopped; section
  removed after being managed = stopped.
- **DNS forwarder** (`[unbound]`, v0.5): generated
  `/var/unbound/etc/unbound.conf` artifact (symlink to
  `/var/omnid/artifacts/unbound.conf`; unbound reads it pre-chroot, so
  the pf symlink pattern works unchanged), validated by
  `unbound-checkconf <artifact>` — which even resolves `interface:`
  names via getaddrinfo, so a nonexistent listen interface fails
  validate pre-commit (and validate must omit interfaces the
  interfaces adapter will create later in the same commit, checking
  them itself instead). unbound's SIGHUP is NOT a config reload
  (VM-verified: a port change survives SIGHUP), so changes are stop +
  start; unchanged re-deploys never bounce DNS. `listen` entries are
  emitted as interface NAMES (unbound binds their addresses at
  start — renumbering an interface therefore needs a restart, which
  any `listen` change triggers). Access is default-refuse with
  localhost always allowed; `forwarders` become a catch-all
  forward-zone (required when enabled); `records` become
  `local-zone ... static` + `local-data` A records with the zone
  derived from each record's last two labels. DNSSEC (v0.8.0):
  `dnssec = true` emits `auto-trust-anchor-file` pointing at
  /var/unbound/db/root.key. v0.10.1, per unbound.conf(5): the RFC5011
  anchor is WRITTEN by the daemon on every probe — "the Unbound user
  must have write permission. Write permission to the file, but also
  to the directory it is in (to create a temporary file)" — so
  install.sh owns db/ and root.key as _unbound (a plain
  unbound-anchor run, including the one /etc/rc.d/unbound performs,
  leaves root:wheel and silently breaks RFC5011 updates on a stock
  box too), and the parent unveils /var/unbound/db "rwc" (a
  more-specific nested unveil replaces the parent "r" for that
  subtree — unveil(2) "if and only if no more specific matching
  unveil exists at a lower level", harness-verified). A missing
  anchor fails unbound-checkconf, so the commit fails cleanly. DoT
  (v0.8.0): `tls_upstream = true` switches the forward-zone to
  `forward-tls-upstream: yes` with
  `tls-cert-bundle: /etc/ssl/cert.pem` and per-forwarder
  `"ip#tls-name"` entries emitted as `forward-addr: ip@853#tls-name`
  (unbound.conf(5) forward-addr: "@" port first, then "#" name);
  the model check REQUIRES a tls-name on every forwarder when
  tls_upstream is set (the man page allows omitting the name — "any
  name is accepted" — which means NO certificate validation; omnid
  is deliberately stricter). Whole-document native mode (`mode = "native"`
  plus a multiline `config`) is the first native-language coverage increment:
  the parser rejects every typed-only field, including explicitly empty
  fields and `[unbound.records]`, while `enabled` retains its service/resolver
  semantics. The renderer emits the native body after the standard banner,
  adds only a missing final newline, and preserves arbitrary triple-quote
  sequences through canonical TOML round-trips. Validation, apply, verify,
  drift, and rollback reuse the same artifact/service path as typed mode.
  Native `include: {{resource:name}}` (also accepted with the reference in
  double quotes) expands text from `[unbound.resources]` inline at that exact
  position. Unknown references, unmanaged paths, invalid names, and nested
  includes fail during model checking; expansion is capped at 15 MiB. Because
  validation and generation share this expansion, the primary artifact hash,
  drift repair, and rollback cover the complete included content without any
  new companion-file write surface. `[unbound.files]` adds non-secret external
  files through `{{file:name}}`: validation stages candidate content privately;
  apply writes an omnid-artifact source at 0600 and the privileged parent
  publishes only the derived `/var/unbound/etc/unbound-file-<name>` destination
  as root:wheel 0644. Names are validated independently at model and parent
  boundaries; neither paths nor file contents cross the RPC interface. Apply,
  verify, drift, repair, rollback, and deterministic `unbound-file:<name>` state
  preimage lines cover published bytes, and stale source/published files are
  deleted. A file-only change triggers service convergence. Secret material is
  deliberately outside this 0644 surface; arbitrary other external filenames
  remain native-document dependencies, not omnid-managed resources. Same
  absent/false/removed semantics as dhcpd.
- **BGP daemon** (`[bgpd]`, v0.10.0): the pf/dhcpd/unbound artifact
  pattern with one crucial difference in the default typed mode — a
  typed-to-typed config change on a RUNNING daemon is a SIGHUP
  **reload**, not a restart: bgpd re-reads
  /etc/bgpd.conf and soft-reconfigures without dropping established
  sessions (VM-verified: all four bgpd PIDs survive the HUP; an
  `omnid audit --fix` after a hand-edit reloads too, still without a
  restart). Managed: router_id, local_as, fib_update, neighbors
  (remote/remote_as/description/multihop/local_address, and
  `md5_key_file` — TCP-MD5 keys from the secret store; bgpd requires
  HEX keys, enforced at generate time and by `bgpd -n`), and
  originated networks. Validation gate: `bgpd -n -f <artifact>` (the
  parent execs it; bgpd runs under the parent's veil with just
  `/usr/sbin/bgpd` rx + `/var/bgpd` r — harness-verified: its
  self-managed 4-process privsep (root main + SE + RDE + RTR engine
  as _bgpd), chroot, and the /var/run/bgpd.sock.0 control socket all
  work, unix-socket bind being not veil-gated; a stale socket is
  unlinked at next start). /etc/bgpd.conf symlinks to the managed
  artifact (installer seeds from an existing config); /var/bgpd is
  pre-created by install.sh (validate fails closed if missing — bgpd
  without its chroot dir would silently degrade its own sandbox).
  Verify/drift cover the artifact regeneration (md5 key rotation is
  picked up: the regeneration re-reads the secret, drift triggers,
  `audit --fix` reloads) and the process state — NOT neighbor session
  state, which depends on the peer being up (normal operation, not
  drift). v0.10.1, per bgpd.conf(5) FILTER ("filters all BGP
  messages, including its own announcements, and blocks them by
  default"): the generator emits the minimal default policy —
  `allow to any prefix <p>` for every originated network and
  `allow from <neighbor>` for every configured neighbor — without
  which the network statements would originate NOTHING and no
  neighbor route would ever be accepted; bgpd's default-deny still
  covers everything else (no accidental transit by omission).
  CAVEAT from bgpd.conf(5): "After changing keys, a session
  needs to be reset to use the new keys" — HANDLED since v0.11.1:
  after a reload, the adapter diffs the md5 clause per neighbor
  between the old and new artifact (the one signal that catches
  both a config change AND a secret-file rotation picked up by
  `audit --fix`, where old config == new config) and resets the
  affected sessions with `bgpctl neighbor <peer> clear` (bgpctl(8):
  "Stop and restart the BGP session"; and "Changes to the following
  neighbor options ... only take effect when the session is reset:
  ipsec and tcp md5sig"). A reset failure is fatal to Apply: the
  adapter restores the previous artifact, reloads/resets the previous
  session state where possible, and leaves the old artifact in place so
  the next audit retries instead of accepting the new hash without a
  reset. bgpctl is exec'd from the parent
  (BGPCTL rx in the veil, /var/run/bgpd.sock.0 rw name-matched);
  it self-pledges to a subset of the parent's set. The
  `tcp md5sig password <secret>` form shipped in v0.11.1 as
  `md5_password_file` (any passphrase; exactly-one-of with the hex
  `md5_key_file`).
- **Raw policy surface** (`[bgpd.policy]`, v0.11): operator-authored
  `defines` (prefix-set/as-set/origin-set/roa-set/rtr blocks — the
  bgpd.conf(5) MACROS AND SETS and top-level statements) and `rules`
  (allow/deny/match filter rules), emitted verbatim into the
  artifact. This is the pf contract applied to bgpd: omnid
  guarantees the config PARSES (`bgpd -n`), LOADS, the daemon runs
  it, and every change has a verified rollback — POLICY INTENT is
  the operator's, exactly as with [firewall] rules and pfctl -n, and
  exactly what the big iron guarantees (Junos `commit check` /
  IOS XR `commit confirmed` check the same things and nothing more).
  Merge semantics are well-defined by bgpd.conf(5) FILTER: rules are
  evaluated first-to-last and the LAST matching allow/deny decides,
  so raw rules are emitted AFTER the generated defaults — a raw
  `deny` overrides a generated `allow`, and bgpd's default-deny
  stays the floor. Defines are emitted BEFORE the typed globals (a
  filter referencing a set needs it defined first; `bgpd -n` rejects
  undefined references with "prefix-set '%s' not defined", parse.y).
  Ownership and secret discipline, enforced at load time
  (model::bgpd_raw_line_check) with `bgpd -n` as the semantic gate:
  - `neighbor`/`AS`/`router-id`/`network`/`fib-update` first-tokens
    are rejected in defines — those clauses belong to the typed
    sections (single ownership keeps managed-subset and rollback
    reasoning sound; bgpd's parser only WARNs on some duplicates);
  - rules must start with the three FILTER actions (allow/deny/match);
  - no raw line may contain `md5sig` — TCP-MD5 secrets can appear in
    neighbor AND rtr blocks in bgpd.conf, and the secret store
    (`neighbors[].md5_key_file`) is the only path, so the config
    blob, diff and history stay secret-free by construction;
  - single-line, printable ASCII, 1..=512 bytes, no comments
    (clean load-time errors, the audit M9 rule).
  Also in v0.11: `route_reflector = true` on a neighbor emits the
  RFC 4456 `route-reflector` clause (iBGP-only per bgpd; the
  optional cluster ID is `cluster_id = "<IPv4>"`, bgpd.conf(5):
  "An optional cluster ID can be specified; otherwise the BGP ID
  will be used"). v0.11.1 completes the neighbor model:
  - **IPv6 neighbors**: `remote` and `local_address` accept IPv4 or
    IPv6 (strict std-parser literals; bgpd(8) takes both).
  - **`md5_password_file`**: the `tcp md5sig password` secret form
    (any printable passphrase, RFC 2385-bounded; exactly-one-of with
    the hex `md5_key_file`).
  - **`extra = [...]`**: raw neighbor-block clauses — the long tail
    of bgpd neighbor options (max-prefix, announce, holdtime,
    add-path, ...). Top-level allow/deny/match filters belong in
    `[bgpd.policy]`, not in this neighbor-block surface. Same
    lexeme discipline as [bgpd.policy]; clauses owned by the typed
    fields (remote-as, descr, local-address, multihop,
    route-reflector) and any md5sig secret are rejected at load
    time; `bgpd -n` is the gate. The typed fields plus these two raw
    surfaces cover the intended neighbor and policy workflows without
    implying that arbitrary raw input is valid. Typed `networks` are
    literal prefixes; the `network connected/static/priority/rtlabel`
    statement forms are not exposed by that typed field. They can instead be
    authored in whole-document native mode, subject to the subset guards below.
- **BGP whole-document native subset** (`[bgpd] mode = "native"`): the shared
  `enabled` flag retains service semantics while a nonempty `config` carries
  the complete native document. `router_id`, `local_as`, `fib_update`,
  `neighbors`, `networks`, and `policy` are mutually exclusive with native
  mode even when explicitly empty/default, including empty nested neighbor or
  policy tables. `config` without native mode and unknown modes fail closed.
  Canonical TOML preserves the native document through render/parse cycles,
  including embedded triple-double-quote sequences. Generation emits the
  standard banner followed by the native bytes and appends only a missing
  final LF; outside managed include statements it copies raw source spans, so
  escapes and comments are not lexer-normalized. No typed defaults or filters
  are inserted. Validation stages the expanded generated artifact and
  delegates syntax authority to `bgpd -n -f`. This is deliberately the first
  self-contained subset, not a claim that the whole bgpd language is managed.
- Native lexical ownership guards reject `md5sig`, `ipsec`, `socket`, and
  `dump` tokens outside comments and single/double-quoted strings.
  Authentication needs managed secret and session semantics; dump/socket need
  output/control path policy. Unquoted `$` macro references are likewise
  rejected with deferred-expansion handling so expansion cannot synthesize a
  restricted keyword. Unquoted backslash and backslash-newline handling follow
  bgpd's lexer, including continued comments. Expansion-sentinel bytes `0x01`
  and `0x02` are rejected everywhere, including comments and quoted strings,
  because bgpd discards them before tokenization. Comments and quoted
  descriptive occurrences remain legal. Inline ROA/ASPA and non-authenticated
  RTR are expressible; native secrets, custom paths, and macro expansion are
  future increments.
- **Managed BGP include resources** (`[bgpd.resources]`): a literal
  statement-start `include "{{resource:name}}"` (single quotes also accepted)
  is replaced inline by the named resource. Only that closed form is managed;
  escaped/spliced or non-initial include tokens, unquoted references, external
  paths, unknown names, nested includes, and invalid declared names fail
  closed. Resource maps are native-mode-only, including explicitly empty
  tables in typed mode. Repeated references are expanded, with a final LF
  added to nonempty resource text when needed to separate the following
  statement, and expansion is capped at 15 MiB to leave room below the
  artifact read cap. `Cfg.Check` and `Bgpd.Generate` call the same expander,
  and the expanded document passes the native lexical fence again. Primary
  artifact hashes, resource-only stop/start convergence, staged validation,
  drift repair, and rollback therefore cover the full included bytes without
  introducing a new companion-file write surface.
- Native lifecycle intentionally differs from typed SIGHUP convergence: any
  native artifact change and either typed/native transition use stop/start.
  This covers RTR/session changes without an established checked reload
  contract and tears down sessions left by old typed MD5 peers. An unchanged
  native artifact does not restart the service; typed-to-typed reload and MD5
  reset handling are unchanged. Verify, state hashing, and drift cover native
  artifact bytes plus requested process state only. RTR caches/sessions,
  rpki-client output, isakmpd state, MRT output, and other runtime dependencies
  are outside artifact drift coverage. Native `-n` validation is not hermetic
  with respect to those dependencies.
- **IKEv2 daemon** (`[iked]`, v0.12.0) — the last daemon of the
  original adapter contract. The pf/dhcpd/unbound/bgpd artifact
  pattern:
  - Artifact: /var/omnid/artifacts/iked.conf; **/etc/iked.conf is a
    symlink to it** (install.sh). NOTE: iked's default config path is
    /etc/iked.conf — /etc/iked/ is the daemon's OWN directory
    (ca/, certs/, private/, pubkeys/) and is deliberately left to
    the operator; omnid manages the conf only.
  - Managed: `globals` (raw top-level lines: listen/set/couple/...;
    `user` (EAP plaintext credentials), `psk`, `include` (single
    source of truth) and `ikev2` banned as first tokens) and
    `policies` — typed traffic selectors (name/proto/from/to/
    local/peer/srcid/dstid) with `extra` raw clauses (ikesa/
    childsa proposal blocks, tag, tap, ...; owned first-tokens and
    any `psk` banned), the bgpd-completion shape.
  - Secrets: `policies[].psk_file` → secret store (bare even-length
    hex, ≤2048 chars, i.e. iked's IKED_PSK_SIZE bound); the literal
    `psk 0x<hex>` goes ONLY into the 0600 artifact — the bgpd md5
    pattern. iked's native `psk file <path>` form was considered and
    REJECTED: with it the artifact is content-invariant under a
    rotation, so drift detection could not see a rotated PSK while
    the daemon kept running the old key.
  - Validate: `iked -n -f <artifact>` (iked.8: "Configtest mode. Only
    check the configuration file for validity."). The parser
    resolves PSK content AT PARSE TIME (parse.y keyspec →
    parsekeyfile), so the -n gate validates the real key; a missing
    or invalid secret fails validate fail-closed.
  - Reload: **`ikectl reload`**, never SIGHUP — only iked's
    privileged parent handles HUP (iked.c parent_sig_handler); its
    children would take the default action and die. Established SAs
    survive a reload: re-auth happens at rekey (IKE semantics —
    no per-segment signature pins a session to the old key, unlike
    TCP-MD5), so NO session reset is needed on PSK rotation.
  - **Artifact ownership contract (suite-discovered)**: iked's
    parser (parse.y check_secrecy) REFUSES config files not owned by
    root or the parsing user ("owner not root or current user") —
    and the parser runs as root at start AND on every ikectl reload.
    The _omnid child can therefore neither own nor write any file
    iked reads: the iked artifact is PARENT-OWNED end to end
    (root:wheel 0600 forever) — `IkedDeploy` writes it in place
    (no tmp+rename: a rename would re-own the file to the child),
    `IkedShow` reads it back for drift/verify (the child cannot read
    a root-owned 0600 file), and `IkedTest` content-tests against a
    parent-written validate file. The unpledged supervisor restores
    root:wheel after its recursive _omnid chown each generation. No
    chown(2) from the pledged parent anywhere — chown would have
    needed the "fattr"+"chown" promises; the parent-owned-file design
    widens nothing but the veil (two rwc file-level entries).
  - Pledge/unveil (source- and suite-verified under the exact
    parent set): iked's privileged parent self-pledges
    "stdio rpath proc dns inet route **wroute** sendfd" (iked.c) —
    wroute is the SADB/flow write promise via PF_KEY, and pledge can
    only tighten, so omnid's parent set gained `wroute` (documented
    widening: a compromised parent could write routing-socket
    state directly; the exec'd iked operates the same kernel surface
    anyway). Veil adds /sbin/iked rx, /usr/sbin/ikectl rx,
    /var/run/iked.sock rw (name-matched like resolv.conf; ikectl
    self-pledges "stdio" on the connect path). iked self-daemonizes
    (iked.8: -d = "Do not daemonize"), so the start pattern matches
    dhcpd/unbound/bgpd.
- **Kernel sysctls** (`[sysctl]`, v0.6; arbitrary entries since
  v0.6.1): any knob sysctl(8) can resolve — `hw.setperf`,
  `kern.somaxconn`, `net.inet.tcp.keepidle`, string knobs like
  `kern.hostname`, etc. Names/values pass strict lexical rules
  (structure + charset + argv discipline), and existence is verified
  live: every knob must read back through the setter at commit time.
  Values are applied by the unpledged sysctl-setter (below), which
  execs sysctl(8), and verified by read-back (which also feeds the
  combined hash). Boot persistence via the `/etc/sysctl.conf` symlink
  artifact (rc applies it before netstart) — and since BOTH paths go
  through sysctl(8), live and boot accept exactly the same set of
  knobs. Managed-subset: an empty section never touches the
  installer-seeded artifact; knobs removed from the config keep their
  runtime value until reboot, but the regenerated artifact restores
  the kernel default at the next boot.
- **Resolver** (v0.6): `/etc/dhcpleased.conf` artifact (symlink, the
  pf pattern) gains `interface <if> { ignore dns }` for every
  `dhcp = true` interface, so WAN leases never propose upstream
  resolvers to resolvd. `/etc/resolv.conf` is managed IN PLACE by the
  parent (not a symlink — resolvd(8) renames over the path, which
  would destroy a symlink; the parent's file-level unveil matches by
  terminal NAME in kern_unveil.c, so reads/writes survive resolvd's
  renames): while `[unbound]` is enabled it leads with
  `nameserver 127.0.0.1`, and verification requires the desired
  content as a PREFIX (resolvd may legitimately keep learned entries
  below user-managed lines on boxes whose WAN is not omnid-managed);
  when unbound is unmanaged/disabled, the installer-saved operator
  copy is restored. dhcpleased's lifecycle belongs to rc (it is started
  unconditionally before the network; omnid never starts/stops it —
  exec'ing dhcpleased from the parent would require granting
  /dev/bpf, a raw-packet-capture device, which is deliberately not
  done). A dhcpleased.conf change therefore applies at the next
  dhcpleased restart — normally a boot.

**Combined state hash**: the snapshot used for verified reverts hashes
the pf ruleset dump (marker-filtered) plus the parsed state of every
interface, wg interface and route get in the **universe** (union of
desired+old — symmetric, so a commit's pre-hash and its expiry-revert
post-hash cover identical universes), plus dhcpd and unbound lines
(service running + installed artifact hash — deterministic; both are
singletons so they need no universe entries). The universe is persisted
in the state file so status/audit comparisons reproduce it exactly.

## WireGuard verification: deriving the public key (v0.4)

ifconfig(8) never displays a wg interface's private key or a peer's
PSK value — only the *derived* public key (`wgpubkey`) and PSK
*presence* (`wgpsk (present)`). Verification therefore READS the
kernel through ifconfig (base system, no secret disclosure) while
APPLICATION WRITES through wg(8) (secret-bearing, file-based input):

- `private_key` is verified by deriving its X25519 public key
  in-process (src/crypto.rs, RFC 7748, no dependencies — the OpenBSD
  build must stay offline-buildable) and comparing against the
  kernel's `wgpubkey`. A commit whose verify passes is therefore
  also an end-to-end agreement proof between this X25519 and the
  wg(4) driver's own derivation; the integration suite asserts it
  against the live kernel AND cross-checks with `wg show`/`wg pubkey`.
- `preshared_key` is verified by presence only. A wrong PSK *value*
  is indistinguishable from ifconfig's viewpoint and surfaces as
  failed handshakes at runtime. Documented limitation.

### Secret transport (v0.7, audit H1 fix)

OpenBSD exposes any process's argv to every local user via ps(1)
(there is no kern.ps_argsopen — that is FreeBSD — and no per-process
argv hiding). The old apply path (`ifconfig wgX wgkey <key>`) put the
wg private key, PSKs — and separately the wireless wpakey — in
ps(1)-readable argv of a root process; a probe user on the target VM
captured a root process's argv this way. The fix:

- Apply through wg(8): `wg set <if> private-key <file>` and
  `peer <pub> preshared-key <file>` read secrets from FILES, so argv
  carries only public keys, paths and numbers (unit-tested:
  wg_set_peer_argv).
- The child writes each secret to a 0600 file under /var/omnid/tmp —
  created 0600 from the first syscall (atomic_write), under a
  supervisor-wide umask 077 — and deletes it the moment the parent's
  exec returns; crashes are covered by sweeps at deploy start and in
  crash recovery.
- wg(8) does not self-pledge and runs on the parent's inherited
  promise set (VM-verified under the exact parent pledge+unveil);
  /usr/local/bin/wg is unveiled "rx".
- Per-peer `wg set`, not `setconf`: a peer the request does not
  mention is untouched, preserving managed-subset semantics
  (setconf is a full peer-list replace and would need live PSK
  values of unmanaged peers, which no reader discloses).
- vm-verified quirk: a peer whose public key equals the interface's
  own public key is silently dropped by the kernel (wg(8) exits 0
  with no peer installed) — model::check rejects self-peers.
- Residual, CLOSED (v0.9.0): secrets in the CONFIG BLOB. Config now
  references secret FILES instead of embedding values —
  `private_key_file`, `preshared_key_file`, `wpakey_file`, each
  pointing at a 0600 file under /var/omnid/secrets (managed with
  `omnid secret set/ls/rm`; values arrive over the root-only control
  socket and are never echoed). With the file form, key material
  exists in exactly one file per secret — not in committed.conf, the
  candidate, the transaction history, or any CLI output; wg(8) reads
  the file directly (embedded keys keep their transient tmp handoff).
  Rotation = `omnid secret set` + `omnid audit --fix`: the audit
  re-derives the pubkey from the file, sees kernel drift, and
  re-applies. Check() validates secret PATHS only; existence and
  content fail closed at apply/verify (a missing file fails the
  commit and reverts; an unreadable one shows as drift). The embedded
  fields remain supported for compatibility — operators who embed
  accept the old residual by choice.
- Residual, documented accepted risk: the wpakey appears in the
  applying ifconfig's argv during the wireless apply window —
  milliseconds at boot or during a wireless change on a live radio —
  identical to what `sh /etc/netstart <if>` itself does, and never in
  steady-state operation. The box should not host untrusted local
  accounts.

### v0.9.1 hardening (security review findings)

- **Capped parent file reads (M-1)**: the parent's only two
  child-supplied file reads (IfWlanApply's wireless artifact,
  ResolvDeploy's resolv seed) are capped at 64 KiB — a compromised
  child planting an arbitrarily large file in its own /var/omnid tree
  can no longer OOM the root parent. Same allocation-point discipline
  as the v0.7.1 protocol caps.
- **atomic_write (L-1/L-2)**: tmp names are unique per process and
  call (`<name>.tmpnew-<pid>-<n>`), so same-stem targets (a.key /
  a.conf — the old `with_extension("tmp.new")` mapped both to
  a.tmp.new) and concurrent writers can never share a tmp file; and
  `create_new` (O_EXCL) refuses a pre-existing or planted file at the
  tmp path — the create mode is always enforced and a symlink plant
  can never be followed (a stale tmp is unlinked and retried once).
  Failures remove their tmp; startup sweeps `*.tmpnew-*` leftovers
  (I-1).
- **`omnid diff` redaction (I-2)**: embedded secret VALUES
  (private_key / preshared_key / wpakey) are replaced with
  `<redacted>` in diff output; the `_file` reference forms are paths
  and are not redacted. The changed flag is computed before
  redaction, so rotations still surface as changes.
- **stdin overflow (I-3)**: `omnid secret set` errors on input over
  4096 bytes instead of silently truncating.
- **Directory modes (I-4)**: /var/omnid, artifacts/ and /etc/omnid
  are 0750 (re-asserted at every daemon start) so local users cannot
  list filenames; every consumer opens as root or the owner.
- **Documented, inherent (I-5)**: the parent holds the `dns` pledge
  and a compromised child can already make it resolve names it
  chooses (pf table hostnames predate v0.8.0; wg endpoint hostnames
  and unbound-checkconf interface names add to the class) — a
  low-bandwidth resolve-success oracle. Bounded by the child already
  holding full network configuration authority; accepted.
- **Documented, by design (I-6)**: rollback restores secret
  REFERENCES — the CURRENT secret file content applies. Rotation is
  deliberately not rolled back (rolling back to an old key would
  resurrect a possibly-compromised secret).
- **Documented procedure (I-7)**: operators who used embedded secrets
  before v0.9.0 have old values in history/ blobs. One-time purge
  after migrating to the store: stop the daemon, remove
  /var/omnid/history/*.json (history is advisory; the committed
  config and audit state survive), restart. Rollback depth is the
  price of the purge.

### Control-plane client authentication & DoS bounds (v0.7.1, audit fixes)

- **Two-gate client auth (H2)**: the socket is 0600 `_omnid` (outer
  DAC gate — only root and _omnid can even connect), and the daemon
  additionally verifies `getpeereid(2) == 0` on every accepted
  connection (inner gate). The socket chmod is now FATAL on failure
  (an unguarded socket hands the full root-equivalent control plane
  to every local user), and the supervisor's `umask(077)` covers the
  bind()-before-chmod window.
- **Bounded readers, non-blocking accepts (M4)**: every protocol line
  is read through a size cap at the allocation point (4 MiB client
  requests, 1 MiB internal privileged lines, 16 MiB responses), all
  client connections get SO_RCVTIMEO/SO_SNDTIMEO, and each connection
  is served on its own thread — a connected-but-silent client can
  never freeze the control plane.
- **No permanent crash give-up (M5)**: the supervisor backs off
  exponentially (1s→64s) instead of exiting after 5 crashes — a dead
  supervisor is a dead router, and rc.d does not respawn it.
- **Typed protocol routing (M6)**: the parent parses each request as
  the typed PrivReq enum and re-serializes sysctl variants for the
  setter — no more substring matching on the raw wire line.
- **Injection-proof pf interpolation (M7)**: `firewall.tables`
  addresses and `management.nets` are charset-validated (no
  whitespace/braces/newlines), so nothing operator-supplied can
  escape the generated artifact's table/rule wrappers; pfctl -n
  remains the semantic gate.
- **Read-side parsing scoping (M8)**: ifconfig flags/mtu are parsed
  from the interface header line only — a description containing
  "flags=<UP" can no longer corrupt the parsed link state.
- **Model-level description check (M9)**: interface descriptions are
  argv-injection validated at load (same rules the parent enforces),
  failing cleanly instead of mid-commit.
- **No unbounded artifact growth (M10)**: per-transaction artifact
  archives are gone (the indexed history blobs carry the same
  content); startup prunes archives left by older versions.

Back to the read-side bullets from the verification model above:

- tx/rx counters and handshake timestamps are excluded from the
  hashed state; peer detail lines are parsed by their two-tab
  indentation (as ifconfig.c wg_status prints them), not keyword
  order.

## The five requirements, as enforced in v0.2

1. **No config drift.** The committed blob is authoritative; the
   canonical mirror and the pf artifact are published artifacts. The
   kqueue watcher content-checks both at least every 3 seconds and
   auto-repairs artifact drift / quarantines canonical hand edits
   (stash + restore). `omnid audit` reports four drift layers (pf
   file, pf running, interfaces, routes); `--fix` re-deploys.
2. **Instantly verified changes + auto rollback.** Unified pipeline:
   parse -> validate (ALL adapters, e.g. pfctl -n + interface
   existence) -> snapshot -> WAL -> apply (iface -> route -> pf) ->
   verify (per adapter) -> record. `commit --confirm N` arms an
   on-box timer whose deadline lives in `pending.json` — it survives
   SSH loss *and* daemon restarts.
3. **Single, simple config file, one language.** TOML. `rollback N`,
   `history`, and backup are all the same operation because every
   committed blob is archived.
4. **Protection against hand modifications.** Artifacts are
   disposable and watched; canonical hand edits are quarantined
   (never lost, never silently applied — adopt via `omnid load` +
   `commit`).
5. **Works-or-reverts, with a verified revert.** Failure at apply or
   verify triggers the revert ladder: **previous/LKG rung** (deployed
   through the same pipeline, with the expected-hash comparison when
   known), then **rescue rung** (default-deny + management pass, zero
   managed interfaces — the bottom rung that cannot fail to exist).
   Every revert re-runs the full verify pipeline; a revert only counts
   if the combined state hash matches the pre-transaction snapshot.
   Note: if only the rescue rung succeeds, rescue becomes the
   committed config (the system converged to a verified known-good);
   the operator's intended config remains in history for reload.

## As-built hardening notes (pledge + unveil lessons, OpenBSD 8.0)

The daemon runs pledged to `stdio rpath wpath cpath unix exec fattr
proc flock inet route` with a locked unveil set. Hard-won details,
recorded so later versions do not rediscover them:

- `flock` is a *pledge promise of its own* — the transaction lock was
  the first SIGABRT. `proc` is required because `Command::output()`
  forks before exec. `inet` is required by ifconfig(8) children
  (AF_INET control sockets). `route` is required by route(8) children
  (routing socket) — without it the child dies to a signal with EMPTY
  stderr, which looks like an exec failure, not a security kill
  (detect: `status.code()` is None -> mapped to -1).
- The atomic tmp+rename write pattern needs write permission on the
  *containing directory* (the temp file is a sibling). That forced the
  design move: `/etc/pf.conf` is a symlink to the managed artifact in
  `/var/omnid/artifacts/`, so the daemon never writes into `/etc` at
  all — unveil-tight by construction, and the boot path is unchanged.
- Do NOT `unveil("/etc/pf.conf", "r")`: unveil resolves the symlink and
  pins the artifact file to read-only, clobbering its rwc inherited
  from the parent path — atomic rename onto it then gets EPERM.
  Unveil `/etc` read-only for traversal instead.
- pf prunes *unreferenced* tables at load, so the verification marker
  must be referenced by a rule (`pass quick from <omnid_m_X> to
  <omnid_m_X>` — loopback traffic is skipped, so it never matches).
  Marker lines are filtered from `state_hash` so hashes are
  transaction-id independent: a config and its verified revert hash
  identically.
- `atomic_write` must not `mkdir` parent directories at runtime — all
  parents are pre-created by `Store::ensure()` before pledge applies;
  `mkdir /etc` under unveil is a spurious EPERM.
- route(8) prints `get net X: not in table` on **stdout** with exit 1
  (stderr empty) — parse for it on both streams. Host-form
  `route get <addr>` legitimately falls through to the default route;
  always use `route -n get -net <prefix>` for verification.
- kqueue/kevent need no pledge promise, but a watch loop that closes
  its vnode fds before acting has a blind window — an event arriving
  during the action is lost forever. Poll with a short kevent timeout
  and content-check every cycle; content comparison (not events) is
  the real drift detector, and the daemon's own writes compare equal.

## Deliberately NOT in v0.6

- rdomain management
- (v0.8.0 shipped the three below — kept here only as history)
- dhcpd dynamic-DNS reservations (shared networks SHIPPED in v0.8.0)
- sysctl knobs that are not readable back (write-only knobs cannot
  pass the verified read-back at commit time)
- wireless MAC-based interface renaming / hostap bridges
- bgpd/iked adapters (imsg/`*ctl` live push for minimal-action applies)
- YANG/OpenConfig, gNMI northbound, HA config sync
- supervisor is unpledged (documented compromise: it only forks, reaps,
  and chowns; OpenSSH's listener makes the same tradeoff)

## Hard-won v0.4 pledge lessons (ktrace-verified, recorded here so
they are never rediscovered)

- The privilege-drop promise is named **`id`** on OpenBSD 8.0
  (PLEDGE_ID in kern_pledge.c; the "setid" name does not exist).
  `setuid/setresuid/setgid/setresgid/setgroups` are all gated on it —
  and anything an exec'd helper does *before* its own pledge call
  runs under the PARENT's promise set.
- `open(O_CREAT)` — even on an existing file, from any code path —
  needs the **`cpath`** promise. The first v0.4 build SIGABRT'd in
  the parent on exactly this: a "harmless idempotent touch" of
  /var/db/dhcpd.leases. pledge inherits across exec, so the exec'd
  dhcpd's own `open(path, O_WRONLY|O_CREAT)` (db_startup) requires
  the parent to hold `cpath` anyway; unveil(/var/db, rwc) keeps the
  blast radius to that directory.
- An exec'd daemon's startup must be inventoried promise-by-promise:
  dhcpd(8) needs `sendfd` (its own pledge), `id` (privilege drop),
  `getpw` (getpwnam opens /etc/pwd.db — a special-cased
  PLEDGEPATH), `cpath` (lease file O_CREAT), `ps`/`proc` for the
  pgrep/pkill service control, `route`/`inet` for getifaddrs and
  sockets; chroot(2) itself carries NO promise in 8.0 but its path
  lookup must survive unveil (/var/empty r).
- unbound-checkconf(8) self-pledges "stdio rpath dns getpw", so the
  exec'd checkconf needs the parent to hold **`dns`** (v0.5). The
  unbound DAEMON does not self-pledge — it runs directly on the
  parent's set, chrooted to /var/unbound (unveil r), dropped to
  `_unbound` (id/getpw), like dhcpd. Its SIGHUP is NOT a config
  reload (VM-verified: a port change survives SIGHUP) — config
  changes need stop + start. checkconf even resolves `interface:`
  names via getaddrinfo, which makes it a better validator than
  expected — but means configtest variants must omit interfaces that
  only later apply steps will create.
- **pledge_sysctl() rejects EVERY sysctl(2) write** (kern_pledge.c:
  `if (new) return pledge_fail(...)`) and every read outside a small
  kern/vm/ps mib allowlist — [SYS_sysctl] = PLEDGE_STDIO is only the
  syscall gate; the mib filter is separate and stricter. No pledged
  process can set net.inet.* knobs. sysctl(8) is not exec'able from a
  pledged parent either: it self-unveils `/dev` "r" (raw-device reads)
  and /var/run/dev.db. Solution: the unpledged sysctl-setter process
  (see the process tree above). v0.6.1: the setter execs sysctl(8)
  itself, which is also the only authoritative name resolver (no
  sysctlnametomib(3) on OpenBSD — that is a FreeBSD-ism). Exit-code
  semantics worth remembering: sysctl(8) exits 0 even for UNKNOWN
  names (the error goes to stderr), so existence/success is judged
  from stderr, never the exit code.
- **resolv.conf cannot be a symlink**: resolvd(8) regenerates it by
  writing resolv.conf.new and RENAMING over the path — rename replaces
  the symlink with a regular file. But it replays all user-managed
  lines (anything without its `# resolvd:` markers) on every regen.
  Manage resolv.conf in place with a file-level unveil —
  kern_unveil.c matches the terminal component BY NAME within the
  parent directory (unveil_namelookup), so the permission survives
  resolvd's renames. (A file-level unveil on a SYMLINK path resolves
  to the TARGET — do not combine the two.)
- **dhcpleased lifecycle belongs to rc**: it starts unconditionally
  before the network (`start_daemon slaacd dhcpleased resolvd`) and
  needs /dev/bpf — exec'ing it from the parent would grant raw packet
  capture. Manage its config artifact (symlink — nothing renames over
  it), require it to be running, and let a config change apply at the
  next boot.
- The rc script carries `# BEFORE: dhcpd unbound` so rcorder(8)
  converges the committed config (including service restarts)
  before the base daemons start at boot.

## route(8) traps (all ktrace/VM-verified, v0.4.1)

- `-net X/32` is rejected ("netmask missing") — /32 destinations must
  use the `-host` form in add, get AND delete.
- `route get -host X` never says "not in table": an absent host route
  falls through to the default route (or any covering net route) with
  exit 0. The `destination:` line names the MATCHED route, not the
  query — an exact destination comparison is the only reliable
  absence test. (Test scripts must do the same; exit codes lie.)
- `-iface` is a flag ("destination directly reachable", clears
  RTF_GATEWAY), not an interface selector: the gateway token is still
  an address, and it must be an address ON the interface — `-iface
  wg0` is parsed as a hostname and dies with "bad address" even when
  the interface exists and holds an address.
- An `-iface` route's `route get` output has NO `gateway:` line and an
  ` if address:` line (note the single leading space); comparing the
  ifa is what makes interface renumbering converge (the kernel may or
  may not flush dependent routes on address deletion — the stale-ifa
  comparison forces a re-add either way).

## v0.14.0 — pentest of the gateway (CRITICAL found and fixed)

The v0.13.5 gateway was attacked as an unprivileged local user on r1
(raw gRPC frames over h2c with base curl — no client tooling needed):

- **CRITICAL — root-equivalent auth bypass.** The gateway ran as
  root with NO client authentication. The daemon's two-gate socket
  auth (0600 DAC + getpeereid) protects against the gateway — but
  nothing protected against the gateway: any local user could reach
  127.0.0.1:57400 and drive the full control plane. Live-proven: a
  probe user's unauthenticated Set changed the committed config to
  the attacker's ("gNMI Set push") and created an interface
  ("PWNED BY PROBE USER"); only omnid's own commit-confirm timer
  stood between the attacker and persistence. Recovered via
  rollback; the incident is in the event log.
- **Fix: mandatory token auth.** Every RPC (Capabilities/Get/Set/
  Subscribe) requires the gateway token as gRPC metadata —
  `authorization: Bearer <token>` or username `omnid` + password
  `<token>` (gnmic's flags). Constant-time comparison. The token is
  read ONCE at startup from a root-owned 0600 regular file (never
  argv — ps(1) exposes argv to every local user); the gateway
  refuses to serve if the file is missing, non-regular,
  group/world-readable, or non-root-owned (all refusal paths
  live-verified with the exact remediation in the error).
- **Second finding — the ownership island.** install.sh created the
  token correctly (root:wheel 0600), but the supervisor's recursive
  chown claims everything under /var/omnid for _omnid — the first
  daemon restart handed the root control plane's key to the
  unprivileged uid (caught immediately: the gateway refused to
  serve from the _omnid-owned token, proving the mode/owner check
  earns its keep). Fix: the same root-ownership restore the iked
  artifact gets (supervisor, post-chown, unpledged).
- Replay results: unauthenticated Capabilities/Get/Set/Subscribe and
  a wrong token all return PERMISSION_DENIED; the committed state is
  untouched; gnmic with the token works (capabilities/get/set
  verified). cargo audit on the combined 113-crate tree: clean.
- T40 (13 assertions) makes every step permanent, including the
  chown-loop regression (restart the daemon, assert the token stays
  root-owned) and the argv check (the token value must never appear
  in ps output).
- Threat model note: the token gates AUTHORIZATION; the SSH tunnel
  gates confidentiality (v1 is plaintext h2c by design — localhost
  or tunnel only). A local user with the token is the automation
  identity by definition.

## v0.13.5 — gNMI northbound (Track D; retired from production in W6.1)

This section is the v1.x design history, not a current deployment recipe.
W6.1 removes the gateway from the installer and target; native SSH and
`omnid_control` are the supported automation paths. The original design
follows for audit context.

- **Separate process.** The tonic/tokio gRPC stack (~200 crates, a
  network listener) must never live inside the pledged, network-silent
  daemon. `omnid-gnmi` is its own crate/binary, pledges itself
  ("stdio unix inet proc"), unveils only the control socket, reads NO
  files (every datum comes from a daemon op), and binds localhost by
  default — remote access is `ssh -L` (v1 is plaintext; the tunnel is
  the transport until TLS ships). The spike gated the plan: the full
  tonic stack builds and runs on OpenBSD 8.0 (verified before writing
  the gateway).
- **Decoupled from the daemon crate.** The gateway inlines its three
  socket helpers rather than linking the whole model/adapter surface —
  it needs three functions, not 12k lines.
- **Vendored proto bindings.** The canonical openconfig/gnmi proto
  (master, gNMI 0.8.0) is generated ONCE with tonic-build/prost-build
  and committed (gateway/src/proto/) — the OpenBSD target never needs
  protoc; regeneration recipe in gateway/README-gnmi.md.
- **Vendor-native schema.** gNMI paths are vendor-defined; omnid does
  not pretend to be OpenConfig-complete. Paths: /config /candidate
  /status /log[/N] /history /audit, Set on /config only, Subscribe
  on /events (the structured event log, ~1s poll) or sampled paths.
- **Set = load + commit --confirm N** (default 300s): a push lands
  with revert-on-lockout — the entire point of programmatic network
  config. Verified live with gnmic + a raw python gNMI client.
- **Reads never disclose secrets**: the new daemon `config` op
  redacts embedded secret values (private_key/preshared_key/wpakey —
  the same rules as diff) at the op layer, so no transport upgrade can
  turn Get into a key exfiltration channel.
- Verified locally end-to-end (mock daemon) with gnmic 0.49.1
  (capabilities/get/set/subscribe) and a raw python client (canonical
  STREAM mode, sync + updates + event lines), then against the real
  daemon on r1.

## v0.13.4 — the 3am reach (remote observability, Track C)

The event stream ended at the box; a paged operator needs it to
travel. Design: omnid EMITS, syslogd TRANSPORTS, the collector
ALERTS — no new daemon code on the transport path, because the
EV=<TOKEN> syslog mirror already carries every event.

- **Forwarding, verified live**: a syslog.conf `daemon.*
  @127.0.0.1:5514` line + a python UDP collector received
  `<29>... omnid[...]: EV=COMMIT_OK commit seq ... applied and
  verified in 0.1s ...` — facility daemon, priority 29, one datagram
  per event. The recipe (daemon.* only, syslogd -h for hostnames,
  TLS option per syslog.conf(5)) is in the README. `@host:port`
  syntax per syslog.conf(5); forwarding is operator config — omnid
  does not manage /etc/syslog.conf (base daemon, same reasoning as
  resolvd).
- **`omnid audit --quiet`** (client-side rendering, daemon
  unchanged): silent + exit 0 on a clean box; report + exit 1 on
  drift; `--fix --quiet` prints the repair (operator learns a
  repair happened) + exit 0. Cron semantics fall out naturally:
  cron mails root only when the job writes or fails, so a clean box
  sends nothing. Unknown audit flags now fail loud (they were
  silently ignored).
- **Display regression found by T38**: print_ok's audit arm read
  `fixed` as a bool, but the field became an object in v0.10.2 —
  the "fixed: yes (committed config re-deployed and verified)" line
  had silently stopped printing for every audit --fix run. Restored
  via the nested lookup.

## v0.13.3 — live pentest against the running daemon

Adversarial session against the live daemon on r1 (protocol fuzzing,
slowloris, connection floods, `_omnid`-level filesystem attacks,
lock sabotage, config pathologies). Four real findings, all fixed and
regression-tested (T37, 13 assertions; T24's peer-rejection assertion
made race-free by asserting the property — no data reaches the
non-root peer — instead of which errno the rejected client sees).

1. **The FIFO wedge (the headline).** An `_omnid`-level process
   replaced the root-owned iked artifact with a FIFO; the PARENT's
   read_to_string blocked in open(2) forever — the whole privileged
   channel froze (audit AND status, 30s timeouts each), and the
   wedged parent survived SIGTERM (needed kill -9; the graceful
   restart path was also defeated). Same class applied to every
   path-bearing RPC that execs a reader (pfctl -f, dhcpd -n,
   unbound-checkconf, bgpd -n, wg). Fix: valid_regfile — the parent
   refuses FIFOs/sockets/dirs/symlinks at every child-supplied path
   (lstat semantics; 7 RPC sites + both iked parent-side IO
   helpers). Verified live: the same attack now returns in 0.03s,
   reports drift, and audit --fix SELF-HEALS (the parent write path
   unlinks the FIFO and recreates a root-owned regular artifact).
   Residual micro-race (swap file→FIFO between the check and the
   open) accepted and documented — the stable wedge is closed.
2. **The lock spin.** with_lock retried flock forever; an `_omnid`
   holding flock on /var/omnid/lock wedged every locking op for the
   full client timeout and leaked a spinning handler thread per
   attempt. Fix: a 25s deadline with an actionable error ("check for
   a process holding /var/omnid/lock"). Verified live: clean error
   in 25.3s, no leak, ops healthy after release.
3. **Silently unarmed commit-confirm.** A present-but-invalid
   confirm_secs (negative, >u64, string) was silently treated as "no
   confirm" — the operator's safety timer vanished instead of
   erroring. The CLI's --confirm did the same with a silent
   default-to-10. Both now fail loud.
4. **WAL directories as crash evidence.** A planted *.json DIRECTORY
   was unremovable by the recovery sweep and triggered a full LKG
   re-deploy at EVERY daemon start. Recovery now requires regular
   files.

Also verified clean under attack: 120 malformed protocol lines
(garbage, truncated, NUL/binary, deep nesting — serde's recursion
limit rejects the 500-deep bomb), over-cap lines dropped, 30/30
concurrent ops, slowloris served-around and dropped at exactly 30s
(thread-per-conn + socket timeouts held), 100 rapid `_omnid` connects
rejected in 0s with zero fd growth.

## v0.13.2 — self security audit (Track B)

Threat model: (T1) a local unprivileged user; (T2) a compromised
_omnid child (the parent is the integrity boundary); (T3) the
operator-supplied config surface; (T4) other subsystems sharing
files. No network listeners exist — the only intake is the unix
socket CLI.

Verified against the OpenBSD 8.0 tree (unbound.conf(5) username/
anchor semantics, getpeereid(3), netstart tokenization) and by live
probes (T36 in the suite, permanently). Scanner sweep: cargo audit
(31 deps, clean), gitleaks (git + --no-git, clean), semgrep auto
(51 rules, clean).

**Auth chain (proven live, now regression-tested):** the CLI socket
is 0600 _omnid-owned inside /var/omnid (0750 — no world traversal),
so a probe user is denied at DAC; a probe connecting AS _omnid (the
socket owner — DAC passes) reaches the daemon and is rejected by the
getpeereid == 0 check. Two independent gates; neither alone is
trusted. The non-OpenBSD peer_is_root fallback previously returned
true unconditionally (a silent no-op gate on any port) — now a real
SO_PEERCRED check, fail-closed on unknown platforms.

**Privsep parent surface (code-verified):** every path-bearing RPC is
valid_path-gated to /var/omnid/ (prefix + charset + no ..) — a
compromised child cannot make the root parent touch anything outside
its own directory; parent reads are line/size-capped; the parent
never reads secret VALUES (wg keys travel as file-handoff paths).
Note the accepted trust boundary: the child (not the parent) holds
secret values by design — it must emit them into artifacts — so
child compromise implies secret disclosure; the parent is what keeps
them OFF argv and inside 0600/root-owned paths. Documented, accepted.

**argv exposure (ktrace-proven):** a PSK rotated through the live
pipeline appears in 18 trace records — every one a GIO file-data
record — and ZERO in the ps(1)-visible channels (ARGS/EXEC/NAMI/CALL).

**Config-injection surface (code-verified, all previously gated):**
raw bgpd/iked lines (raw_line_lexeme: no newline/CR, graphic ASCII
only, no comments), wireless nwid/wpakey/mode (netstart tokenizes on
raw whitespace — spaces, dashes and newlines banned), dhcpd domain/
shared_network/host names, unbound record FQDNs, interface
descriptions (privsep::valid_desc, shared implementation).

**Findings fixed:**
1. resolv.conf.seed was 0644 (created by an older installer, shielded
   by the first-run guard from the chmod that should have applied) —
   unreachable through the 0750 dir, so not a live leak, but install
   mode normalization is now idempotent outside the guard.
2. peer_is_root non-OpenBSD fallback: no-op → real SO_PEERCRED.
3. The DNSSEC anchor assertion was owner-string-brittle: a
   root-context writer (deploy/restart window) flipped root.key to
   root:_unbound once, live. The load-bearing invariant per
   unbound.conf(5) is that _unbound can WRITE the anchor (RFC5011);
   the suite now asserts writability AS the daemon user, plus no
   world-write. install.sh keeps its idempotent _unbound chown.

**T36 (18 permanent probes):** privilege-drop positive control;
probe-user read denials across committed.conf, artifacts (PSK/MD5
literals live there), secrets, event log, canonical config; socket
DAC denial; the getpeereid rejection as _omnid; mode assertions
(0700 secrets, 0750 artifacts, 0600 socket/blob/seed); the ktrace
argv proof (zero ps-visible secret records, nonzero flow records).

## v0.13.1 — cold-start verification (boot-cycle findings, all fixed live on r1)

Methodology: commit a representative edge config (pf + lo1 + vether0 +
static route + dhcpd + bgpd + iked), then POWER CYCLE the box and audit
what actually comes back. Three real findings, each verified fixed by
a subsequent cycle:

1. **The clean-boot convergence gap (the SRX-killer).** On a clean
   boot NOTHING re-applied the committed config's live state: pf
   loaded from the symlinked artifact (boot parity works), but lo1/
   vether0 never appeared, the route was absent, and dhcpd/bgpd/iked
   never started. The watcher did not fire because it compares
   artifact CONTENTS (which persist and match), and crash recovery
   only acts on leftover WALs. A power-cycled edge router sat half-
   configured forever. Fix: STARTUP CONVERGE — at daemon start the
   child runs one full drift sweep with repair (idempotent, silent
   when clean; DAEMON_UP carries "converge repaired drift in:
   iface+route+dhcpd+bgpd+iked"); plus a LIVE-STATE SWEEP every 10th
   watcher tick (~30s) so a daemon that dies at 2am also self-heals.
   Verified: box fully converged ~60s after two separate power cycles.
2. **The state hash lied about an unmanaged surface.** The resolver
   hash component watched live /etc/resolv.conf ("leads with the local
   unbound?"); dhcpleased legitimately rewrites that file on lease
   renewal, so `status` flapped to live != committed with every
   adapter clean. Fix: hash only the omnid-owned resolv ARTIFACT
   (nobody else writes it); live-file convergence stays an audit
   concern. New `omnid debug-hash` op/CLI dumps the full hash
   preimage — the component diff found this bug in minutes.
3. **The resolvd war.** With [unbound] managed on a box whose WAN
   runs UNMANAGED DHCP, resolvd rewrites /etc/resolv.conf with its
   learned nameservers FIRST — the local-unbound prefix can never
   converge, producing a silent repair war every 30s sweep (observed
   live). resolvd also rewrites within milliseconds of any operator
   edit of the file. Fix: a validate gate — refuse an unbound-managed
   commit while resolvd lines name interfaces the config does not
   manage (dhcp = true -> 'ignore dns' is the remediation; a config
   that manages those interfaces passes — it IS the fix, effective at
   the next dhcpleased restart). The install-time resolv seed excludes
   resolvd's lines (they were being faithfully restored by every
   unmanaged apply).

Also verified in the same cycle: the torn-commit path (a planted
leftover WAL triggers CRASH_RECOVERY + LKG re-deploy, WAL dir empty,
event log tells the story), and the iked root-ownership restore at
boot (supervisor ordering holds — check_secrecy passed on a fresh
boot). 111 unit / 337 integration green; the suite's unbound windows
now stop resolvd before stripping its lines, making the old
lease-renewal race deterministic.

## v0.13 — event logging (the 3am contract)

Persona: a tired network engineer, paged at 3am, needs to know in
under a minute what omnid did, whether it worked, and whether human
hands are required. Design consequences:

- **Stable tokens**: every event has one (`COMMIT_OK`, `APPLY_FAIL`,
  `DRIFT_DETECTED`, ...), identical across `omnid log` and the syslog
  mirror (`EV=COMMIT_OK ...`), so grep triage never depends on prose.
- **One-line human message + next action**: "auto-revert succeeded;
  box is at the previous committed state; no action needed" vs
  "MANUAL CONSOLE INTERVENTION MAY BE REQUIRED" (crit).
- **Structured data** for correlation: commit seq, state hash, rung,
  drifted-artifact NAMES, sha256 12-char prefixes, durations.
- **Severity discipline** (debug < info < note < warn < err < crit):
  crit = needs a human now; err = operation failed, safety net held;
  warn = something changed that omnid did not ask for; note = state
  change; info = routine. Clean watcher cycles log NOTHING (a 3am log
  is not a heartbeat).
- **Secret-free by construction**: artifact contents are never
  logged (PSK/MD5 literals live in them); drift events carry names +
  hash prefixes. The suite greps the event log for known test
  secrets as a hard assertion.
- **Dual sink**: JSONL at /var/omnid/log/events.jsonl (child-owned,
  1 MiB x 5 rotation, queried by `omnid log [N] [-f] [-j] [-w|-e|-c]`,
  best-effort — an unwritable event log NEVER fails a commit) plus a
  tokened syslog mirror line. The parent/supervisor writes syslog
  only (veil on /var/omnid is "r") — lifecycle (respawn, crash-loop
  backoff) lives in /var/log/daemon; all business events (emitted by
  the child, where every state decision happens) reach both sinks.
- **Failure-path asymmetry**: APPLY_FAIL (err) is emitted BEFORE the
  revert starts, so the failure timestamp precedes the revert events;
  AUTO_REVERTED (note) / AUTO_REVERT_FAILED (crit) close the story.
  `omnid log -f` survives daemon restarts (a blip is a stderr note).

## v0.10.2 — second man-page sweep (libraries, syscalls, parsers)

Method: re-audit of every daemon / ctl-utility / library / syscall
surface against the exact-8.0 tree (`~/workspace/openbsd-8.0-src`),
this time including the kernel source behind the ctl utilities and
the C-library man pages, not just conf-file formats.

**Source-verified correct (no change):**

- `route -n get -net X/24` does NOT fall through to a covering route.
  rtsock.c routes RTM_GET through `rtable_lookup()` (sys/net/rtable.c):
  with a netmask present it is `art_lookup(addr, plen)` — an EXACT
  prefix-length lookup — and returns ESRCH ("not in table", exit 1)
  when that exact prefix is absent, even on a box with a default
  route. Only the mask-less `-host` form falls through (covering
  `art_match()`), which is precisely why route.rs carries the /32
  destination guard and needs no net-form equivalent. This closes
  the one suspicious asymmetry in the v0.4.1 trap list; the T12
  suite result matches.
- pkill(1)/pgrep(1): `-x` exact match, the `-signal` form (`-HUP`,
  `-9`), and the exit contract (0 matched / 1 nothing matched) are
  all as stop_service/bgpd_reload assume. pgrep/pkill live in
  usr.bin/pkill in 8.0 (not bin/pgrep as one might guess).
- `routename()` under `-n` prints pure dotted quads ("0.0.0.0" for
  the default route's destination); the kernel stores net routes
  masked (art node key = network), so omnid's own `/N` parse +
  route(8) prefix handling agree.
- resolv.conf(5): the generated `lookup file bind` is legal (file =
  /etc/hosts search, bind = DNS; default order is `bind file`).
- sysctl.conf/rc `sysctl -f`, dhcpd.conf(5), unbound.conf(5),
  bgpd.conf(5), pf.conf(5) surfaces: unchanged from the v0.10.1
  audit.

**Changes shipped:**

1. **rename durability** (sys.rs): `atomic_write` now fsyncs the
   containing directory after the rename, so a completed
   committed.conf / state.json / WAL rename survives power loss.
   fsync(2) names exactly this use: "programs that require a file
   to be in a known state, for example, in building a simple
   transaction facility". Previously the file fsync made the data
   durable but the directory entry flipping to it was not.
2. **WAL fail-closed for primary deploys** (txn.rs): the WAL is the
   crash-recovery contract; a commit/rollback/expiry that cannot
   WRITE it now aborts at the new "wal" stage BEFORE anything is
   applied. Revert-ladder rungs are exempt — a revert to a
   known-committed config must never be blocked by a WAL failure
   (that would strand the half-applied state the revert exists to
   undo); they log and proceed, as before.
3. **watcher independence** (watcher.rs): the pf boot artifact and
   the canonical mirror are now armed as kqueue watches
   independently — a missing/unopenable canonical file no longer
   silently disarms the artifact watch too.
4. **ifconfig inet-line parser** (iface.rs): point-to-point
   addresses print as `inet A --> B netmask 0x...` (ifconfig.c
   prints the destination between address and netmask); the netmask
   is now found BY KEYWORD instead of by fixed position, so
   operator-configured p2p addresses on managed interfaces no
   longer drop out of the parsed state.
5. **resolver double-write removed** (resolver.rs): the dhcpleased
   artifact is `artifacts_dir.join(NAME)` — apply used to write the
   same path twice, ignoring the first result.
6. **crypto test depth** (crypto.rs): RFC 7748's full 1,000-iteration
   X25519 test added; the expected digest was computed with an
   independent implementation (python-cryptography/OpenSSL) and the
   1-iteration value cross-validates the reference run.
