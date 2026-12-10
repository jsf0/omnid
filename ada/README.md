# omnid ada/ — the production all-Ada shell

This tree contains the complete plain-Ada runtime: the syscall/privsep/store/
watcher layers, all nine adapters, the registry, daemon/CLI mains, and the
authenticated control listener. Historical Rust predecessor paths in the
milestone notes below refer to tag `v1.6.1`; those sources are removed in v2.0.
The proved SPARK core is called in-language and is not a foreign-main bridge.

## W4.1 — the syscall layer (`omnid-csys.ads` + `omnid-sys.ad[sb]`)

| Unit | Role |
|---|---|
| `src/omnid-csys.ads` | the thin C binding layer: `pragma Import` declarations + **probe-verified constants** (extracted from r1's own headers with a cc-compiled probe, cross-checked against the 8.0 source tree; `struct stat` laid out with explicit rep clauses + compile-time size checks — OpenBSD puts `st_mode` FIRST, st_uid at 20, st_size at 80, sizeof 128).  Unproven by design (Tier-2). |
| `src/omnid-sys.ad[sb]` | the sys.rs transcription: Now/Now_Ms, Run (the `Command::output` fork/pipe/execv/waitpid dance with a CLOEXEC sync pipe for the exec-failure path), **Sha256_Hex over the PROVED Omnid.Sha256 core** (the first in-language W1→W4 integration — the daemon's live hash path stops depending on the sha2 crate), Read_Line_Capped over a buffered `Conn_State` (the BufRead analog: internal buffer, Take(cap) semantics, a two-lines-at-once read returns the lines in order), socket timeouts, Peer_Is_Root, Read_File_Capped (take(cap+1)), Read_Regfile (the v1.0.2 planted-FIFO refusal, live-proven), Read_File_Or_Default, Sweep_Tmpnew, Atomic_Write (unique per-process tmp names via an atomic counter, O_EXCL create with the final mode up front — no create→chmod window, fsync-before-rename + dir fsync, stale-tmp unlink-and-retry), Syslog, Sysctl_Get/Set (stderr is the authority: unknown knobs exit 0 with the error text on stderr — verified-on-8.0 semantics), Resolv_Read/Write, the iked parent-owned artifact write/read (check_secrecy ownership rules), Harden_Child/Harden_Parent (the daemon's exact unveil sets and promise strings, transcribed with their audit comments). |

## Build (on r1 — no gprbuild on the target)

```sh
sh build_r1.sh     # gnatmake closure incl. ../spark-core/src, bind + link
```

## Golden differential (the runtime check for an unprovable layer)

```sh
sh tests/run_sys.sh   # as root on r1
```

The driver runs the live Ada harness and replays byte-preserving reference
results from `tests/golden/sys_oracle.json`, captured from the verbatim Rust
`sys.rs` at tag `v1.6.1`. No Cargo build or Rust executable is used; a replay
miss fails the suite. The three original parity modes and two targeted
regression modes are preserved:

* `main` — ~35 cases: sha256 KATs (`abc`, empty, the 1 MiB million-a
  cross-check of the **proved SPARK core against the sha2 crate**),
  Run/sysctl exec capture (code + stdout, empty stderr, missing-binary
  error, printf with invalid UTF-8 → lossy capture byte-identical),
  capped reads (exact/one-over/missing/not-UTF-8/small), read_regfile
  (missing/regular/**planted-FIFO refused in < 5 s, live**/directory),
  atomic_write (replace, **mode 0644 verified via stat**, stale-tmp
  collision retried, zero leftovers), sweep, read_line_capped over
  socketpairs (two-lines-at-once buffering, exact-cap-with-LF, cap-no-LF,
  over-cap, EOF-partial), socket timeouts read back via getsockopt,
  peer credentials, sysctl get/set (unknown knob only — **no knob is
  ever set**), resolv.conf hashed, one syslog round-trip through
  /var/log/messages.
* `harden-child` — pledge/unveil LIVE: a non-unveiled path
  (/etc/master.passwd) is EPERM-blocked, /dev/null write succeeds,
  exec of /bin/sh is refused.
* `harden-parent` — the daemon's exact 31-entry unveil set + full
  promise string take effect live; /dev/pf opens rw.
* `daemon-fds` — a background child with redirected stdio releases the
  captured pipes immediately; Ada matches Rust instead of waiting for the
  child to exit.
* `iked-root-write` — starting from a stale `_omnid`-owned validate file,
  both parent writers recreate it as root and the real `iked -n` accepts it.

**Result: 6 pass / 0 fail** (three-mode parity + the asserted divergence +
the two regression gates).

`tests/run_ktrace_live.sh` separately attests the installed services on r1:
a deliberate child `execve` must produce `PLDG`, while the parent probe,
traced daemon restart/status/audit, and traced control restart/status/follow
must contain pledge+unveil calls and zero pledge violations. Traces live in a
root-only temporary directory, use scoped cleanup, and are removed on exit.

## Recorded divergences and notes (the honest list)

* **Sha256 1 MiB bound** — the wrapper over the proved core inherits
  `Max_Hash_Input`; just-over is refused where Rust hashes.  Asserted
  per side in the harness (the established recorded-liberty pattern).
  If W6 ever needs unbounded hashing, revisit with a public streaming
  API in the SPARK module (chunked re-proof).
* **Now_Ms returns Unsigned_64, not u128** — Ada has no u128 in
  Interfaces; ms-since-epoch fits 64 bits for ~584 Myr.
* **Run drains stdout then stderr sequentially** — a child emitting
  > 64 KiB on stderr while the parent blocks on stdout could stall.
  The daemon's helper outputs are tiny; switch to poll(2) if a W4.6
  adapter ever needs megabyte captures.
* **read_file_capped at Cap = 2⁶⁴−1** is refused (Too_Big) rather than
  Rust's u64-wrap empty-string.  Every real caller passes a small
  constant; not differentially tested by design.
* **Bare-filename atomic_write ("a") fails at the final fsync_dir**
  exactly like the Rust (`File::open("")` → ENOENT) — recorded, kept.
  Double-slash path runs are not normalized lexically (same files;
  the daemon never passes such paths).
* **peer_is_root is tested for parity over socketpair endpoints**, not
  accepted-socket semantics; the W4.2 privsep harness will own the
  latter (getpeereid over a listening control socket).
* Error TEXT is shell territory and intentionally not compared — the
  differential compares kinds/flags/content, exactly like the W1(b)
  decision-boundary contract.

## Safety of the harness on a production router

Fixtures live in `/tmp/w4sys-<pid>` and are removed; the sysctl SET
case uses an unknown knob (the kernel refuses); `/dev/pf` is opened
rw and closed with no ioctl; pledge/unveil only ever run inside the
probe process; `/etc/resolv.conf` is READ only; nothing under
`/etc/omnid`, `/var/omnid`, or any managed artifact is touched, and
the daemon keeps running throughout (verified: `omnid(ok)`,
`live == committed: true` after the suite).

## W4.2 — the privsep gate (`omnid-privsep.ad[sb]`)

The privileged-operation RPC layer, function-for-function: the typed
`PrivReq`/`PrivRsp` (a plain-Ada fat record keyed by `Req_Kind`),
every parent-side validator (`valid_iface/path/regfile/addr/prefix/
aip/wg_b64_key/sysctl_name/sysctl_value/desc`), the field-by-field
`Validate` gate, `wlan_apply_argv` (netstart's per-line action with
every token re-validated — the parent trusts nothing, not even its
own child's artifacts), `route_argv` (the `-net` vs `-host` /32
discipline), `wg_set_peer_argv` (argv hygiene: never a secret), and
`Dispatch` over the W4.1 `Sys.Run` — plus `stop_service` (ported,
never differentially executed: its only callers use production
service names).

**THE BIG INTEGRATION**: every address/prefix/hostname/wg-key
decision runs inside the **GNATprove-proved SPARK core, called
in-language** (no C ABI): `Valid_Addr`/`Valid_Prefix`/`Valid_Aip` →
`Omnid.Net.Parse_Ipv4`/`Parse_Addr_Prefix`, `BgpdNeighborReset` →
`Omnid.Net.Valid_Ip46`, endpoint hosts → `Omnid.Valid.Valid_Hostname`
(with `Parse_Ipv4` first, mirroring model.rs), wg keys →
`Omnid.Model.Valid_Wg_Key`.  The parent's security gate is now
proved code — the in-language continuation of the v1.2.0 W1(b)
Capi pattern.

### Differential (`tests/run_privsep.sh`, on r1 as root)

The oracle mounts the **verbatim** `privsep.rs` plus its real
dependencies (`sys.rs`, `crypto.rs`, `model.rs` — all `#[path]`,
feature `spark-core` OFF, so model.rs runs its retained Rust
reference paths; the oracle IS the v1.x behavior).  ~140 parity
lines: 62 validator cases, 72 `validate()` request cases, the live
regfile corpus (planted unix-socket / directory / symlink refused,
regular and missing pass — the v0.13.3 pentest class, live), exact
argv-builder vectors, and the **safe dispatch subset** (Bootstrap,
Ping, `pfctl -sr`/`-si`, `ifconfig lo0`, `pfctl -n -f` and
`bgpd -n -f` on fixture files — parse-only, no load — four rejected
requests, the sysctl-setter refusal constant, pgrep probes, resolv
and iked READS; outputs hashed through the proved SHA-256 core).

**Result: 2 pass / 0 fail** (parity + divergences), stable across
reruns, and W4.1 stays 4/4 on the shared csys.ads.

### Recorded divergences (the L1 liberty family, asserted per side)

* **The strict proved grammar** rejects the v1.x-liberal forms the
  Rust still accepts: `+1.2.3.4` (octet `+` sign), `/024` (leading-
  zero plen), and the ip46 `+1.2.3.4` neighbor — four `DIV.*` cases,
  oracle=ok / Ada=err, the same shipped-liberty family as the
  endpoint grammar.
* Error DETAIL text is not compared (shell territory) except the
  sysctl-setter refusal, a parent-chosen constant transcribed
  verbatim.

### Recorded notes

* Oversize fields (> `Net.Max_Input` = 2^27, absurd for a network
  address) read as invalid — the W1(b) recorded-bound pattern.
* `stop_service` is compile-verified only: its only callers are
  production service stops.  Its building blocks (`Run` pkill/pgrep,
  the bounded wait loops) are differential-proven via W4.1.
* The mutating dispatch halves (PfLoad, if/route/wg mutations,
  daemon start/stop, ResolvDeploy, IfWlanApply) are ported and
  validated but never executed by the harness; their argv reach the
  same validated-builder + `Run` composition.  They get live
  coverage in the W6 assembly, when the Ada parent runs them.
* The unix-socket fixture needed the REAL OpenBSD sockaddr layout:
  `sa_len` is byte 0 and `sa_family` byte 1 (family at byte 0 →
  bind fails EAFNOSUPPORT=47; verified against
  `sys/kern/uipc_usrreq.c`, which also requires `sa_len` == the
  bind length).

## W4.4 — the kqueue watcher (`omnid-watcher.ad[sb]`)

watcher.rs's own logic, function-for-function: `open_ro` (the
v1.0.2 O_NONBLOCK + regular-file guard — a planted FIFO at a
watched path must not hang the watcher), `add_vnode_watch`
(EV_ADD|EV_CLEAR on EVFILT_VNODE with all six NOTE_* fflags —
constants probe-extracted from r1's sys/event.h via kqprobe:
NOTE_DELETE=0x1 NOTE_WRITE=0x2 NOTE_EXTEND=0x4 NOTE_ATTRIB=0x8
NOTE_RENAME=0x20 NOTE_REVOKE=0x40; `struct kevent` 32 bytes,
pinned by rep clauses + a compile-time size check), and the
loop: per-cycle INDEPENDENT (re)arming (the v0.10.2 fix — a
missing canonical must not disarm the artifact watch), fds
closed every cycle, the 3s kevent timeout, the 500ms settle
after events, clean cycles logging nothing, the v0.13.1 tick
counter with the every-10th-cycle live-state sweep (u32 modular
wrap kept).

**Seams (recorded liberty)**: watcher.rs calls `txn::{repair_if_
drift, quarantine_canonical, audit}` and `event::emit` — modules
of the W4.5/W4.6 work.  The Rust side mounts watcher.rs VERBATIM
against recording stub modules (`watcher_txn_stub.rs` /
`watcher_event_stub.rs`); the Ada side takes the four calls as
ANONYMOUS access-to-subprogram parameters (the `With_Lock` idiom
— a library-level named access type would reject the harness's
local callbacks).  W4.6's Ada main wires the real Omnid.Txn /
Omnid.Event and a GNAT task for `spawn`.

### Differential (`tests/run_watcher.sh`, on r1 as root)

Both sides run the loop against identical fixtures with
identical touch schedules; the recording seams log one line per
call (unix-ms timestamps) to per-side log files; the harness
SIGKILLs the loops and post-processes both logs into first/fast
(<2s)/slow (>=2s) gap buckets, then diffs.  Four cases:
**armed** (two artifact touches -> first/fast/fast then a slow
timeout cycle — the vnode watch is live), **fifo** (a planted
FIFO at the canonical path; the loop must not hang and the
artifact stays watched — the v1.0.2 refusal), **independence**
(canonical missing; artifact touches still produce fast gaps —
the v0.10.2 independent arming), **sweep** (a quiet 32s run ->
repair+quarantine every cycle and `audit` exactly once, on the
10th tick).  **Result: 4 pass / 0 fail**, stable across reruns;
W4.1 (4/4), W4.2 (2/2), W4.3 (1/1) stay green on the shared
csys.ads.

### Safety of the W4.4 harness on the production router

Fixtures under `/tmp/omnid-watch-*` (removed at exit); the
watched paths are the fixture's `var/omnid/artifacts/pf-boot.conf`
and `etc/omnid/omnid.conf`, never the daemon's; watchers are
SIGKILLed; kqueue fds belong to the test processes only; the
daemon is untouched (verified after every run).

## W4.5.1 — the sysctl adapter (`omnid-cfg.ad[sb]` + `omnid-sysctl.ad[sb]`)

The first of the nine adapters (`src/adapters/*`, ~4300 LOC — W4.5
is sliced per module).  sysctl.rs is function-for-function:
generate (sorted artifact text, header only when managed), the
validate live-existence gate, apply (set every differing knob,
then the atomic artifact install — with the never-ours and
emptied-section contracts), verify, the installer-seed-tolerant
state_line, and drift (the JSON report).

Two new SEAMS, both recorded liberty:
* **Omnid.Cfg** — the semantic config (the TOML front end is the
  W4.7 open decision).  `Config_T.Sysctl` is an ordered map
  (model.rs's BTreeMap — sorted iteration drives the artifact
  text).  Grows one section per W4.5.x increment.  The
  differential builds identical Configs from identical data
  (Rust: the VERBATIM model.rs `Config::parse` + `check`; Ada:
  the Cfg constructors).
* **Ops** — the RPC surface to the privileged parent.  show is
  the REAL read-only `sysctl(8)` exec on both sides (the oracle's
  ops stub calls the verbatim sys.rs `sysctl_get` — exactly what
  the live ops.rs does; the Ada side calls the W4.1-verified
  `Sys.Sysctl_Get`), with a scripted `stub.err.*` refusal arm;
  set is RECORDING ONLY (never executes a write) with a scripted
  `stub.fail.*` failure arm.  The adapter takes both as
  ANONYMOUS access-to-subprogram parameters (the With_Lock idiom
  — named access types in the spec reject the harness's local
  callbacks); W4.6 wires the real channel.

### Differential (`tests/run_sysctl.sh`, on r1 as root)

22 case lines: generate (empty/managed/deterministic), validate
(real live knobs + a nonexistent knob + the RPC refusal), apply
(one recorded set + one skipped in-sync + the artifact bytes;
never-ours leaves a seeded sentinel untouched; the emptied
section regenerates the artifact empty), verify (in-sync / live
drift — including the `Some("...")`/`None` Debug formatting of
the Rust error message / artifact tamper), the seeded state_line
(comments, malformed line, `<missing>`, `<unmanaged>`), drift
(in-sync no-entry + desired/actual + error + artifact-mismatch,
with the Ada side reproducing serde_json's sorted-key
serialization byte-for-byte), and the scripted set failure.
Live values (kern.somaxconn, net.inet.ip.forwarding) are read
fresh by both binaries from the same kernel, so parity is
deterministic without hardcoding.

**Result: PASS (22 lines)**, stable across reruns; the W4.1-W4.4
suites stay green.

### Safety of the W4.5.1 harness on the production router

Fixtures under `/tmp/omnid-sysctl-*`; artifacts are written by the
harness's own atomic writes to FIXTURE paths, never
`/etc/sysctl.conf` or the daemon's `/var/omnid/artifacts`;
sysctl reads are read-only `sysctl -n` execs; the mutating
sysctl(8) path is NEVER executed; the daemon is untouched.

## W4.5.2 — the resolver adapter (`omnid-resolver.ad[sb]`)

resolver.rs function-for-function: generate_dhcpleased (the
`ignore dns` artifact, sorted), desired_resolv (managed only
while [unbound] is present AND enabled), the resolv_prefix_ok
leading-lines convergence rule, validate (dhcpleased required by
managed DHCP + the v0.13.1 resolvd-war refusal with the
managed-interface allowance), apply (the v0.10.2 one-write
dhcpleased install + the in-place resolv.conf convergence + the
one-shot unmanaged seed restore), verify, state_line (the v0.13.1
artifact-hash form — Sys.Sha256_Hex, the PROVED core), and drift.

**Cfg grows**: Interfaces (Iface_T with the dhcp flag — ordered
map, BTreeMap parity) + the unbound Present/Enabled section.
**Ops grows**: resolv_show / dhcpleased_running / resolv_deploy —
show and running read the HARNESS FIXTURES (live-resolv.conf +
the dhcpleased-down flag) so the convergence logic gets
deterministic case coverage; deploy is RECORDING ONLY (never
touches /etc/resolv.conf) with a scripted stub-fail arm.

### Differential (`tests/run_resolver.sh`, on r1 as root)

29 case lines; the fixture roots are normalized out of the
recorded a.deploy lines before diffing.  Cases: generate
(empty/sorted-two), desired (absent/disabled/managed), validate
(managed-allowance through a resolvd line / the full war refusal
with the remediation / dhcpleased-down), apply (the dhcp artifact
install bytes / managed write+deploy / CONVERGED no-deploy with
trailing lines tolerated / the seed restore / no-restore / the
scripted deploy failure), verify (ok/down/artifact/prefix),
state_line (present sha256 / missing `<none>` / down), drift
(empty / the combined running+artifact+file array, keys sorted).

**Result: PASS (29 lines)**, stable across reruns.  The
differential caught two real port bugs before it went green: a
Rust `.lines()` phantom-line miscount (a trailing LF must not
add a line — the want's phantom empty line lost to live's real
third line), and the war remediation's first-token extraction
splitting the JOINED list (trailing comma — Rust uses the raw
`unmanaged[0]`).  W4.1-W4.5.1 all stay green.

### Safety of the W4.5.2 harness on the production router

Fixtures under `/tmp/omnid-resolver-*` (removed at exit); the
live resolv.conf the adapters "see" is the FIXTURE's, never
/etc/resolv.conf; resolv_deploy records only; the daemon is
untouched.

## W4.5.3 — the route adapter (`omnid-route.ad[sb]`)

route.rs function-for-function: get (the route(8) get-output
parser — destination/gateway/interface/`if address` lines, the
/32 host-form exact-match fall-through guard, "not in table"
checked on stdout OR stderr, the helper-killed-by-signal arm),
get_line (the "gw:iface:ifa" | "absent" hash form),
union_prefixes (the sorted universe — a merge of the two sorted
key sets equals Rust's collect+sort), validate (interface routes
need a live IPv4 address or a declared create=true+ips
interface), the matches logic (gateway routes compare the
gateway; interface routes require NO gateway line + the
interface + the `if address` equal to the interface's primary
address — the renumbering convergence), apply (the diff-apply:
matched skips, mismatched replace, missing adds, old-only
deletes — the managed-subset rule), verify (with the
Some("...")/None Debug formatting), and drift (desired/actual
objects with serde_json sorted keys — actual orders
gateway,if_address,interface).

**Cfg grows**: the Routing section (Static_Route_T with the
gateway/interface Option fields) + Iface_T gains Create and Ips.
**Ops grows**: route_get (FIXTURE-BACKED — per-prefix files with
code/stdout/stderr, so all of route(8)'s output shapes get
deterministic coverage); route_add/route_delete RECORDING ONLY
with scripted stub-fail arms (triggered by the gateway token or
prefix — those configs are parse-only on the Rust side, no model
check); iface::state is a fixture-backed STUB MODULE mounted as
crate::adapters::iface via a top-level `pub use` re-export (an
inline `pub mod adapters` + `#[path]` needs the src/adapters
directory to exist; the re-export idiom avoids that).  The real
iface adapter is W4.5.9.

### Differential (`tests/run_route.sh`, on r1 as root)

34 case lines: get (gateway route, iface route with the single-
space ` if address:` line, absent on stdout, absent on stderr,
/32 fall-through to the default route, /32 exact, signal death,
bad exit with stderr text), union, validate (live+addressed /
will-exist via declared create=true / no-IPv4 / does-not-exist),
apply (matched no-op / mismatched replace / iface renumbering
via the new primary address / absent add / removed-delete /
removed-absent-silent / add-fail / delete-fail), verify
(ok/mismatch/missing), and drift (matched no-entry +
desired-present-live-absent + old-only-live-present with
desired:null — the (None,None) case emits nothing).

**Result: PASS (34 lines)**, stable across reruns; the sysctl and
resolver regressions stay green across the Cfg growth; W4.1-4.4
all green.  Ada reserved words bit twice more: `Interface` is
reserved in Ada 2012 (renamed Ifn/Ifc), and `If` too (the
route_add profile's flag).  A heredoc quoting layer
double-escaped the oracle's route-mode newlines once (literal
`\n` in the fixtures) — the python-escape audit of generated
Rust is now part of the checklist.

### Safety of the W4.5.3 harness on the production router

Fixtures under `/tmp/omnid-route-*`; route(8) is NEVER executed
(add/delete record only; get is fixture-fed text); the routing
table is never modified; the daemon untouched.

## W4.5.4 — the unbound adapter (`omnid-unbound.ad[sb]`)

unbound.rs function-for-function: generate (the unbound.conf
render — the always-present loopback listener + listen
interface: lines, default-refuse ACLs + access allows, the DNSSEC
root anchor, the DoT cert bundle, local zones derived from each
record's LAST TWO LABELS in first-seen order, local-data A
records, the catch-all forward-zone with the per-forwarder
ip@853#tls-name DoT rewriting), validate (the interface
anticipation: exists now or declared create=true, with the
not-yet-existing interfaces OMITTED from the checkconf variant —
the rebuilt variant is diffed byte-for-byte — plus unbound-checkconf
with stderr-wins diagnostics), the service-control trio with the
8x250ms bounded come-up wait, apply (the convergence matrix:
restart only when the artifact changed or the state is wrong),
verify, state_line, drift.

## W4.5.5 — the dhcpd adapter (`omnid-dhcpd.ad[sb]`)

dhcpd.rs function-for-function: generate (the dhcpd.conf render —
netmask math via u32 shifts, subnet blocks at indent levels, the
v0.8.0 shared-network grouping (plain subnets in map order, then
groups in sorted-name order with members in map order), host
reservations), validate (dhcpd -n), the service-control trio
(start takes the LISTEN set), apply (the convergence matrix PLUS
the dhcpd-specific LISTEN-CHANGED rule: the listen set is argv,
not artifact, so a pure listen change must still restart),
verify, state_line, drift.  The prefix parse in emit_subnet runs
the PROVED W1 core in-language (Omnid.Net.Parse_Addr_Prefix —
the strict grammar; the model-checked configs both sides feed it
are canonical, so it agrees with the liberal model parser; the
dotted address is re-rendered from the parsed u32).

**Cfg grows**: the full [unbound] section (listen/access/
forwarders/records/dnssec/tls_upstream — Access and Range are
Ada 2012 RESERVED WORDS, renamed Access_Nets/Range_Pair) and the
full [dhcpd] section (listen/domain/dns/lease times/subnets/
hosts).  **Ops grows**: unbound_test/dhcpd_test (checkconf
fixture-flagged), unbound_running/dhcpd_running (svc-down flag),
unbound_stop/start and dhcpd_stop/start (RECORDING ONLY; dhcpd
start logs the listen set) with stop-fail/start-fail script
arms; the iface::state stub is reused by unbound validate.
**New shared unit**: `omnid-jsonx.ad[sb]` (the serde_json
Jstr/Hex2 escape helpers — the earlier adapters keep their local
copies until the W4.6 cleanup).

### Differentials (`tests/run_unbound.sh`, `tests/run_dhcpd.sh`)

unbound PASS — 41 lines (generate empty/full/DoT+DNSSEC/stopped/
listen; validate ok with the variant==generate proof, the OMIT
case with the rebuilt variant diffed, nosuch, checkconf fail on
stderr/stdout; apply changed/unchanged/not-running/disabled/
teardown/teardown-silent/start-fail/no-come-up/stop-fail; verify
x4; state_line present/none; drift both-absent/service/
svc+artifact/insync/teardown-watch).  dhcpd PASS — 34 lines
(generate empty/full/shared/hosts/netmasks /20 + /23; validate
ok/fail; apply changed/unchanged/LISTEN-CHANGED/disabled/
teardown/silent/start-fail/no-come-up; verify x4; state_line;
drift x4).  Both stable across reruns; all prior suites green.

### Recorded notes (this pair)

* **Ada strings have NO escapes**: `\"` inside an Ada string
  literal TERMINATES it — embedded quotes need `'"'` character
  concatenation or doubled `""`.  A whole bug class (the
  local-zone/local-data/forward-zone/domain-name literals, the
  dhcpd bad-prefix Debug message) came from writing JSON-style
  escapes into Ada source.
* **`"\\"` is TWO backslashes in Ada** — every backslash-escape
  arm of every Escape/Jstr helper was silently emitting 2 chars
  (invisible until a differential feeds backslashes; fixed in all
  landed adapters too).
* Bulk renames must not touch Ada ATTRIBUTES: the Access/Range
  reserved-word sweep also rewrote `'Access` and `'Range` — grep
  for the tick-prefixed forms after any identifier sweep.
* Model-checked oracle configs constrain the fixtures: interface
  names reject hyphens (wgnew, not wg-new) and [unbound] enabled
  requires forwarders — parse-only configs (the route lane) dodge
  both, but checked configs must satisfy model::check.
* The .lines() phantom-line rule bit once more in the omit
  rebuild: a trailing LF adds NO line to a filter/rejoin.
* Fixture dirs must be created before seeding (a silent
  Atomic_Write failure to a missing parent dir read as "the
  interface does not exist").

### Safety of the W4.5.4/5 harnesses on the production router

Fixtures under /tmp/omnid-{unbound,dhcpd}-*; unbound-checkconf /
dhcpd -n never execute (checkconf results are fixture flags);
stop/start RECORD ONLY (unbound/dhcpd are never touched); the
daemon untouched.

## W4.5.6 — the iked adapter (`omnid-iked.ad[sb]`)

The full src/adapters/iked.rs (445 LOC, v0.12.0) — the
parent-owned-artifact RPC pattern, the one adapter where the
CHILD can neither read nor write the artifact (check_secrecy:
root-owned 0600 forever, tmp+rename unusable — a rename would
re-own it): generate (the banner, raw globals, then one
single-line `ikev2` policy per entry with every clause in its
STRICT GRAMMAR POSITION — iked.conf(5)/parse.y ikev2rule:
hosts -> peers -> ike_sas -> child_sas -> ids -> lifetimes ->
ikeauth (psk) -> ikecfg -> iface -> filters; the `extra` clauses
are bucketed by first token (split on SPACE, not whitespace)
and re-ordered by the adapter), validate (`iked -n` over the
artifact TEXT — the parent writes its own root-owned validate
file, so the shared-shape tmpdir param is dead in Rust and
dropped in the port), apply (the Show-RPC current-artifact read,
the Deploy-RPC in-place install, then the convergence matrix:
not running -> start with the 8x250ms come-up wait; running +
artifact changed -> `ikectl reload` — NOT SIGHUP, only iked's
privileged parent survives it — with the 300ms settle;
disabled + running -> stop; the managed-subset teardown),
verify, state_line (the Show-RPC read, sha256 through the
proved core — `<none>` on any read miss), drift (the
generate-error arm: an unreadable/invalid PSK IS drift).

**resolve_iked_psk ported IN THE BODY** (the first model.rs
secret resolver to cross): the path-fence DECISION runs the
PROVED core in-language (Omnid.Valid.Valid_Secret_Path — the
v1.0.2 traversal fence; the error text is rendered by the
reference arm: the `must be under`/`bad secret name` split),
then the guarded read (Sys.Read_Regfile — the planted-FIFO
refusal) with read_secret_file's trim/empty/4096 rules, then
the even-length-hex/2048-cap content rules, fail-closed at
generate.  Error texts are reproduced byte-for-byte including
Rust's `{:?}` Debug quoting of paths/names/clauses (the Dq
helper) — the differential compares them directly.  `Show` is
`Result<Option<String>>` (Present=False is None; the live ops
maps any read error to None); `Test` takes the artifact text;
`Deploy`/`Stop`/`Start`/`Reload` RECORD ONLY (deploy writes
the fixture artifact — the live in-place install's analog).

**Cfg grows**: the full [iked] section (enabled/globals/
policies — a Vec, insertion-ordered, NOT a map; Iked_Policy_T
with the Options flattened to Present flags).

### Differential (`tests/run_iked.sh`)

PASS — 67 lines, byte-identical (`cmp`): generate x19 (empty/
full/stopped; the bucket REORDER case — scrambled extras
emitted in strict grammar position; the PSK literal
`psk 0xdeadbeefcafe1234`; odd `(7 got)` / non-hex / 2050-char
`(2050 got)` / the 2048-char AT-BOUND accept; missing / empty /
too-large (4098 > 4096) secrets; the path fence arms —
`/etc/psk`, `../x`, the trailing slash, `/var/omnid/secretsX`
— and the unknown-position arms `frobnicate` / the empty first
token / a leading space, all with Debug-quoted text); validate
ok/unmanaged/fail-on-stderr/fail-on-stdout/RPC-error/
psk-fail; apply changed (reload) / unchanged / not-running
(start) / reload-fail / disabled / teardown / teardown-silent
/ start-fail / no-come-up (2 s) / stop-fail / deploy-fail /
psk-fail; verify x5; state_line present (a real sha256) /
none; drift both-absent / service / svc+artifact / insync /
teardown-watch / psk-error (the JSON error arm).  Stable
across reruns; all nine prior suites green.

### Safety of the W4.5.6 harness on the production router

Fixtures under /tmp/omnid-iked-*; `iked -n` never executes (the
checkconf script is a fixture flag); deploy/stop/start/reload
RECORD ONLY (iked is never touched); the PSK secrets seed the
REAL /var/omnid/secrets with inert `omnid-iked-*` names (the
path grammar is fixed — both sides must read the same real
paths), never referenced by the live committed config, removed
by the driver after the run; the daemon untouched.

### Recorded notes (this port)

* **Ada separates parameter specifications with `;`, not `,`**
  (`(S : String; Lit : String)`, never `(S : String,
  Lit : String)`) — the comma form is a hard syntax error whose
  diagnostic lands one declaration LATER, which can misdirect
  the debugging to a phantom toolchain quirk (a probe round was
  spent blaming `Contains`/expression functions before the
  real cause showed).
* The {:?}-text port works because every reachable error arm
  is a deterministic format over printable ASCII — the Dq
  helper covers \\ \" \n \r \t; other control chars (Rust
  \u{..}) are out of corpus (kinds-only, documented).
* `Sys.Read_Regfile` is kinds-only; the Rust read_secret_file
  propagates sys::read_regfile's Err TEXT — the Ada error arm
  synthesizes a kind-name text instead (recorded divergence,
  never fires with a well-formed store; not in the corpus).
* Rust `str::trim` is Unicode; the port trims ASCII whitespace
  (the corpus is ASCII — documented protocol limit).
* The harness's H_Start FLIPS the running flag away (the daemon
  came up) unless a no-come-up flag is scripted — recording
  stubs may need fixture side-effects to give the convergence
  matrix distinct arms; both sides implement the identical
  seam behavior.

## W4.5.7 — the bgpd adapter (`omnid-bgpd.ad[sb]`)

The full src/adapters/bgpd.rs (585 LOC, v0.10/v0.11) — the
SIGHUP-reload adapter and the biggest of the nine: generate (the
bgpd.conf render in bgpd.conf(5) SECTION ORDER — the v0.11
operator DEFINES first (sets/macros before the filters that
reference them), the typed globals AS/router-id/fib-update, the
neighbor blocks (remote-as, descr, local-address, multihop,
route-reflector with the optional cluster ID, the tcp md5sig
clause, the raw extras), the network statements, the GENERATED
minimal filter (announce our networks to any + accept from our
neighbors; bgpd's default-deny is the floor), and the operator
filter rules LAST (first-to-last, last-match-wins — operator
rules override the generated defaults)), validate (`bgpd -n`),
the service trio (the 8x250ms come-up wait), reload_service
(SIGHUP — the reload's NONZERO CODE IS IGNORED, `let _ =`;
pkill-nothing-means-daemon-died is verify's business), and the
v0.11.1 md5 ROTATION machinery: md5_clause_of (a `.lines()`
scan of `neighbor <addr> { ... }` blocks for the `tcp md5sig `
clause — LF-separated, ONE trailing CR stripped, no phantom
line for a trailing LF), changed_md5_peers (old vs new artifact
delta — the one signal that catches BOTH a config change AND a
secret-file rotation picked up by `audit --fix`), and apply's
per-peer `bgpctl neighbor <peer> clear` (bgpctl(8): md5sig
changes take effect only at session reset). A reset failure is fatal
to Apply: the previous artifact is restored, the previous configuration
is reloaded and its sessions are reset where possible, and the old
artifact remains as durable retry work for the next repair.

**Both md5 resolvers crossed in the body** (model.rs
resolve_md5_key / resolve_md5_password): the shared
read_secret_file port (path fence in the PROVED core, error text
by the reference arm — the iked W4.5.6 pattern, local copy until
the W4.6 cleanup) plus the password CONTENT decision ALSO in the
proved core (Omnid.Valid.Valid_Md5_Password — the FOURTH
in-language W1→W4 integration of this adapter lane), error texts
byte-for-byte ("1..=80 bytes", "printable ASCII without quotes
or backslashes").  valid_md5_content ports with its exact texts
too.  The artifact is DIRECT file I/O (Sys.Read_File_Or_Default
/ Sys.Atomic_Write — the child may touch this one, unlike
iked's parent-owned artifact); the Neighbor_Reset seam takes the
peer name.

**Cfg grows**: the full [bgpd] section (enabled/router_id/
local_as/fib_update/neighbors — a Vec, insertion-ordered —
networks, policy.defines/rules).

### Differential (`tests/run_bgpd.sh`)

PASS — 73 lines, byte-identical (`cmp`): generate x15 (the
section-ORDER proof — defines before AS, generated filter
before operator rules; route-reflector BOTH arms; the v6
neighbor; the md5 key/password literals; odd / non-hex / 130-
char (>128) / empty / missing secrets; the 1..=80 and
printable-ASCII password arms; the `_ => None` BOTH-SET arm —
no clause, no error, model-checked upstream; the /etc/key path
fence with {:?} text); valid_md5_content x5 (pure); validate
ok/unmanaged/fail-on-stderr/fail-on-stdout/RPC-error/md5-fail;
apply x16 — changed (reload) / unchanged / not-running (start) /
**reload_fail — the reload's nonzero code IGNORED, still ok** /
the md5 matrix: **rotation (key A->B), removed, form change
(key->password), reset-exits-nonzero, RPC-error — five
reload+neighbor_reset recordings** / disabled / teardown /
teardown-silent / start-fail / no-come-up (2 s) / stop-fail /
md5-generate-fail; verify x5; state_line present (a real sha256)
/ none; drift x6 (incl. the md5 error-JSON arm).  Stable across
reruns; all TEN prior suites green.

**F17/F27 remediation update:** the current Ada transcript has 77 lines.
The two failing-reset cases return detailed errors and each adds exactly
one old-config reload/reset pair; `security_bgpd_parity.py` normalizes only
those reviewed pairs and compares every other line against the legacy
oracle. `run_security_bgpd.sh` also runs `security_bgpd_retry_test`, which
proves persistent-outage retry and post-outage recovery against real
artifact files.

### Safety of the W4.5.7 harness on the production router

Fixtures under /tmp/omnid-bgpd-*; `bgpd -n` never executes (the
checkconf script is a fixture flag); stop/start/reload/
neighbor-reset RECORD ONLY (bgpd is never touched); the md5
rotation syslog lines (level 4/5) go to the real /var/log/
messages from BOTH sides identically — a few log lines, no
state; md5 secrets seed the REAL /var/omnid/secrets with inert
`omnid-bgpd-*` names, removed by the driver after the run; the
daemon untouched.

### Recorded notes (this port)

* GNAT unit file naming lowercases the identifier: package
  `Omnid.Bgpd` MUST live in `omnid-bgpd.ads` (not `-bpgd` —
  a transposed name reads as "unit not found" at the harness,
  far from the cause).  Mind mixed-case identifiers when the
  file name is hand-written.
* Ada forbids `renames` of a FUNCTION CALL (`X : T renames
  Element (V, I)` is illegal — a call result is not a nameable
  object): use `constant ... := Element (V, I)` for read-only
  access, or copy + Replace_Element to mutate a vector entry.
* The real-syslog seam decision: when the verbatim adapter logs
  side effects (syslog), the port calls the REAL Sys.Syslog too
  — identical messages on both sides, nothing in the transcript;
  do NOT make it a printing seam (the oracle can't print it).
* `let _ = rpc()?` in Rust = "the RPC Err propagates, the Ok
  value (including the exit code) is ignored" — port as: Err
  propagates, code DISCARDED (the a.reload_fail case proves the
  Ada does not fail where Rust does not).


## W4.5.8 — the wg adapter (`omnid-wg.ad[sb]` + `omnid-wgcrypt.ad[sb]`)

The full src/adapters/wg.rs (685 LOC, v0.7-v0.9) — the ONE
non-artifact adapter: a declarative DIFF-APPLY over wg(8), with
secrets traveling as FILE PATHS, never argv (the security-audit
H1 fix: ifconfig's wgkey put the private key in ps(1)-visible
argv; wg(8) reads key/PSKs from 0600 files the child writes and
deletes the moment the RPC returns; private_key_file /
preshared_key_file hand wg(8) the PERSISTENT secret path
directly — no transient copy).

- **parse_wg_output**: the wg portion of `ifconfig <iface>`
  output — two-tab-indented lines peer-scoped, one-tab keywords
  interface-level (indentation, not keyword order, decides
  scope); the stray interface-level line under no peer context
  ignored; tx/rx/handshake excluded; per-peer aips SORTED at
  the end; exact `.lines()` semantics (LF, ONE trailing CR
  stripped, no phantom trailing line); the ` (sec)` suffix
  stripped REPEATEDLY (Rust trim_end_matches); u16/u32 parses
  accept a leading `+`, reject anything else.
- **state_line**: the Rust `{:?}` Debug form of the parsed
  state, reproduced BYTE-FOR-BYTE in Ada (the Dbg_* renderers —
  nested records, `{"key": value}` maps in key order, tuple
  `Some(("host", port))`, escaped strings).
- **peer_plan / peer_matches / endpoints_match**: the
  desired-vs-live comparison; hostname-configured endpoints
  match PRESENCE + PORT only (the kernel holds the
  last-resolved address, which legitimately moves); IP endpoints
  compare exactly; PSK compares PRESENCE only (write-only in
  the kernel); aips order-insensitive (both sorted).
- **expected_pubkey**: resolve_private_key (the shared
  read_secret_file port — the third local copy, W4.6
  consolidates) then X25519 — **the crypto crossed too**:
  `omnid-wgcrypt.ad[sb]` transcribes crypto.rs limb-for-limb
  (5x51-bit limbs, u128 accumulation via Interfaces.
  Unsigned_128, the Montgomery ladder, branchless cswap, the
  strict b64 decoder) and is pinned by the **RFC 7748 6.1
  vectors asserted in the driver** (Alice's published public
  key grepped in both transcripts).
- **apply_one**: the diff-apply — the derived-pubkey key
  comparison, the transient-vs-persistent file handoff, the
  self-peer guard (the kernel silently drops a self-peer; the
  model check covers only the embedded form — the resolved
  value guards here), the listen port, peers added / REPLACED
  (remove + re-add — proven semantics) / removed with the
  MANAGED-SUBSET rule (strict or previously-committed only),
  hostname endpoints re-applied on EVERY apply (wg(8)
  re-resolves; the kernel never does), the wgdescr ifconfig
  extension; **sweep_secrets** (leftover wg-key-*/wg-psk-* tmp
  files, crash recovery).
- The endpoint parse runs the PROVED core in-language
  (Omnid.Model.Parse_Endpoint — the first W4 consumer; the
  accept decision from the strict L1 grammar, the host taken
  from the input slice before the last colon, the v1
  semantics); endpoint_host_is_ip runs the PROVED
  OmnIid.Net.Parse_Ipv4.  Verify's mismatch texts reproduce
  the Rust Debug forms byte-for-byte; drift emits the issues
  JSON (serde_json BTreeMap = alphabetical keys).

### Differential (`tests/run_wg.sh`)

PASS — 82 lines, byte-identical (`cmp`), stable across reruns,
RFC 7748 KAT asserted: parser x6 (the SAMPLE, the jitter
determinism proof, CRLF + final lone CR, the duplicated
wgpeer entry semantics, `+25`/`x`/`zzz` number parsing,
empty); state_line present/missing; the X25519 KAT + the
malformed-key reject; the apply matrix x24 — clean (nothing
recorded), the SWEEP proof (a leftover tmp file seeded and
listed gone), keydiff (transient handoff, normalized
recording), keyfile (persistent path recorded verbatim),
portdiff, pkachange (replace = del+add+descr), misspeer
(add-only), pskfile, hostep (re-applied EVERY time),
**twoiface (the sorted-map iteration-order proof)**,
extrarem (strict), managedrem (was-managed), nomanagedrem
(left alone), teardown, teardowngone, selfpeer, keyfail
(proving the tmp file is deleted even on the error path),
keyfilefail, portfail, peeraddfail, peerdelerr, descrfail,
the parse-only error arms (neither/both key, psk both, bad
endpoint `{:?}`-quoted, missing secret), verify x8 (incl.
`listen port Some(51821) != 51820` and the full params-
mismatch Debug text), drift x5 (the error JSON, the full
alphabetical issues object, strict, empty).  All ELEVEN prior
suites green.

### Safety of the W4.5.8 harness on the production router

Fixtures under /tmp/omnid-wg-*; wg(8)/ifconfig NEVER execute
(all seams record only); the transient key/PSK files land in
the fixture tmp dir (0600, deleted per call — `tmp.after_*`
lines prove it stays clean); secrets seed the REAL
/var/omnid/secrets with inert omnid-wg-* names, removed by the
driver after the run; the daemon untouched.

### Recorded notes (this port)

* The slice-shrink bug bit THREE times in one body
  (Parse_U16/Parse_U32's `+` strip, the ` (sec)` strip): you
  CANNOT assign a shorter slice to a fixed-bounds String
  object — track INDICES (First/Last) and slice once into a
  fresh constant; the crash is a runtime CONSTRAINT_ERROR far
  from the cause ("length check failed").
* Character-literal prefixes need counting twice:
  `"wgdescr: "` is 9 chars (not 10 — it ate the 'd' of "dc1");
  the diff showed it as `Some("c1 uplink")` — a LOST FIRST
  CHARACTER in the diff output is this bug's signature.
* Reproducing Rust `{:?}` in Ada is mechanical once probed:
  maps render `{"k": v, ...}`, records `Name { field: value,
  ... }`, tuples `("host", 51820)`, Options `Some(x)/None` —
  probe the exact shape with a 5-line rustc program BEFORE
  writing the renderer.
* Interfaces.Unsigned_128 (GNAT 13+) carries the 51-bit-limb
  X25519 u128 fold; Rust `<<`/`>>` map to Shift_Left/
  Shift_Right (a `* 2**k` overflows where the Rust shift
  discards bits — fe_from_bytes/fe_to_bytes both).
* A 44-char wg-key corpus constant must be a VALID key for
  model::check (43 b64 chars + one pad, 32 decoded bytes) —
  a hand-made string that "looks" base64 fails the peer check
  in the oracle's config build.

## Safety of the W4.2 harness on the production router


Fixtures under `/var/omnid/tmp/w42-<pid>-*` (socket/fifo/symlink/
conf files) are created and removed; the pfctl/bgpd execs are `-n`
parse-only; pgrep probes are read-only; ResolvShow/IkedShow are pure
reads; nothing is loaded, started, stopped, or written anywhere the
daemon manages — verified `omnid(ok)`, `live == committed: true`
after every run.

## W4.3 — the datastore (`omnid-store.ad[sb]`)

The full store.rs production half: the `Store` layout
(`At_Root`/`New_Store`, `Ensure` with the audit v0.9.1 I-4 mode
tightening — 0750 for the listing-sensitive dirs, 0700 secrets),
candidate/committed reads and writes over the W4.1 atomic-write,
the v0.1-layout `Migrate`, history (`History`/`Append_History`/
`History_Blob`/`Next_Seq` — with the **v1.0.2 traversal fence** at
BOTH the index parse and the read site), pending and state files
(the v1.0.2 LOUD-corrupt discipline), `Secret_Path` (the name
grammar decided by the PROVED `Omnid.Valid.Valid_Secret_Name`, the
third in-language proved-core integration), and **`With_Lock`**:
flock(2) with the v0.13.3 25-second DEADLINE (not an infinite
retry), exponential backoff, and the v1.0.1 panic-safety — an
exception inside the op releases the lock and surfaces as Err.

### On-disk format compatibility (the hard requirement)

pending.json, state.json and history/index.json are
`serde_json::to_string_pretty` documents the RUNNING Rust daemon
reads and writes.  The Ada serializer emits that format
byte-for-byte (field order = declaration order, 2-space indent,
serde's string escapes: `\"`, `\\`, `\n`, `\r`, `\t`, `\b`, `\f`,
`\u00xx` lowercase for other control bytes, raw UTF-8 for
non-ASCII), and the parser accepts what serde accepts (unknown
fields skipped, duplicate/missing required keys rejected, strict
numbers, surrogate-pair `\u` decoding, trailing garbage rejected).
The differential prints the RAW serialized bytes from both sides —
byte-equal, proven.

### Differential (`tests/run_store.sh`, on r1 as root)

The oracle mounts the **verbatim** `store.rs` (plus sys/model for
the helpers; serde_json provides the reference format).  ~55 case
lines: ensure + exact directory modes, fresh reads, committed
write/read/publish (mode 0600), the legacy migration, candidate
round-trip, the history round-trip with next_seq, **the raw index
bytes twice** (including a control-char + non-ASCII + quote comment
that exercises the escapes in BOTH directions), the traversal
fence (three refused names + the pentest-poisoned index that
corrupts the whole history read), append-over-poison, the pending
round-trip with **raw pending bytes** + clear + LOUD corrupt, the
state round-trip with the serde-default universe vecs + **raw
state bytes** + corrupt, with_lock op/panic/re-acquire (the v1.0.1
regression: the second op must acquire IMMEDIATELY after the
panic), with_lock under real contention (a forked child holds the
lock 1s; the parent must retry through the backoff and acquire,
not deadline — verified on both sides), and Secret_Path.

**Result: 1 pass / 0 fail**, stable across reruns; W4.2 (2/2) and
W4.1 (4/4) stay green on the shared csys.ads.

### Recorded notes

* **OpenBSD EWOULDBLOCK is errno 35, not the Linux 11** — probe-
  verified live (a blocked flock returns 35 on r1); `Csys.E_Again`
  carries it.  With the wrong value the lock treated contention as
  a hard error instead of retrying.
* The lock-contention test needs a short post-fork delay in the
  PARENT (0.3s) so the child deterministically acquires first —
  otherwise the flock race is scheduling luck.
* The JSON number grammar is strict (no leading zeros, no
  fractions for u64 fields) — serde_json's own strictness, kept
  for parity.
* Oversize (> 2^27) secret names read as invalid (the recorded-
  bound pattern).

## Safety of the W4.3 harness on the production router

Everything lives under `/tmp/omnid-store-*` (removed at exit); the
flock tests fork children that hold a /tmp lock for 1 second; the
lock path exercised is the FIXTURE's, never `/var/omnid/lock`; the
daemon is untouched (verified after every run).

## W4.6.2 — the transaction state machine (`omnid-txn.ad[sb]` + `Cfg.Check`)

`src/txn.rs` (1284 production LOC) and the missing semantic layer
behind its `parse_cfg` — `model.rs Config::check()` (1177-1770, the
W4.7-decided trust boundary) — ported to plain Ada.  With this the
W4 shell owns the whole commit/revert machinery in-language:

| Unit | Role |
|---|---|
| `omnid-cfg.ad[sb]` (+`Check`) | the full `check()` transcription (~60 error arms, byte-identical texts, exact iteration order).  The DECISIONS run the proved/port validators in-language: `Net.Parse_Ipv4/Parse_Addr_Prefix/Valid_Ip46`, `Valid.Valid_Wg_Key/Valid_Hostname/Valid_Secret_Path/Valid_Wg_Iface_Name/Valid_Pf_Table_Entry/Valid_Pf_Net`, `Model.Parse_Mac/Parse_Endpoint`, `Privsep.Valid_Desc/Valid_Sysctl_*`, `Wgcrypt.Wg_Public_From_Private` (the self-peer reject). |
| `omnid-jsonx.ad[sb]` | the serde_json VALUE MODEL (W4.6.2 addition): sorted-key objects (BTreeMap parity), `To_Compact` = `to_string`, `To_Pretty` = `to_string_pretty` (2-space indent, `{}`/`[]` collapse), and a strict `Parse` (used to embed the registry drift report as a nested value).  Every txn API returns these documents. |
| `omnid-txn.ad[sb]` | `run_deploy` (parse → validate → snapshot → WAL → apply → verify → record), the revert ladder (target → rescue, verified), commit (+commit-confirm), confirm, rollback (pending + N arms, the v1.0.1 u64 bounds), expiry_revert (v1.0.2 terminal ladder), crash_recovery (v0.13.3 regular-files-only), check/diff/status/history/audit/repair_if_drift/quarantine_canonical/load, `Redact_Secrets` = the PROVED `Omnid.Redact` core. |

### Differential (`tests/run_txn.sh`)

A SECOND oracle bin (`sys_oracle/src/bin/txn_oracle.rs`): the main
oracle's `crate::event` is the watcher's recording stub, but the
verbatim txn.rs needs the REAL event.rs — so the txn differential
gets its own crate root (sys/crypto/model/privsep/store/event/diff/
pf/adapters/txn all verbatim; ops = `txn_ops_stub.rs`, the
adapter_ops_stub fork whose **pf_load simulates the kernel load**:
the loaded artifact's marker rules become the live ruleset — with
time-derived txn ids, verify() could never pass otherwise, exactly
like a real `pfctl -f`).

The corpus: the 113-case shared `txn_corpus.txt` (every check()
error arm + parse shapes + the empty string; one file, read by
both sides), the redact corpora (parity + the asserted v2.0 L3
divergences), and the full pipeline over a real store fixture —
empty-store matrix, commit/confirm/expiry (the verified revert +
the v1.0.2 hostile-pending terminal ladder), rollback (incl.
`n = u64::MAX`), crash recovery (leftover WAL + the planted
`*.json` directory), audit/audit --fix (file, running, and iface
drift), repair_if_drift (pf/unbound/dhcpd/none), quarantine
stash+restore, and the masked event-log tail.  Time-derived values
masked IN-MODE (identical algorithm both sides: ts, deadlines,
durations, txn ids, quarantine stash names, want_sha — the
regenerated pf artifact embeds the txn id); the per-side fixture
roots are sed-scrubbed in the driver.

**Result: PASS, 928 lines, stable across reruns.**

### Recorded divergences and notes

* **`parse_endpoint` accepts `"+5"`** in the retained Rust
  reference (`u16::from_str`), the PROVED core rejects it — the
  v2.0 live-proven L1 divergence (skill precedent).  The `+5`
  endpoint is OUT of the shared corpus (documented protocol
  limit); the live-rejected golden remains in spark-core.
* **`omnid audit` (no --fix) omits `iked_drift`** from its JSON —
  a reference quirk (txn.rs:868-874; the fix arm and `status`
  both have it, and any_drift still counts it).  The port
  mirrors the oracle exactly; flagged for an upstream followup.
* **Textless store error arms**: corrupt pending/state/history
  surfaces as fixed texts ("pending corrupt", "history index
  corrupt") — the W4.3 store API carries Kinds, not texts; the
  corpus never plants corrupt files (the store suite owns that
  class).
* **The unbound commit case** fails at verify on r1 by design of
  the LIVE box: the resolver verify reads the real
  /etc/resolv.conf, which does not lead with a local unbound —
  the oracle and the port agree on it (deterministic per-boot;
  the APPLY_FAIL → auto-revert → `action: none` sequence is part
  of the pinned transcript).
* Jsonx documents are access-backed; `Free_Json` releases them
  (used by the harness; the W4.6 mains must call it per RPC).
* `c35`'s original `endpoint = "1.2.3.4:+5"` moved to the
  recorded-divergence class above; the shared corpus uses
  `notaport` (both reject).

## W4.6.3 — the resident daemon and operator CLI

The two entry points are now plain-Ada compositions of the ported shell;
the Rust daemon's privileged boundary is preserved rather than replaced
with direct operations:

| Unit | Role |
|---|---|
| `omnid-proto.ad[sb]` | checked JSON-object field readers (missing/null/wrong/value), trimmed line input, raw write-line, and the OpenBSD Unix-socket bind/connect/accept helpers. |
| `omnid-rpc.ad[sb]` | all 53 `PrivReq` variants and every `PrivRsp` variant in serde's externally tagged representation. Unit variants are JSON strings; structured variants are one-member objects with declaration-order fields. Checked decoding range-checks every integer before `Privsep.Validate`. |
| `omnid-privops.ad[sb]` | every child-side `PrivOps` implementation behind a protected (mutex-equivalent) RPC connection, plus the complete `Registry.Ops_Bundle`. No `DirectOps` fallback exists in the resident daemon. |
| `omnid-daemon.ad[sb]` + `omnidd.adb` | supervisor respawn/backoff, privileged parent, separately revalidating sysctl-setter, credential drop, hardening, startup recovery/convergence, kqueue watcher, commit-confirm/parent-liveness task, request dispatch, secrets/debug-hash/log operations, and the client accept loop. |
| `omnid-cli.ad[sb]` + `omnid_main.adb` | every CLI subcommand, capped response reads, all specialized renderers, exit codes 1/2/3/4, audit-quiet semantics, stdin-only secrets (4096-byte cap + UTF-8 validation), and `log -f` reconnect/deduplication. |

`OMNID_SOCKET` is an opt-in fixture override shared by the Rust and Ada
CLIs. When unset, both use `/var/omnid/sock` exactly as before.

**Recorded resource bound:** the Ada child uses eight persistent client
workers and a 64-connection protected queue. A full queue rejects the new
fd with a syslog warning instead of creating an unbounded thread/fd set.
This is a deliberate availability bound; ordinary request semantics are
unchanged.

### Verification

* `tests/run_rpc.sh`: **68/68 byte-identical wire lines** from the real
  serde corpus, plus a three-operation live socketpair integration
  (bootstrap, ping, bundle sysctl callback).
* `tests/run_daemon.sh`: production daemon build plus ten isolated
  dispatch checks (wrong-typed safety fields, unknown op, sorted secret
  listing, invalid secret name, and redaction with the raw secret absent).
* `tests/run_cli.sh`: **9 offline + 15 fixture-socket cases**, comparing
  Rust and Ada stdout, stderr, exit status and outgoing request JSON.
  Includes status/history/audit/diff/log/debug-hash, revert failure,
  commit/rollback/load, secret listing/set, oversized input and invalid
  UTF-8.

The JSON hardening needed by these entry points also benefits earlier
layers: `Jsonx.Parse_Ok` distinguishes valid null from malformed input;
signed `i64` values are represented; out-of-range numeric text cannot
raise `Constraint_Error`; sliced input is parsed at its normalized
1-based start; and `Jstr` emits both bytes of the `\\` escape.

`tests/runall.sh` covers 21 suites and is **ALL-SUITES-GREEN** at this
state; the Rust suite is 117/117 and the SPARK gate is 4350 obligations
with zero unproved.

Live note: `Append_Rotated` must not call GNAT `Create_Path` under the
child's unveil — it walks above `/var/omnid` and fails at `/var`. Its
`Ensure_Dir` helper stops at the first existing ancestor, preserving
JSONL event appends under the hardened child. Fresh `DAEMON_UP` records
are checked on the running service as part of deployment verification.

## W5.2 — authenticated Unix control listener

`omnid-controlsrv.ad[sb]` + `omnid_control.adb` implement the fixed-text
control transport of `../docs/CONTROL-PROTOCOL.md`. The listener loads a
root-owned regular 0600 token once (lstat + fstat), refuses bad ownership,
mode, type, or token length before binding, binds a 0600 Unix socket with
fatal chmod and no stale-socket unlink, checks `getpeereid == 0` on every
client, caps requests at 4,198,400 bytes, and serves one half-closed
request/response per connection with 30-second timeouts. After bind it
unveils only the daemon socket `rw`, token file `r`, and `/dev/log` `rw`,
locks the veil, and pledges `stdio unix rpath`; the complete differential
and attack suite also passes inside that hardening profile.

Accepted requests are translated through `Omnid.Cli.Daemon_Call` and
`Omnid.Cli.Render_Response`; there is no second privileged path and no
second operator renderer. Responses carry outcome, operation, exit code,
stdout, and stderr as raw length-prefixed fields. Version 1 rejects
`log follow=1` explicitly because it is not a streaming subscription.

`tests/run_controlsrv.sh` compares **16 operation cases** for stdout,
stderr, exit status, and canonical outgoing daemon JSON, then replays
protocol/auth/token-file/UTF-8/size/bind attacks without a daemon fixture.
`tests/runall.sh` now includes this as the **22nd suite**. No installer or
live service enablement is part of W5.2.

## W5.3 — production installer and control service

`build_release_r1.sh` now builds all three shipped Ada entry points:
`omnidd-ada`, `omnid-ada`, and `omnid-control-ada`. `install.sh` installs the
last as `/usr/local/sbin/omnid_control`, writes and enables
`/etc/rc.d/omnid_control`, and preserves one previous binary generation.

The production control socket and token are
`/var/omnid-control/sock` and `/var/omnid-control/token`. Their parent is a
root-owned 0700 **sibling** of `/var/omnid`, not a child: `_omnid` can write
`/var/omnid`, so putting the listener there would let it replace the socket
and harvest an operator token (including by renaming a root-owned
subdirectory). The installer normalizes this root island after its recursive
`/var/omnid` chown, generates the token only when absent, preserves its bytes,
and restores the legacy gNMI token's root/0600 contract on every run. Symlink
and non-regular token paths fail before any write.

The rc script removes the socket after a confirmed stop. Only boot
(`INRC=1`) may reap a root-owned socket left by an unclean shutdown; manual
starts preserve stale/planted paths and failed starts never clean up bind
evidence. `tests/run_control_live.sh` is the post-install, read-only-router
verification path: installed modes and ownership, CLI/status parity, wrong
token and malformed/follow refusals, bind conflict, token nondisclosure,
restart/stop cleanup, boot stale recovery, and planted regular/symlink paths.
It leaves `omnid_control` running and never loads or commits a candidate.

Live r1 result: **24/24 checks PASS**. Reinstallation preserved token bytes;
after deliberately setting both the control and gNMI tokens to `_omnid` and
0640, the installer restored root/0600 and both SHA-256 checks remained OK.
The corrected rc lifecycle was then exercised through restart, confirmed
stop, manual stale refusal, boot recovery, and both planted-path classes.
The final exact-source 22-suite r1 battery is **ALL-SUITES-GREEN**, with the
restored oracle passing its 928-line txn differential. Rust tests are 128/128.
After an actual r1 reboot, all 24 live checks passed again; both token hashes
and the committed-config hash were unchanged, audit was clean, fresh
DAEMON_UP/WATCHER_ARMED JSONL records were present, and TCP/DNS checks passed.

## W6.1 — Rust-free production installer

`install.sh` now invokes GNAT only and installs just the Ada daemon, CLI, and
control listener. It no longer builds the Rust rollback pair or gNMI gateway;
on upgrade it removes those binaries, the gateway rc script, token, and
manpage while preserving previous Ada defaults. `src/`, `gateway/`, and
`Cargo.*` remain temporarily as unshipped differential-oracle/test sources.

A Cargo shim exiting 86 proved the old installer RED. Two W6.1 installations
completed with that same shim (GREEN, idempotent), which never fired. All six
legacy artifacts are absent, the three installed binaries match the
Cargo-denied build, control-token and committed-config hashes are unchanged,
and the 24-check live control suite passes. Final regressions are 4518/4518
proofs, all 12 host core suites, and the exact-source 22-suite r1 battery
ALL-SUITES-GREEN, with **128/128 Rust-oracle tests**. Semgrep reports zero
installer findings, changed-path gitleaks is 14/14 clean, and cargo audit is
clean across 113 dependencies.

## W5.4 — streaming control log follow

`Omnid.Cli.Poll_Log_Follow` is now the single polling/deduplication step for
both local `omnid log -f` and the authenticated control surface. Local follow
writes that step's result as before; `log follow=1` through `omnid_control`
keeps the half-closed client connection open and emits one ordinary five-field
OMNID/1 response per poll. Empty stdout/stderr frames are idle heartbeats, not
EOF. `ada/tests/control_client.py` parses successive frames incrementally by
netstring length and renders each immediately; `CONTROL_MAX_FRAMES` supplies a
test-only clean exit bound.

The listener uses eight persistent workers plus a bounded 64-fd pending queue,
the same resource-bound shape as the Ada daemon, rather than serializing all
operations behind a permanent follow or allocating a task per connection.
SIGPIPE is contained and writes report failure, so client disconnect frees only
that stream's worker. Finite forwarding and authentication are unchanged.

Test-first evidence on r1: the initial tracer failed with the old exit-2
`log follow requires a streaming client`; after the minimal stream landed, its
local/control byte and request parity passed, including an empty middle frame.
The final four-poll form also checks JSON/severity propagation and the exact
retry stderr plus recovery after a one-poll daemon EOF. A new concurrent-status
case then failed for five seconds against the serial accept loop before the
bounded workers made it pass. The complete
case also proves listener survival and status service after follow-client
disconnect. `run_controlsrv.sh` invokes this suite inside the existing 22-suite
battery and changes its former valid-follow refusal into an
unauthenticated-follow denial. The production live suite grows from 24 to 26
checks: three installed-service frames, status during follow, and status after
disconnect. Against the still-installed v1.5.0 binary its new streaming check
was RED with exit 2 while the other 25 checks passed.

Deployment and final gates are complete. All three installed binaries match the
reviewed build, and all **26/26 live checks pass both before and after an actual
r1 cold boot**. The control token and committed config retain their exact
pre-install hashes; audit stays clean, TCP/DNS and man lookup pass, and fresh
`DAEMON_UP`/`WATCHER_ARMED` JSONL records appear after boot. Final regressions:
4518/4518 proofs, all 12 host core suites, the 22-suite r1 battery
ALL-SUITES-GREEN, the final control suite green on deployment sources, and
128/128 Rust-oracle tests. Semgrep is zero-findings, changed-path gitleaks is
clean, and cargo audit is clean across 113 locked test-oracle dependencies.
