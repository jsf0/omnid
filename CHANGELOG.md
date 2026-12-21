# Changelog

All notable changes to omnid. One section per release; the git
history carries the full detail.

## Unreleased — daemon reliability and recovery hardening (2026-12-10)

### Explicit history observations (2026-12-21)

- Distinguish missing, readable-present, and unreadable history indexes through
  the store and status protocol. `history_status` is `absent`, `present`, or
  `unreadable`; readable states carry an integer `history_len` (zero for an
  absent or readable-empty index), while unreadable history carries null.
- Enforce the status discriminator and length correlation at the public reply
  boundary. The CLI prints `absent (0 entries)` for a missing index and
  `unreadable` with exit 1 for an invalid or unreadable index instead of
  fabricating `0 entries`. A 100,000-character legacy comment regression and
  exact differential adjudication cover the failure that previously made a
  populated but unreadable history look empty.

### Manual history retention (2026-12-21)

- Add root-only `omnid history prune --keep N --archive DIR [--check]` and
  `omnid history restore --archive DIR --replaced DIR`. The local Ada CLI uses a
  proved fixed-executable process plan and a bounded 120-second helper call;
  no daemon or control-listener mutation operation is exposed.
- Preserve exact retained sequence numbers, filenames, transaction IDs,
  comments, and blob bytes. Verify regular/single-link files and SHA-256,
  require the newest retained blob to match committed, and preserve the full
  original generation in a root-only archive. Restore verifies every archived
  digest, permits oversized legacy comments, and retains the replaced pruned
  generation instead of deleting it.
- Serialize writers with the exclusive store lock. Opened no-follow directory
  descriptors bind reads, writes, metadata, and renames; fsynced staging and a
  root-only `/var/omnid-priv` journal make prepared, displaced, and installed
  crash states recoverable. Synthetic tests cover direct non-root refusal,
  SIGKILL recovery, forced failure, tampering, hardlinks, symlink ancestors,
  no-op pruning, and concurrent lock holders. Install and rollback the fixed
  helper alongside the Ada binaries, and run the suite in the target battery.

### BGP typed versus verbatim native configuration

- Keep the default typed schema and make `[bgpd] mode = "native"` a verbatim
  whole-document alternative rather than a restricted subset or preprocessing
  language. Preserve every native byte after the generated banner, normalize
  only a missing final LF, and let `bgpd -n -f` validate native includes,
  macros, `md5sig`, `ipsec`, `socket`, `dump`, and all other syntax. Remove the
  native lexical fence and reject the short-lived `[bgpd.resources]` surface
  explicitly; typed/native mutual exclusion and `enabled` semantics remain.
- Version native configurations through the existing transaction pipeline:
  exact source in protected committed TOML/history, deterministic artifact
  generation, SHA-256 in `Bgpd.State_Line` and the combined state hash, drift
  detection/repair, and rollback. Treat native documents as opaque on display:
  `Toml.Render_For_Display` substitutes `<native-sha256:...>` in `Txn.Diff` and
  the daemon `config` RPC, preventing native credential leaks while preserving
  change visibility and leaving typed display/canonical storage unchanged.
  Native bgpd validator/start output and stored source excerpts are withheld
  from the corresponding operator error responses. Reject native artifacts
  beyond the 1 MiB state-hash bound, counting the banner and any final LF.
- Keep the dependency boundary explicit: only the root generated artifact is
  hashed. External include targets and socket/MRT/RTR/rpki-client/isakmpd
  runtime state remain operator-managed and are not silently claimed to be
  transactional. A changed root artifact and either typed/native transition
  use stop/start; a failed stop leaves the previous artifact in place so
  later repair can retry. Unchanged native content does not restart, and
  typed SIGHUP/MD5 behavior is unchanged.

### Unbound managed external files (2026-12-12)

- Add `[unbound.files]` and `{{file:name}}` references for non-secret native
  Unbound companion files. Staged validation writes candidate files privately
  before `unbound-checkconf`; apply publishes derived
  `/var/unbound/etc/unbound-file-<name>` paths as root:wheel `0644`. Closed
  parent-side publish/delete operations validate names independently and never
  accept arbitrary paths or file contents over RPC.
- Include published bytes in apply, verify, drift, repair, rollback, and live
  state hashes; trigger service convergence on file-only changes and delete
  stale source/published files. Secret material remains outside this surface.
- Verification: 101/101 source-derived fields, 45/45 production native/model
  cases, 25/25 r1 suites, focused RPC/path-fence and lifecycle probes, and
  unchanged legacy differentials. A live zone-file commit published the exact
  bytes, produced a file-aware state hash, detected deliberate published-file
  tampering as running plus Unbound drift, repaired it with `audit --fix`, and
  restored the exact committed/artifact baseline with both managed files
  removed and `live == committed: true`.

### Unbound managed include resources (2026-12-11)

- Add `[unbound.resources]` and native
  `include: {{resource:name}}` references, optionally quoted. Resource text is
  expanded inline by the same `Cfg` function used by model checking and native
  generation, so validation, the primary artifact hash, drift repair, and
  rollback all cover the complete included content without external companion
  writes.
- Reject unknown references, unmanaged paths, nested includes, invalid names,
  and typed-mode resource tables. Bound repeated-reference expansion at
  15 MiB and preserve resources through canonical TOML round-trips.
- Verification: 100/100 source-derived fields, 40/40 production native/model
  cases, 24/24 r1 suites, unchanged legacy Unbound/TOML differentials, and a
  17 MiB amplification rejection. A disabled two-resource candidate completed
  a real commit with expanded stub/forward zones, no `include:` in the final
  artifact, exact restoration, and a clean `audit --fix`.

### Unbound whole-document native mode (2026-12-11)

- Add mutually exclusive typed and `mode = "native"` Unbound configuration.
  Native mode carries a complete multiline `config`, retains the common
  `enabled` service/resolver semantics, bypasses the typed forwarder
  requirement, and rejects every typed-only field even when explicitly empty.
- Render native documents after the standard artifact banner with final-newline
  normalization, canonical TOML round-trip preservation (including triple
  double quotes), and the existing `unbound-checkconf`, apply, verify, drift,
  and rollback path. Reject `include:` until companion resources are managed;
  document that other external filenames are not yet omnid-owned.
- Add focused RED/GREEN conformance plus production valid, invalid, conflict,
  and include cases. Verification: 99/99 typed fields, 37/37 native/model
  cases, unchanged 41-line Unbound and 3033-line TOML legacy differentials,
  and 24/24 r1 suites. A disabled native candidate also completed a real
  commit, artifact/content verification, exact committed/artifact restoration,
  and a clean `audit --fix` convergence on r1.

### Native syntax generation audit (2026-12-11)

- Reject protected management rules with an empty network list, DHCP lease
  values outside `10..4294967295` (including independently supplied fields),
  BGP multihop distances below the native minimum of two, wireless modes
  outside `11a/11b/11g/11n/11ac`, and IKE policy names containing backslashes.
  Each case previously passed model loading but could produce invalid native
  syntax or bypass a documented range check; valid full-surface forms continue
  through the native validators unchanged.
- Add `run_native_syntax.sh`: 97/97 source-derived typed semantic fields and
  33/33 model/native-parser cases, including pf/bgpd/iked negative controls
  and exact candidate/secret restoration. Add the separate reversible
  `run_command_syntax_live.sh` with 19/19 assertions for interface, route,
  WireGuard, strict-mode, and wireless-artifact command construction.
- Correct the operator documentation for strict mode, wireless modes,
  management preconditions, lease ranges, and IKE names. Remove the incorrect
  claim that bgpd neighbor blocks accept filter rules and document the typed
  `networks` limits. See `SYNTAX-AUDIT.md`.
- Verification: 23/23 r1 suites, 399/399 integration checks, 13/13 host
  suites, 4,581/4,581 SPARK obligations with zero unproved, 18/18 focused
  security scripts, reliability fixtures, 26/26 control checks, and 4/4
  ktrace checks. The real installer preserved config/token hashes and the
  integration/live probes restored the exact committed hash.

### Reliability fixes

- Detect and recover a live-wedged privileged parent through RPC-progress
  heartbeats, monotonic supervisor polling, and a 45-second watchdog; make
  unexpected watcher/timer task failure fatal instead of silently disarming
  drift repair or commit-confirm.
- Poison a persistent parent RPC channel after timeout, truncation, I/O, or
  decode failure so a late response can never be consumed by the next request.
- Retain commit WAL until the requested pending-confirm deadline is fully
  durable; fsync pending/WAL directory removals and reject confirm deadline
  overflow before arming a timer.
- Fail audit loudly when live-state hashing is unavailable, refuse to replace
  corrupt rollback history, propagate event-rotation failure, and distinguish
  an absent canonical file from a non-regular or unreadable one.
- Restore bounded iked FIFO/non-regular artifact self-healing without losing
  anchored no-follow opens, `fstat` validation, root ownership, 0600 mode, or
  single-link checks. Existing writes are nonblocking, and error paths no
  longer repeat side-effecting writes to obtain an error result.

### Verification and operations

- Add isolated history/event/transaction/RPC fault probes plus a reversible
  installed-parent watchdog drill; document the runbooks and residual limits
  in `RELIABILITY.md`.
- Make the child-crash integration assertion wait for bounded eventual
  recovery rather than a fixed five-second schedule; restore unmanaged live
  sysctl values in the validation wrapper.
- Final r1 evidence: 22/22 suites, 399/399 live integration checks, 14/14
  security scripts, 4/4 scoped ktrace checks, 26/26 authenticated control
  checks before and after a real cold boot, healthy watchdog soak, autonomous
  stall recovery, and clean audit with preserved config/token hashes.
- Host evidence: 12/12 host suites and 4,567 SPARK obligations with no
  unproved entries. Semgrep reports zero Ada-source findings; all changed
  paths pass the dedicated per-file Gitleaks gate.

### ABI validation and memory-safety follow-up

- Add a proved `Omnid.Abi` contract layer for external counts, request bounds,
  file sizes, and non-wrapping total arithmetic, plus typed `Omnid.Abiio`
  wrappers for every variable-length production read, write, and kqueue call.
  Invalid requests fail before C; returned counts are checked before slicing,
  offset advancement, or event consumption.
- Remediate M3 with per-domain caps for config, secrets, events, resolver text,
  history, state, and artifacts, including metadata and actual-byte checks and
  exception-safe descriptor cleanup. The original 32 MiB probe now returns
  `READ_TOO_BIG` in 0.01 seconds with 1,916 KiB RSS instead of buffering the
  whole file at 105,976 KiB RSS.
- Verification: 1,347 hostile ABI cases; 4,581 SPARK obligations across 11
  units with no unproved entries; 22/22 r1 suites; 15/15 focused security
  suites; 13/13 host suites; 399/399 live integration checks; 4/4 ktrace
  checks; and 26/26 control checks before and after a cold boot with preserved
  config/token/binary hashes.

### Remaining memory-safety closure

- Replace redaction's 15× stack buffer and raw-text failure fallback with a
  checked streaming result: bounded heap accumulation, direct use of the proved
  secret classification/index contracts, explicit production errors, and empty
  compatibility output on failure. The original 1 MiB tasked probe now exits 0
  with correct output and 6,616 KiB RSS instead of SIGILL.
- Add WireGuard private/public 44-character preflight checks and an independent
  exact decoded-capacity check in `B64_Decode`. The original 132/4096-character
  probes now return `False` with exit 0; direct 99-into-96 rejection and
  99-into-99 acceptance are permanent regression cases.
- Close the remaining findings with 22/22 r1 suites, 17/17 focused security
  suites, 13/13 host suites, reliability fixtures, 399/399 live integration,
  4/4 ktrace, and 26/26 control checks before and after cold boot. M1–M4 are
  all remediated in `MEMORY-SAFETY.md`.

### Second-pass robustness remediation

- Close N1–N8: eliminate wire-sized secret-name stack allocation; enforce
  history sequence/order/filename integrity before blob writes; propagate read
  errors and reject short snapshots and non-regular resolver paths; parse
  unknown store JSON strictly; return for supervised restart on kqueue errors;
  and cap JSON parsing at 100,001 nodes including the root.
- Add `run_security_robustness.sh` with injected read/EOF/FIFO/kqueue faults,
  sentinel rollback fixtures, wire-sized tasked names, malformed store JSON,
  and JSON budget boundaries. N9 was retracted after revalidation proved its
  zero-based Ada `String` fixture unrepresentable; valid two-based decoder
  controls pass unchanged.
- Verify 22/22 r1 suites, 18/18 focused security suites, 13/13 host suites,
  reliability fixtures, 399/399 integration with exact restore, 4/4 ktrace,
  and 26/26 control before and after cold boot with preserved hashes and a
  valid 4,770-entry final history.

## 2.0.0 — 2026-12-09

**W6.2 completes the all-Ada end state and removes every Rust/Cargo source.**
The retired `src/` daemon and `gateway/` trees, root and test Cargo manifests,
`ada/tests/sys_oracle`, every `*_ref.rs`, and the migration-only
`Omnid.Capi`/`libsparkcore.gpr` foreign-main bridge are deleted. Tag `v1.6.1`
at commit `55e9544` preserves the final Rust-backed checkpoint and the exact
oracle provenance. The production OpenBSD syscall bindings in
`ada/src/omnid-csys.ads` remain; they are not the removed Rust bridge.

The regression program now replays checked-in, byte-preserving golden results
through `tools/golden_oracle.py`: 1,958 host reference entries, 21 r1
shell/adapter entries, the transaction pipeline, 24 CLI cases, and four raw
watcher transcripts. Replay includes argv and optional stdin keys,
stdout/stderr, exit status, and redaction file outputs; misses fail loudly.
Deterministic seed counters, fixed shell randomness, and deterministic byte
generation make record/replay repeatable. Watcher lifecycle logs and CLI
fixture connections have dedicated replay paths. The migration-only C-ABI
suite is explicitly retired; all production suites remain, with no
self-comparison or weakened oracle.

Every converted suite passed against its live pre-v2.0 Rust reference and then
against replay before deletion. Final deleted-tree gates: **11 host suites**,
**22 r1 suites ALL-SUITES-GREEN**, **399/399 integration checks**, **4/4 scoped
production ktrace checks**, and **4518/4518 SPARK obligations with zero
unproved**. The installer completed twice with Cargo denied, preserving the
committed config and control token. Two actual cold boots converged cleanly
with fresh daemon/watcher records, preserved hashes, DNS/TCP/man checks, and
**26/26 live control checks after each boot**. Ruff, Semgrep, shell syntax,
gitleaks, and `git diff --check` are clean. Native SSH plus `omnid_control`
remains the remote-management path; TCP/TLS stays deferred.

## 1.6.1 — 2026-12-09

**W7.1 completes the all-Ada validation program and fixes three runtime port
bugs found by it.** `Sys.Run` closes the original stdout/stderr pipe write
ends after `dup2`, leaving only the intended child descriptors. A background
child that redirects its own stdio therefore releases the parent's captured
pipes immediately instead of holding `Drain` open until child exit and
wedging later operations behind the control-plane lock. The daemon now
contains SIGPIPE like `omnid_control`: killing a silent client before its
error response no longer terminates the unprivileged child or forces a
supervisor respawn. `Iked_Validate_Write` unlinks wrong-owner and non-regular
validate files before recreating them, so root's `iked -n` sees a root-owned
0600 file instead of a truncated `_omnid`-owned one.

The installer now unlinks planted FIFOs and symlinks at artifact seed paths
before any redirection, while directories still fail closed. A dedicated
regression proves FIFO replacement, symlink replacement without modifying its
target, and config/token/service preservation. The integration suite replaces
retired gNMI assertions with the installed authenticated 26-check
`omnid_control` suite and the Unix bind-conflict fence, and adds explicit
silent-client disconnect and installer non-regular-file coverage.

Test-first evidence included the five-second `Sys.Run` stall (Ada 5010 ms
versus Rust 9 ms; fixed Ada 10 ms), a child-PID change after client disconnect,
and `iked -n` rejecting uid 1000 before the unlink fix versus accepting uid 0
after it. Final gates: **399/399 integration checks**, **4/4 scoped production
ktrace checks**, the **22-suite r1 battery ALL-SUITES-GREEN**, **4518/4518
SPARK obligations with zero unproved**, all 12 host core suites, **128/128
Rust-oracle tests**, and **6/6 sys differential checks**. The saved committed
config was restored; config/token hashes survived an actual cold boot, fresh
daemon/watcher records are present, audit is clean, and **26/26 live control
checks pass after boot**. All three installed binaries match the reviewed
build. Semgrep and changed-path gitleaks are clean; cargo audit is clean across
113 retained test-oracle dependencies. Physical Rust/oracle deletion and the
v2.0 tag remain a separate next milestone.

## 1.6.0 — 2026-12-09

**W5.4 adds authenticated streaming log follow to `omnid_control`.** A valid
`log follow=1` request now keeps its half-closed Unix connection open and emits
an ordinary five-field OMNID/1 response per poll instead of receiving the old
exit-2 refusal. Each frame carries only lines not previously emitted on that
connection; empty frames are idle heartbeats, and the reference client parses
successive netstring frames incrementally rather than waiting for EOF. Local
`omnid log -f` and control follow share `Omnid.Cli.Poll_Log_Follow`, including
JSON/severity options, retry text, and seen-line deduplication.

The listener replaces its serial accept loop with eight persistent workers and
a bounded 64-fd pending queue, so a permanent follow cannot serialize every
other operation and no task is allocated per connection. Writes report failure
and SIGPIPE is contained: client disconnect frees only that stream's worker.
Finite response framing, token authentication, root-peer checks, the minimal
pledge/unveil profile, and all privileged daemon dispatch remain unchanged.
TCP/TLS stay deferred in favor of native SSH.

Test-first evidence on r1 covered the old exit-2 refusal and the serial accept
loop's five-second status starvation before their fixes. The final four-poll
fixture proves byte-exact stdout/stderr and canonical request parity,
JSON/severity propagation, an empty heartbeat, daemon-EOF retry/recovery,
concurrent status, and disconnect survival. Final gates: **4518/4518 SPARK
obligations**, all 12 host core suites, the **22-suite r1 battery
ALL-SUITES-GREEN**, the final control suite green on deployment sources, and
**128/128 Rust-oracle tests**. All three installed binaries match the reviewed
build. The expanded **26/26 live checks pass before and after an actual cold
boot**; control-token and committed-config hashes are preserved, audit remains
clean, TCP/DNS and man lookup pass, and fresh boot JSONL records are present.
Semgrep reports zero findings, changed-path gitleaks is clean, and `cargo audit`
is clean across 113 locked test-oracle dependencies.

## 1.5.0 — 2026-12-09

**W6.1 makes the production installer and installed target Rust-free.**
`install.sh` invokes only GNAT and installs the three Ada entry points; it no
longer runs Cargo, builds the Rust rollback pair, or installs the gNMI
gateway. Upgrades disable and remove `omnidd-rust`, `omnid-rust`,
`omnid-gnmi`, `/etc/rc.d/omnidgnmi`, the legacy gNMI token, and its manpage.
Previous **Ada** defaults remain available as `*.previous`.

The `src/`, `gateway/`, and `Cargo.*` trees are retained temporarily only as
unshipped differential-oracle/test infrastructure so every Rust-predecessor
gate stays repeatable. Their physical deletion is a separate later W6 slice,
not silently bundled into this one. Operational gNMI recipes are retired in
favor of native SSH and `omnid_control`; DESIGN and the gateway regeneration
notes are explicitly archival.

Verification used a Cargo shim that exits 86. The unmodified installer failed
at that shim (RED); the W6.1 installer completed **twice with the same shim
(GREEN, idempotent)**, and the shim never fired. All six legacy artifacts are
absent afterward, all three installed binaries match the Cargo-denied build,
control-token and committed-config hashes are unchanged, and all 24 live
control checks pass. `man omnid_control` resolves cleanly after the gNMI page
retirement. Final regressions: **4518/4518 proofs**, all 12 host core suites,
and the exact-source **22-suite r1 battery ALL-SUITES-GREEN**, plus
**128/128 Rust-oracle tests**. Semgrep reports zero installer findings,
changed-path gitleaks is 14/14 clean, and `cargo audit` is clean across 113
locked test-oracle dependencies.

## 1.4.0 — 2026-12-09

**The proved fixed-text control protocol becomes an installed, authenticated
local service (W5.1–W5.3).** `omnid_control` accepts bounded OMNID/1
netstring requests for every existing CLI operation shape, authenticates with
the proved constant-iteration `Omnid.Auth` compare, and forwards only through
the existing Ada CLI daemon call and renderer. Responses preserve outcome,
operation, exit code, stdout, and stderr; there is no second privileged path.
Version 1 is one half-closed request/response per connection and explicitly
rejects `log follow=1`; native SSH remains the remote path, with TCP/TLS
deferred.

The listener enforces root-owned regular 0600 token files with lstat+fstat,
root peer credentials, a 0600 Unix socket, request-size and timeout bounds,
and `stdio unix rpath` pledge after a minimal unveil. It refuses occupied or
stale paths instead of unlinking them. Its rc script removes the socket after
a confirmed stop and permits automatic stale recovery only during boot;
manual starts preserve bind-conflict evidence.

Production paths are `/var/omnid-control/sock` and
`/var/omnid-control/token`. Their root-owned 0700 parent is deliberately a
sibling of the child-writable `/var/omnid`, preventing `_omnid` from replacing
the listener or renaming its parent to harvest an operator token. The
installer generates the token once, preserves its bytes across upgrades, and
normalizes it after the recursive store chown. The same post-chown block
preserves the v0.14.0 gNMI root/0600 ownership island, and both token creation
paths now reject symlinks and non-regular files before writing.

`build_release_r1.sh` builds all three Ada entry points. `install.sh` installs
and enables `omnid_control`, installs `omnid_control(8)` and refreshes
`mandoc.db`, preserves the previous control binary, and fails if its service
cannot start. The porting
infrastructure also recovers the exact 562-line `txn_oracle.rs` omitted by an
unanchored `bin/` ignore rule, anchors Ada build-output ignores, and makes the
22-suite runner exit nonzero on any failed suite.

Verification: 4518/4518 SPARK obligations, zero unproved; 174/174 control
goldens; 16 CLI fixture differentials; and **24/24 live production checks**
covering status parity, denial/framing attacks, bind conflict, ownership,
token nondisclosure, restart/stop cleanup, boot stale recovery, and planted
regular/symlink paths. Deliberate `_omnid`/0640 damage to both token files was
repaired by reinstallation with their hashes unchanged. All 12 host core
suites and the exact-source **22-suite r1 battery are ALL-SUITES-GREEN**
(including the restored 928-line txn differential), and **128/128 Rust tests**.
An actual r1 cold boot preserved the control, gNMI and committed-config
hashes; all 24 live checks passed again, audit remained clean, fresh
DAEMON_UP/WATCHER_ARMED records were written, and TCP/DNS checks passed.
Semgrep reports zero findings on all changed executable/source files;
changed-path gitleaks is 20/20 clean, and `cargo audit` reports no
vulnerabilities across 113 locked dependencies.

## 1.3.0 — 2026-12-08

**The composed plain-Ada shell becomes the default resident daemon and
operator CLI (W4.6.3).** The release includes all 53 typed privileged
request variants and every response variant, a protected child→parent
RPC channel, the full adapter `Ops_Bundle`, supervisor/parent/sysctl-
setter privilege separation, startup recovery/convergence, watcher and
commit-confirm tasks, and every client operation. The Ada CLI preserves
the Rust operator contract: subcommands, specialized rendering, exit
codes, audit-quiet behavior, stdin-only secrets and `log -f`.

The installer builds the Ada entry points and installs them as
`/usr/local/sbin/omnidd` and `/usr/local/bin/omnid`. The previous defaults
are retained as `*.previous`; freshly built Rust rollback/reference
binaries are installed as `omnidd-rust` and `omnid-rust`. The rc service
name remains `omnid`.

Verification on r1 (OpenBSD 8.0, GNAT 16.1): 68/68 byte-identical RPC
wire lines, live socketpair bootstrap/ping/bundle callback, ten isolated
daemon dispatch checks, and 9 offline + 15 fixture-socket CLI cases with
matching output, exit codes and outgoing request JSON. The complete
21-suite Ada/Rust differential battery is green. Rust: 117 tests.
SPARK: 4350 obligations, 0 unproved. Semgrep and current-source gitleaks
report no findings; cargo audit is clean after updating serde to 1.0.230,
serde_json to 1.0.157 (RUSTSEC-2026-0649/0650/0659) and pin-project-lite
to 0.2.19.

JSON hardening: checked parsing distinguishes valid null from malformed
input; signed i64 values are supported; oversized numbers fail typed
field reads without raising; sliced-input cursors and JSON backslash
escaping are fixed; recursive documents and per-client parse trees are
released. Deliberate availability bound: eight persistent client workers
plus a 64-connection queue reject excess connections rather than growing
an unbounded thread/fd set. `OMNID_SOCKET` is an opt-in differential
fixture override; the production default remains `/var/omnid/sock`.

Live deployment also pinned an OpenBSD-specific observability fix:
GNAT `Create_Path` walks above an unveiled directory and was denied at
`/var`, dropping JSONL event appends under the hardened child. The log
append path now creates only below the first existing ancestor; fresh
`DAEMON_UP` JSONL records are verified after restart and again after the
final cold boot, and the exception warning retains its diagnostic text.

## 1.2.0 — 2026-12-03

**The nine model.rs validators now run inside the proved SPARK core
(W1(b) live wiring complete).** `valid_mac`, `valid_hostname`,
`parse_endpoint`, `valid_md5_password`, `valid_secret_name`,
`valid_secret_path` (the v1.0.2 traversal fence), `valid_wg_iface_name`,
`valid_pf_table_entry` and `valid_pf_net` dispatch to the
GNATprove-proved `Omnid.Valid` (spark-core/, **1287/1287 checks,
0 unproved**, level 3/120) through nine new C-ABI exports with a
tri-state protocol: 1 = proved accept, 0 = proved reject (final —
the shell only renders error text, by the decision-boundary
contract), -1 = outside the proved domain (the retained verbatim
Rust reference runs; the proven path only widens guarantees).

The core is now 8 modules (Net/Model/Valid functional Gold), and the
C-ABI chain test drives the FULL valid corpus (158 cases incl. the 5
L1 divergences) through a Rust main — the exact interop direction of
the daemon — byte-exact against the verbatim Rust oracle. Host
differentials: 73 + 21 + 87 + 35 + 26 + 192 + 158, all green; r1
suite 128/0 with the core active (8 new in-suite differentials:
parity per validator, goldens asserting the L1 endpoint divergences
are real, and an engagement smoke test).

v2.0 semantics SHIPPED LIVE from this release (liberty L1): the
daemon's endpoint grammar is now strict — `1.2.3.4:+5`,
`1.2.3.4:05`, `edge.lan:+53`, `edge.lan:053` and `+1.2.3.4:51820`
peer endpoints are REJECTED at check time (v1.x `u32::from_str`
accepted the first four). Deliberate divergences remain asserted
against goldens, never silent (docs/SPARK-PORT-PLAN.md §1.5).

## 1.1.0 — 2026-12-02

**omnid fully commits to SPARK: the shipped daemon now runs its
GNATprove-proved core.** The `spark-core` feature is DEFAULT-ON —
`redact_secrets` and the rollback-index bounds execute inside the
proved Ada core (spark-core/, 272/272 checks, 0 unproved) linked
through the C ABI. Requires GNAT to build (the installer checks and
explains); escape hatch `--no-default-features` keeps the audited
Rust paths. The v1.x Rust implementations stay in the tree VERBATIM
as fallback and as the live in-process oracle the suite
differentials against. Verified on r1 (OpenBSD 8.0, GNAT 16.1):
suite 120/0 with the core active, 117/0 without; the
Rust→C-ABI→SPARK chain is byte-exact on the target (19+6 probes).

v2.0 semantics carried by the core (liberties recorded in
docs/SPARK-PORT-PLAN.md §1.5 — deliberate divergences from v1.x,
goldens checked in): redaction classifies by parsed key token, so
no-space/tab forms (`private_key=x`) are redacted too; strict
integer grammar in the core's validators. Analysis of record:
docs/SPARK-FEASIBILITY.md; plan of record: docs/SPARK-PORT-PLAN.md.

## 1.0.4 — 2026-11-24

Fifth live pentest pass (r1): creative attacks from the
unprivileged local user. One trust-boundary finding (documented);
the rest verified clean, including a full disk-exhaustion attack
against the commit pipeline.

- **Finding (documented): the syslog mirror is FORGEABLE by any
  local user.** /dev/log is a world-writable socket and syslogd
  performs no sender authentication — live-proven: an unprivileged
  user injected indistinguishable `omnid[pid]:` lines (a fake
  EV=COMMIT_OK for a nonexistent commit, a fake
  EV=REVERT_FAILED_ALL "MANUAL CONSOLE INTERVENTION" critical, and
  a fake supervisor crash-loop line) into /var/log/daemon, the
  world-readable /var/log/messages, and hence any forwarded
  collector stream. No code fix exists for classic /dev/log
  forgery; the documentation now draws the boundary: the syslog
  mirror is ADVISORY, the authoritative stream is the 0600
  daemon-written events.jsonl (readable unforgeably via `omnid log`
  or the token-authenticated gNMI Get /log). The README's remote-3am
  recipe now shows the authenticated collection path alongside raw
  syslog forwarding; omnidd(8) carries the trust-boundary note.
  Also documented: local users can READ the event stream via
  /var/log/messages (world-readable, *.notice routing) — acceptable
  by design since events are deliberately secrets-free.
- **Verified robust under full disk exhaustion:** a probe user
  filled / to 101% (probe denied, root still writing into the
  reserve). The commit pipeline failed CLOSED: `load` refused at the
  candidate write; the commit died at VALIDATE — before any live
  change; lo7 was never created; live==committed held; the daemon
  stayed alive; the ladder ran honestly and emitted the
  AUTO_REVERT_FAILED crit — which WAS recorded, because event
  appends still fit in the last block's slack. Doc note: once that
  slack exhausts the event log can go silent at the worst moment.
- **Verified clean:** no setuid bits, no doas.conf entries, no cron
  jobs referencing omnid; /var/log/daemon is 0640 (probe cannot
  read the direct mirror); gateway running-state probes all fail
  closed (HTTP/1.1 rejected, path traversal and unknown methods
  UNIMPLEMENTED); the child's /tmp usage is confined to test code;
  no env-var-reachable paths in the production binaries beyond the
  root-env-only OMNID_EVENT_LOG.

## 1.0.3 — 2026-11-13

Fourth live pentest pass (r1): a fully unprivileged local user
(omnprobe, no groups) attacking for local privilege escalation.

- **Finding (documented + fail-closed hardening): gateway port
  impersonation → token harvest → root-equivalent control.**
  The default gateway port 57400 is in the unprivileged bind range.
  Live-proven end to end: a probe user bound the port while the
  gateway was down; the real gateway refused to start (fail-closed,
  but the panic's reason was discarded under rc_bg); operator
  automation presenting its bearer token delivered it to the
  attacker's socket, and HPACK-decoding the 230-byte capture
  recovered the exact token. The SSH tunnel is no mitigation — it
  terminates on the same stealable port. Mitigation shipped: the
  bind-conflict path now exits 2 with an explicit
  IMPERSONATING/harvest/rotate-the-token refusal (and logs it via
  syslog), the man page gained a SECURITY section, and both READMEs
  carry the warning: on a multi-user box, any unexpected bind
  failure is a possible token compromise. A unix-socket listener
  for local automation is the structural fix (noted as planned).
- **Verified-clean under the unprivileged vantage (no fix needed):**
  the full permissions walk (every /var/omnid, /etc/omnid and
  managed /etc path denied to the probe user); the control-socket
  DAC gate (EACCES at connect); /var/omnid mode stability across
  daemon restarts (0750 _omnid, no loosening window); the argv
  observation attack against a commit with an embedded wg private
  key (1,677 ps polls from the probe user + 16,719 kdump records:
  zero secret sightings in any ps-visible channel); the
  unauthenticated gateway battery (16 denial cases, no bypass; the
  four non-denials are the known fail-closed decode/limit paths);
  absolute exec paths throughout (no PATH-dependent execs); all
  temp_dir() writes in test-only code paths. Hardening note: the
  OMNID_EVENT_LOG env override in event.rs is root-env-only.
- Tests: +3 integration (T43: bind-conflict refusal names the
  impersonation vector, exit code 2, gateway restarts clean).

## 1.0.2 — 2026-11-13

Third live pentest pass (r1): the "compromised child" threat model —
attacks at the _omnid uid against the daemon's trust in child-writable
state. Three findings fixed, all live-proven; the gateway was not
touched this round.

- **Fixed: history-index traversal → privileged deploy.** The
  child-writable `history/index.json` carried an unchecked
  `entry.file`; `history_blob` joined it to the history dir, so a
  crafted entry read `/etc/omnid/<file>` (child-writable AND
  child-unveiled) and **an operator's `omnid rollback` deployed the
  attacker's TOML through the full privileged pipeline**
  (live-proven with a committed-copy as the payload). Traversal
  beyond the unveil set fails closed (verified against
  /etc/master.passwd). Blob names are now validated as single
  traversal-free tokens at index parse AND at the read site.
- **Fixed: the child-side FIFO wedge class** (the v0.13.3 parent-side
  class, now closed on the child). Plain `open(O_RDONLY)` on a planted
  FIFO blocks forever — live-proven wedges at three sites: the
  managed pf artifact (audit blocked while HOLDING the control-plane
  flock → whole write plane LOCK-HELD), `pending.json` (confirm
  blocked holding the flock; the confirm-timer thread died silently —
  the commit-confirm safety net gone), and a wg secret file (commit
  blocked holding the flock). Planted FIFOs survive restarts, so the
  wedge recurred at every boot. All child-side state reads now go
  through a race-free guarded helper (O_NONBLOCK open + fstat requires
  a regular file): store files (committed/candidate/pending/state,
  history index + blobs), secrets, the event log, artifact
  drift-compare reads, and the watcher's kqueue arm; drift compares
  read planted files as empty → the watcher SELF-HEALS by
  regenerating the artifact. The parent's wlan/resolv/iked artifact
  reads got the same race-free open (the privsep validation ran
  earlier, but the child owns the tree and could swap the file
  in between).
- **Fixed: the expiry ladder now clears a hostile/failed pending.**
  A corrupt/expired pending whose revert failed down the ladder
  (garbage prev_blob → rescue rung) was never cleared: the timer
  re-fired the failing ladder forever — an endless
  rescue-vs-committed tug-of-war with history/event growth
  (live-proven). Both terminal ladder arms (expiry + rollback-pending)
  now clear the pending. A tampered (non-regular) pending also emits
  a rate-limited PENDING_UNREADABLE warn — the safety net being
  disabled is never silent.
- Verified-clean (probed, no fix needed): wrong-typed/corrupt pending
  content handled by clean errors; garbage prev_blob rides the
  verified revert ladder to the rescue rung; beyond-unveil traversal
  denied by pledge/unveil; `omnid load` validates and refuses to
  adopt an invalid candidate (a failed load leaves the old candidate,
  and the CLI is fail-loud about it).

## 1.0.1 — 2026-11-13

Second live pentest pass (r1, OpenBSD 8.0): gateway round 2, daemon
protocol fuzzing, regressions. Two daemon findings fixed, one test
race fixed; the gateway needed no changes (16 auth-bypass attempts
denied, malformed input fail-closed everywhere, connection-flood
resistant, hostile sample_interval values handled by saturating
Instant arithmetic).

- **Fixed: rollback u64 wraparound panic.** `rollback` with
  `n >= 2^63` wrapped `len-1-n as i64` back to a POSITIVE
  out-of-bounds index that passed the `< 0` guard and panicked the
  handler thread (live-proven: rollback n=u64::MAX returned an empty
  response). Bounds are now compared in u64 before any cast.
- **Fixed: with_lock flock leak on panic.** A panic inside any
  with_lock closure never reached `flock(LOCK_UN)`/`close(fd)` — the
  leaked fd held the control-plane flock process-wide, wedging every
  mutating op (commit/rollback/audit/watcher repair) with LOCK-HELD
  until daemon restart, while lockless reads (status/diff/check)
  kept the box looking healthy. Live-proven as a chain with the
  rollback panic. with_lock now uses catch_unwind: the lock is
  released on the unwind path and the client gets an actionable
  error instead of a silently closed connection.
- **Fixed: rollback `n` type discipline.** A present-but-invalid `n`
  (string, negative, float) silently became the None path — "revert
  the pending commit" — instead of failing loud; same class as the
  v0.13.3 confirm_secs fix.
- **Fixed: integration-suite drift-event race** (test-only): the
  pf-drift wait loop matched ANY stale DRIFT_DETECTED from suite
  churn and the unscoped tail-grep raced the 3s watcher (observed
  live: PASS 390 / FAIL 2 with the event verifiably present seconds
  later). The wait now scopes to THIS test's pf drift by counting
  pf-scoped events before/after.
- Tests: +3 unit (rollback bounds across the full u64 range,
  with_lock panic-releases-lock, dispatch rejects wrong-typed n),
  +4 integration (T41: hostile rollbacks → clean predates-history
  errors, write plane alive after).

## 1.0.0 — 2026-11-11

First stable release. No code changes over 0.14.0 — this is the
release pass: man pages (omnid(8), omnidd(8), omnid.conf(5),
omnid-gnmi(8), installed by install.sh), this changelog, DESIGN.md
header refresh, version bump.

The original contract is complete and verified: every adapter of the
original plan, privilege separation, drift enforcement, verified
rollback, event logging, gNMI northbound — and four adversarial
verification tracks plus two pentests, all findings fixed and
replay-verified.

## 0.14.0

Gateway pentest. CRITICAL root-equivalent auth bypass found and
fixed: an unauthenticated probe-user Set changed the committed config
through the v0.13.5 gateway (bypassing the daemon's two-gate socket
auth). Every RPC now requires a token from a root-owned 0600 file
(never argv, constant-time compare, refuse-to-serve on bad token file
state) and the supervisor restores the iked artifact's root ownership
after its recursive chown (ownership-island fix). All attacks now
PERMISSION_DENIED. 112 unit / 392 suite green.

## 0.13.5

gNMI northbound (Track D): omnid-gnmi gateway — separate pledged
crate/process, vendored canonical proto (no protoc on targets),
Get/Set/Subscribe over the omnid-native path tree, Set mapped to
`load` + `commit --confirm` (revert-on-lockout for automation pushes),
secret-redacted reads. 112 unit / 381 suite green.

## 0.13.4

The 3am reach (Track C): syslogd forwarding verified end-to-end
(EV= mirror datagrams observed at a remote collector), `audit
--quiet` cron semantics (silent exit 0 when clean; report + exit 1
on drift), fixed-line display regression restored. 112 unit / 374
suite green.

## 0.13.3

Live pentest against the running daemon — four findings fixed, all
replay-verified: FIFO parent wedge (valid_regfile class fix,
self-healing), lock deadline, confirm-timer validation, WAL file
discipline. 112 unit / 367 suite green.

## 0.13.2

Self security audit (Track B): two-gate socket auth, privsep surface
and argv exposure live-probed (probes kept as permanent tests); three
findings fixed (seed mode, no-op peer gate fallback, anchor
writability invariant). 111 unit / 356 suite green.

## 0.13.1

Cold-start verification (Track A): clean-boot convergence gap fixed
(startup converge sweep + 30s live sweep), state-hash resolver lie
fixed (artifact-only hashing + `omnid debug-hash`), resolvd war fixed
(validate gate). Two power cycles verified live. 111 unit / 337 suite
green.

## 0.13.0

Event logging — the 3am contract: stable tokens, one-line human
messages, next-action hints, dual sink (structured JSONL + syslog
EV= mirror), secrets never logged (suite-asserted), no heartbeats.
`omnid log [N] [-f] [-j] [-w|-e|-c]`.

## 0.12.0

iked adapter — IKEv2 policy management, the last daemon of the
original adapter contract: typed traffic selectors with raw extras,
PSKs from the secret store, parent-owned artifact (check_secrecy
contract), `iked -n` gate, `ikectl reload` (established SAs survive).
316/316 suite green on r1.

## 0.11.1

bgpd completion: IPv6 neighbors, md5 password form (exactly one of
key/password file), md5 rotation auto-resets the affected sessions
via bgpctl (veil-verified live), route-reflector cluster ID, raw
neighbor extras. Every bgpd.conf(5) construct expressible. Suite 293
/ unit 104 green.

## 0.11.0

bgpd raw policy surface: `[bgpd.policy]` defines + filter rules,
`bgpd -n` gated, merged after generated defaults (last-match-wins),
md5sig banned from raw lines, owned clauses stay typed. Contract:
syntax + loads + rollback guaranteed; policy intent is the
operator's (vendor parity). Suite 275 / unit 100 green.

## 0.10.2

Second man-page/usage sweep of base daemons: rename-dir fsync
durability, WAL fail-closed for primary deploys, independent kqueue
watch arming, ifconfig point-to-point parser fix, resolver
double-write removal, RFC7748 ×1000 test. Route `-net` fall-through
disproven in kernel source and documented. 97 unit / 257 suite
green.

## 0.10.1

Man-page audit fixes: bgpd default-deny filter emitted by the
generator, unbound RFC5011 anchor ownership.

## 0.10.0

bgpd adapter: BGP in the transactional control plane — typed
neighbors (md5 from the secret store, hex key form), originated
networks, `bgpd -n` gate, SIGHUP reload (sessions survive),
chown-to-root artifact pattern.

## 0.9.1

Security review findings fixed (M-1, L-1/L-2, I-1..I-4; I-5..I-7
documented): includes 0750 modes on /var/omnid trees (no filename
disclosure), secret size cap with loud overflow error.

## 0.9.0

Managed secret store: `omnid secret set/ls/rm`, 0600 files under
/var/omnid/secrets, referenced as private_key_file /
preshared_key_file / wpakey_file — key material never enters the
config blob or transaction history. The last audit residual closed.

## 0.8.0

WireGuard hostname endpoints (resolved at apply, address-family
checked), dhcpd shared networks, unbound DNSSEC (RFC5011 anchor,
seeded by install.sh with correct _unbound ownership) and
DNS-over-TLS with per-forwarder TLS names (bare-IP forwarders
rejected — no silent MITM downgrade).

## 0.7.3

Wireless changes apply immediately on live radios — netstart's
per-line action executed directly from the hostname.if artifact (no
shell, tokens re-validated).

## 0.7.2

Wireless applied at boot via the managed /etc/hostname.<if> artifact
(the wpakey never crosses a runtime RPC surface or resting argv —
closes the audit H1 residual).

## 0.7.1

Security-audit hardening: H2/M4/M5/M6/M7/M8/M9/M10 — includes the
pre-fork 077 umask (no 0666 window on the socket), bounded socket
timeouts and capped response reads, SIGPIPE hygiene.

## 0.7.0

WireGuard via wg(8): secrets travel in files, never argv (ps(1)
exposes argv to every local user on OpenBSD). WireGuard key material
is verified against the kernel's reported public key (RFC 7748,
dependency-free derivation).

## 0.6.1

Arbitrary sysctl entries via setter-exec of sysctl(8) — any knob
sysctl can resolve, applied live and at boot via the managed
artifact.

## 0.6.0

One-file router: sysctls, WAN DHCP (dhcpleased), wireless, box
resolver (resolv.conf + dhcpleased.conf managed in place).

## 0.5.0

unbound DNS forwarder adapter: listen ACLs, upstream forwarders,
static LAN records (authoritative local-zone), service control,
restart-only-on-change semantics.

## 0.4.1

Interface routes, /32 host routes, dhcpd host reservations.

## 0.4.0

WireGuard and DHCP server adapters — the Tier-1 daily-driver edge
surface.

## 0.3.0

OpenSSH-style privilege separation: three-process tree (root
supervisor, pledged _omnid child owning the state, privileged
setter for what the pledge forbids).

## 0.2.0

Multi-adapter transactions, continuous drift watcher, interface and
static route adapters.

## 0.1

Transactional unified control plane for OpenBSD: the pf adapter —
candidate/commit/rollback, WAL, marker-table verification, works-or-
reverts with the verified revert ladder.
