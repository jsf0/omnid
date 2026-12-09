# omnid → SPARK/Ada Port — Plan of Record

## PICKUP — start here in a new session (update this block first)

**W6.2 V2.0 COMPLETE LIVE (2026-12-09):** all Rust and Cargo sources are
removed: the legacy `src/` and `gateway/` trees, root and test Cargo files,
`ada/tests/sys_oracle`, every `*_ref.rs`, and the migration-only
`Omnid.Capi`/`libsparkcore.gpr` foreign-main bridge. Tag `v1.6.1` at `55e9544`
preserves the final Rust-backed checkpoint. In v2.0, `tools/golden_oracle.py`
replays byte-preserving checked-in reference results with hard failure on a
miss; deterministic corpus controls replace Python/shell/OS randomness.
Watcher lifecycle logs and the two-connection CLI fixture have dedicated
replay paths. No oracle was replaced by self-comparison and no suite was
dropped except the explicitly migration-only C-ABI gate.

Verification before deletion: every converted suite matched its live Rust
reference and then its golden replay. Verification after deletion: **11 host
suites**, **22 r1 suites ALL-SUITES-GREEN**, and **399/399 integration checks**
with zero Rust/Cargo source files and both tools denied. The installer
completed twice with Cargo denied, preserving config/token hashes and clean
convergence. Final proof is **4518/4518 with 0 unproved**; scoped production
ktrace is **4/4**; Semgrep, Ruff, shell syntax, gitleaks, and `git diff --check`
are clean. Two actual cold boots produced fresh daemon/watcher records at
`2026-12-09T18:17:20Z` and `2026-12-09T18:20:17Z`; each preserved hashes,
converged cleanly, passed DNS/TCP/man checks, and passed **26/26 live control
checks**. W6.2 is CLOSED and tagged `v2.0.0`; TCP/TLS remains deferred.

**W7.1 ALL-ADA VALIDATION COMPLETE LIVE (2026-12-09):** v1.6.1 fixes three
runtime port bugs found by the final integration program and hardens installer
seed paths. `Sys.Run` now closes the original stdout/stderr pipe descriptors
after `dup2`, so a redirected daemonizing child cannot hold `Drain` open and
stall the control-plane lock. The daemon contains SIGPIPE, so a client that
disconnects before an error response cannot kill the unprivileged child.
`Iked_Validate_Write` unlinks a wrong-owner/non-regular validate file before
recreating it, matching the Rust parent and `iked`'s root-ownership rule.
Installer seed paths unlink planted FIFOs/symlinks before redirection and fail
closed on directories. Retired gNMI integration assertions are replaced by the
installed authenticated `omnid_control` suite and Unix bind-conflict fence;
physical Rust/oracle deletion and the v2.0 tag remain a separate next slice.

Verification: **399/399 integration checks**, including unprivileged,
compromised-child, interface, installer, and 26-check control coverage;
**4/4 scoped production ktrace checks** (positive `PLDG execve` control plus
zero-violation parent/daemon/control runs); **22-suite r1 battery
ALL-SUITES-GREEN**; **4518/4518 proofs with 0 unproved**; all 12 host core
suites; **128/128 Rust-oracle tests** on r1; and **6/6 sys differential
checks**. The original committed config was restored and its hash and the
control-token hash survived an actual cold boot. Fresh `daemon up` and watcher
records appeared at `2026-12-09T17:41:12Z`; audit is clean, DNS/TCP/man checks
pass, and **26/26 live control checks pass after boot**. All three installed
binaries match the reviewed build. Semgrep 0, changed-path gitleaks clean,
cargo audit clean across 113 test-oracle dependencies. W7.1 is CLOSED.

**W5.4 STREAMING LOG FOLLOW COMPLETE (2026-12-09):** v1.6.0 adds
authenticated `log follow=1` streaming to `omnid_control`. A half-closed
request now yields repeated ordinary OMNID/1 response frames with shared
`Omnid.Cli.Poll_Log_Follow` filtering/deduplication, empty idle heartbeats,
exact retry text and recovery. The reference client parses frames
incrementally. Eight persistent workers plus a bounded 64-fd queue prevent
follow from serializing other operations; SIGPIPE/write failure releases only
the disconnected stream's worker. Finite auth/dispatch and TCP/TLS deferral
are unchanged.

Verification: the old server and serial-accept design were both RED before
their respective fixes. The final r1 tracer proves four-poll stdout/stderr
and request parity, JSON/severity propagation, an empty frame, one-poll daemon
EOF retry/recovery, concurrent status, and disconnect survival. Final gates:
**4518/4518 proofs**, all 12 host core suites, the **22-suite r1 battery
ALL-SUITES-GREEN**, the final full control suite green on deployment sources,
and **128/128 Rust-oracle tests**. All three installed binaries match the reviewed
build; **26/26 live checks pass before AND after an actual cold boot**. Token
and committed-config hashes are unchanged, audit is clean, TCP/DNS and man
lookup pass, and fresh boot JSONL is present. Semgrep 0, changed-path
gitleaks clean, cargo audit clean across 113 test dependencies. Streaming
follow is CLOSED; physical Rust-oracle source deletion remains a separate
unclaimed W6 slice and TCP/TLS remain deferred.

**W5.2 UNIX CONTROL LISTENER COMPLETE (2026-12-09):**
`Omnid.Controlsrv` + `omnid_control.adb` implement the authenticated
fixed-text control transport; `Omnid.Cli` now exposes its existing daemon
call and operator renderer, so forwarding and output/exit behavior share
one implementation. The listener loads a root-owned regular 0600 token
via lstat+fstat, refuses stale sockets instead of unlinking them, enforces
0600 and root-peer gates, caps requests at 4,198,400 bytes, and serves one
half-closed request/response with 30-second timeouts. After bind it
unveils only the daemon socket `rw`, token file `r`, and `/dev/log` `rw`,
locks the veil, and pledges `stdio unix rpath`; the full suite passes in
that profile. Responses carry outcome, operation, exit code, stdout, and
stderr in the same netstring framing. `Omnid.Control.Field/Field_Bytes`
provide byte-identical extraction through the proved scanner.
Differentials: **16 CLI cases** (stdout, stderr, exit, canonical outgoing
JSON) plus wrong-token, token mode/owner/symlink/missing, bind conflict,
malformed/oversized frame, UTF-8, secret-size, follow, and token-leak
attacks. Control goldens: **174/174 on host and r1**. Full anchored gate:
**4518 obligations, 0 unproved** (31 flow + 4487 provers; 177
subprograms / 10 units). All 12 spark-core suites and the exact-source
**22-suite r1 battery are ALL-SUITES-GREEN**. Semgrep 0 and every changed
file is gitleaks-clean. No installer or live deployment is included.
NEXT: **W5.3** — installer/service integration and live control-interface
pentest/deployment, preserving root token ownership after any recursive
chown. Streaming follow remains a separate design, not implied by W5.2.

**W5.3 INSTALLER + LIVE CONTROL SERVICE COMPLETE (2026-12-09):** v1.4.0
builds and installs all three Ada entry points; `omnid_control` is enabled by
`install.sh`, with one previous binary generation retained. Production paths
are `/var/omnid-control/sock` and `/var/omnid-control/token` inside a
root-owned 0700 **sibling** of `/var/omnid`, closing socket replacement and
parent-directory rename/token-harvest by the child-writable `_omnid` account.
The installer preserves token bytes, restores control and legacy gNMI tokens
to root/0600 after the recursive store chown, rejects symlink/non-regular
paths before writing, and refreshes `mandoc.db`. The rc script cleans only on
a confirmed stop via a TOP-LEVEL action variable (function `$1` and the
`rc_stop` subshell were both wrong); boot-only `INRC=1` recovery handles stale
sockets while manual failed starts preserve bind evidence.

Verification: **4518/4518 proofs**, all 12 host core suites, exact-source
**22-suite r1 battery ALL-SUITES-GREEN**, and **128/128 Rust tests**. The
missing 562-line `txn_oracle.rs` was recovered byte-exact from r1 (its
unanchored `bin/` ignore is fixed) and passes 928 differential lines;
`runall.sh` now exits nonzero on failure. **24/24 live checks pass both before
and after cold boot**: auth/framing/bind/planted-path attacks, status parity,
ownership, token nondisclosure, restart/stop/stale recovery. Deliberate
`_omnid`+0640 damage to both token files was repaired with hashes unchanged.
Cold boot preserved control, gNMI and committed-config hashes; root modes,
audit-clean convergence, fresh DAEMON_UP/WATCHER_ARMED JSONL, TCP 443 and DNS
all verified. Semgrep 0; changed-path gitleaks 20/20 clean; cargo audit clean
across 113 dependencies. Streaming follow remains a separate, unstarted
design; TCP/TLS stay deferred under YAGNI.

**W6.1 RUST-FREE PRODUCTION INSTALLER COMPLETE (2026-12-09):** v1.5.0
makes `install.sh` GNAT-only and the installed target all-Ada. The installer
never invokes Cargo and no longer builds Rust rollback binaries or gNMI;
upgrades remove `omnidd-rust`, `omnid-rust`, `omnid-gnmi`, its rc script,
token, and manpage while preserving previous Ada defaults. `src/`,
`gateway/`, and `Cargo.*` remain temporarily ONLY as unshipped differential
oracles/tests; physical source deletion is a separate, unclaimed W6 slice.

Acceptance was RED→GREEN: the old installer hit a Cargo-denial shim and exited
86; two W6.1 installs completed with the same shim (idempotent), which never
fired. All six legacy artifacts are absent, all three installed binaries match
the Cargo-denied build, control-token and committed-config hashes are
unchanged, and **24/24 live checks pass**. Final gates: **4518/4518 proofs**,
all 12 host core suites, exact-source **22-suite r1 battery ALL-SUITES-GREEN**,
and **128/128 Rust-oracle tests**. No gNMI process or enabled service remains;
audit is clean. Semgrep 0, changed-path gitleaks 14/14, cargo audit clean
across 113 test dependencies. Operator docs retire gNMI in favor of native
SSH + `omnid_control`; streaming follow remains separate and unstarted.

**W5.1 CONTROL REQUEST CORE COMPLETE (2026-12-08):** open question 2
is DECIDED in favor of bounded fixed-text netstring framing, not JSON.
`Omnid.Control` parses and authenticates every existing CLI operation
shape: raw TOML/secret payloads, optional/canonical `u64` scalars,
commit comments, audit flags, and log severity/filter options. Frames
are `OMNID/1` + length-prefixed raw fields + `END`, capped at 4,198,400
bytes; presented tokens are 16..256 bytes and use the PROVED
`Omnid.Auth` compare, with authentication before scalar validation.
The module is anchored in `omnid_core` and proved Silver: bounded total
parsing, exported span contracts, and `Accepted => known operation`.
Differential/conformance: **171/171 specification goldens on BOTH the
host and r1/GNAT 16.1**, including every verb, malformed framing,
authentication boundaries, 4096/4097-byte secrets, `u64` limits, and
128 deterministic arbitrary-byte inputs. This is a NEW protocol, so no
verbatim Rust predecessor exists; `docs/CONTROL-PROTOCOL.md` records
that evidence boundary honestly. Full anchored gate: **4484 obligations,
0 unproved** (30 flow + 4454 provers; 175 subprograms / 10 units). All
12 spark-core suites including C-ABI are green; the pre-change r1
21-suite battery is also ALL-SUITES-GREEN. Semgrep reports 0 and every
changed file is gitleaks-clean. No daemon, installer, or live router
configuration was touched. NEXT: **W5.2** — the Unix-socket
listener/forwarder, token-file stat gate, response framing, and the
required behavioral differential against the current CLI-over-UDS path;
TCP/TLS remain deferred under YAGNI.

**W4.6.3 DAEMON + CLI MAINS LANDED (2026-12-08):** the composed
plain-Ada shell is complete. `Omnid.Proto` + `Omnid.Rpc` carry all 53
privileged request variants and every response variant byte-exactly;
`Omnid.Privops` supplies the protected child->parent channel and the
complete Registry.Ops_Bundle (NO DirectOps); `Omnid.Daemon` wires the
supervisor, pledged parent, separately revalidating sysctl-setter,
hardened child, startup converge, watcher, confirm timer, and bounded
client workers; `Omnid.Cli` ports every operator subcommand and renderer.
Differentials: RPC 68/68 + live socketpair bootstrap/ping/bundle sysctl;
daemon 10 isolated dispatch checks; CLI 9 offline + 15 fixture cases
(output, exit codes, and outgoing request JSON all identical). The FULL
21-SUITE BATTERY IS GREEN; Rust 117/117; SPARK gate 4350 obligations,
0 unproved. Semgrep 0, current-source gitleaks 0, cargo audit clean
(serde 1.0.230 / serde_json 1.0.157 / pin-project-lite 0.2.19).
`install.sh` now builds and installs the Ada defaults, retaining Rust
`*-rust` and prior `*.previous` rollback artifacts. NEXT: live install
on r1, engagement/status checks, then cold-boot convergence.

**LIVE DEPLOY UPDATE (2026-12-08):** v1.3.0 installed successfully;
the running daemon hashes equal `ada/bin/omnidd-ada` and the CLI hashes
equal `ada/bin/omnid-ada`. The four-process tree is healthy, candidate
is clean, live == committed. Live engagement: raw private key count 0,
`<redacted>` present; `1.2.3.4:+5` rejected; candidate restored. First
cold boot converged too. It exposed a real observability-only bug:
GNAT `Create_Path` walked above `/var/omnid` and failed under unveil, so
JSONL appends were dropped while syslog/status still worked. FIXED:
`Append_Rotated` now creates only below the first existing ancestor;
event differential green and a fresh DAEMON_UP JSONL record verified.
The final 21-suite battery is ALL-SUITES-GREEN. Second cold boot on the
fixed binary is COMPLETE: `omnid(ok)`, four processes, live == committed,
fresh `DAEMON_UP` JSONL at 2026-12-09T00:00:07Z, no new append failure.
W4.6.3 IS COMPLETE LIVE ON r1 (commits 06350c3 + d4be8f0).

**W4.7b TOML PARSE LANDED (2026-12-06): THE TOML FRONT END IS
COMPLETE (both directions).**  `Omnid.Toml.Parse` — text ->
Cfg.Config_T with BYTE-PARITY errors, the W4.7b half of the
decided front end.  Differential LIVE on r1: run_toml.sh now
drives BOTH corpora: (1) the 34 record-built render cases
(W4.7a), (2) the NEW file-driven parse corpus
`ada/tests/toml_corpus.txt` — 175 cases covering the accept
language (dates/times, hex/oct/bin, floats incl. inf/nan,
multiline strings, inline tables, arrays-of-tables, dotted keys,
unknown-key dropping, serde defaults) and every pinned error
class: the toml_edit formatter shape ("TOML parse error at line
L, column C" + gutter + snippet + caret-span + message lines),
duplicate keys per context ("in document root" / "in table
`a.b.c`" — raw path, unquoted), wrong-type-on-known-field with
serde's exact wording ("invalid type: integer `5`, expected a
boolean / a sequence / a map / struct Management / u16",
"invalid value: integer `70000`, expected u16", the
date→"invalid type: map" quirk, Rust Debug string rendering
incl. \" and \\ escapes), i64 overflow ("number too large to
fit in target type", single caret), escape errors (caret at
backslash+2), missing REQUIRED fields (caret spans the whole
construct: header for [x]/[[x]], {} for inline; first missing
in declaration order; checked per-struct at its document
position — document-order error precedence throughout),
struct-from-SEQ positional deserialization (policy = ["a","b"]
works; policy = [5] -> element type error), header/dotted-key
conflicts ("invalid table header\nduplicate key...", "dotted
key `a.b` attempted to extend non-table type (integer)"),
the empty-message EOF class ("x =" -> blank message line, and
the error Display ALWAYS ends with a trailing LF), the
EOF-past-trailing-LF line-attribution quirk, plus render rules
W4.7a had missed: empty struct-maps emit BARE headers
([dhcpd.subnets], [dhcpd.hosts]) and an empty Vec<struct> is an
INLINE scalar in FIELD ORDER (neighbors = [] between
fib_update and networks).  PROBE-PINNED GNAT GOTCHAS (see skill
items 67-70 + the new W4.7b items): GNAT Image(-1) has NO
leading space (slicing (2..Last) eats the minus — Lli_Image
helper); Positive excludes 0 (Positive(Length) explodes on
empty containers — use Natural); Ada `or` is NOT defined for
signed integers (UTF-8 byte assembly uses `+`); three
indefinite-vector instances in one scope need FULL
qualification.  W4.7a render-gap FIX: Cfg.Dhcpd lease fields
widened U32 -> U64 (model.rs Option<u64>; toml caps at the i64
max, verified: 9223372036854775807 parses, u64-max rejects at
parse) — dhcpd.adb renders via a new U64_Image.  Corpus
liberties documented in the corpus header.  Differential on
r1: PASS 3033 lines (34 render + 175 parse cases);
ALL SEVENTEEN suites green at HEAD (dhcpd re-verified green
across the widening).  NEXT: **txn.rs (W4.6.2)** — now fully
unblocked: parse_cfg + rescue_blob + normalized() all have
proved-parity Ada halves; then the two daemon mains, then the
live-deploy verification.

**W4.7a TOML front-end DECISION + RENDER LANDED (2026-12-06):** the
open question 1 DECISION is recorded below (§8): option (a) — a
hand-written, differential-pinned TOML front end in plain Ada,
unproven, trust boundary at the already-proved semantic layer.
First half landed: **the render direction** — `ada/src/omnid-toml.
ad[sb]`, `Render/Normalize (Cfg.Config_T)`, reproducing toml
0.8.23's `to_string_pretty` BYTE FOR BYTE over Cfg.Config_T.
Differential LIVE on r1: `ada/tests/run_toml.sh` → PASS 1022
lines (34 corpus cases: rescue/empty/maximal/nosections/
singletons, 24 quoting-tree strings, 7 quoted-key tables, the
escapes batch; all 16 OTHER suites green at HEAD).  The corpus is
RECORD-built on both sides (oracle mode "toml" in sys_oracle/
src/toml_mode.rs, harness ada/w4_toml_test.adb) — no parsing
involved.  Probe-pinned format rules are documented in the
omnid-toml.adb header (string-quoting decision tree incl. the
leading-LF multiline form, tab-raw-in-literal/tab-escaped-in-basic,
''' for triple-dq+apostrophe content, empty-Vec-of-structs as
`peers = []` vs empty-maps as bare table headers, 4-space multiline
arrays with trailing commas, struct-declaration order, Options
omitted via *_Present flags, blank line between blocks never
trailing).  DEVELOPMENT SHORTCUT (reusable): the TOML differential
is PURE TEXT — developed on the host GNAT 13 against a Linux probe
crate mounting the verbatim model.rs (stubs for sys::read_regfile/
privsep validators), then confirmed on r1; sys_oracle itself does
NOT build on Linux (watcher.rs kqueue).  KNOWN GAPS for W4.7b (the
parse direction, next): (1) Cfg.Dhcpd lease fields are U32 but
model.rs has u64 — widen or record the limit when parse lands;
(2) Cfg.Empty_Config does NOT seed the serde management defaults
(ports=[22], nets=[0.0.0.0/0, ::/0]) that model.rs Config::empty()
carries — the toml harness seeds them locally (Empty_Defaults);
when parse lands, the DEFAULT layer belongs there; (3) the u64
lease/float/datetime error texts and the full TOML 1.0 value
grammar recognizer (dates, hex, multiline, mixed arrays) are
probe-pinned in scratch but NOT yet implemented — the parse
corpus + error-format parity is the W4.7b work.  NEXT: **W4.7b
Omnid.Toml.Parse** (text → Cfg with byte-parity error texts),
then txn.rs (W4.6.2), then the two daemon mains, then the
live-deploy verification.

**W4.6.1 event + diff LANDED (2026-12-06):** first slice of the
W4.6 wiring.  src/diff.rs -> ada/src/omnid-diff.ad[sb] (the LCS
unified diff, deletion-first tie-break `dp[i+1][j] >= dp[i][j+1]`
ported exactly; RECORDED DIVERGENCE: fixed (Max_Lines+1)^2 DP
table, Max_Lines = 256 — inputs over 256 lines rejected vs the
unbounded Rust).  src/event.rs (338 LOC) -> ada/src/omnid-event.
ad[sb]: Sev (as_str/syslog_level/from_name total + the From_Name_Ok
Option probe), emit (sorted-key JSONL data,ev,msg,sev,ts via
append_rotated, then the "EV=<token> <msg> [k=v ...]" syslog
mirror with compact_data; unwritable log never fails the commit —
complain once per process), append_rotated (mkdir parent, the
.(keep-1)->.keep shift then base->.1 at 1 MiB keep 5), compact_data
(k=v; strings raw, others by JSON literal; empty/null dropped;
spaces quoted), tail (last N newest last, min-sev filter,
raw/rendered, absent/non-regular reads EMPTY — v1.0.2), rfc3339
(Hinnant civil_from_days).  The log path via OMNID_EVENT_LOG at
elaboration + Set_Log_Path for the harness; ts masked IN-MODE
(identical both sides).  Differential on r1: PASS parity [event]
(39 lines — rfc KATs, sev matrix, six emit variants, the syslog
mirror grep of /var/log/messages, the rotation shift with sizes
+first-lines, the six-case tail matrix, seven diff cases), stable
across reruns; ALL SIXTEEN suites green at HEAD.  HARNESS PITFALL
(general Ada, now a skill lesson): a cursor initialized from a
FUNCTION-RESULT temporary (`C : Cursor := First (F (X))`) iterates
a container finalized before the body runs — empty on GNAT 16;
hoist `Sv : constant V := F (X);` first.  NEXT: the **TOML front
end decision** (row 7 / open questions below) unblocks txn.rs,
then the two daemon mains, then the live-deploy verification.

**W4.5.10 LANDED COMPLETE (2026-12-06, HEAD):** the W4 SHELL IS
DONE — all ten adapters + the registry.  W4.5.10b: src/adapters/
mod.rs (255 LOC, the composition) -> ada/src/omnid-registry.ad[sb]
— Apply (the dependency order: sysctl, iface, wg, route, pf,
dhcpd, unbound, bgpd, iked, resolver), Prune_Txn_Archives,
Validate (all-or-nothing, pf txn id "validate00"), Verify,
Universe (union+sort), Hash_Universe_Preimage / Combined_Hash
(the PROVED Sha256_Hex), Drift_Report (serde SORTED keys: bgpd,
dhcpd, IKED, interfaces, ... — "iked" < "interfaces").  The seams
thread through an Ops_Bundle record of ~50 anonymous-access
fields.  Differential on r1: PASS 31/31 (the dependency-order
proof, the pf-mid-sequence short-circuit, the empty-config
verify, the full preimage, the combined JSON, the audit-M10
prune with decoys), stable across reruns; ALL FOURTEEN prior
suites green at HEAD.  NEXT: **W4.6 wiring** — the Ada main
(privsep/store/watcher/txn/event glue, the PrivOps
implementations behind the Ops_Bundle), then the live-deploy
verification of the composed shell on r1.

**W4.5.9 iface LANDED (2026-12-04, HEAD):** all NINE adapters are
now ported.  src/adapters/iface.rs (858 LOC) -> ada/src/
omnid-iface.ad[sb]; differential vs the verbatim Rust live on r1:
PASS 129/129, byte-identical, stable across reruns; ALL 12 prior
suites green at HEAD (sys 4, privsep 2+4div, store 1, watcher 4,
sysctl 22, resolver 29, route 34, unbound 41, dhcpd 34, iked 67,
bgpd 73, wg 82).  NEXT: W4.5.10 registry + pf (the last shell
halves), then the W4.6 wiring.

1. **v1.1.0 IS DEPLOYED LIVE ON r1 (2026-12-02) — fully committed.**
   The `spark-core` feature is DEFAULT-ON: the RUNNING daemon executes
   redact_secrets + the rollback bounds inside the GNATprove-proved
   core via the C ABI (live-verified: diff shows `<redacted>`, raw
   key 0 occurrences; suite 120/0 with core / 117/0 without; the
   C-ABI chain byte-exact on the target). Cold-boot converged ×2
   (install reboot + Joseph's VM resize). r1 is now 8 vCPU / 32 GB
   (from 2/2GB) — the ~20h GNAT rebuild tax drops to ~hours.
   NEXT ACTIONS, in order:
   (a) W1 model-types port — **address-leaf slice DONE (Omnid.Model,
       liberty L2 landed: round trip Parse(Image(V))=V, collapse,
       idempotence, all proved; Net upgraded to functional Gold
       layout contracts).  ENDPOINT/MAC LEAF TYPES DONE: typed
       Mac (Parse_Mac/Image_Mac/Normalize_Mac) + Endpoint
       (Parse_Endpoint/Image_Port/Image_Endpoint/Normalize_Endpoint)
       with round trip, collapse and idempotence all proved at
       level 3/120 (2704 checks, 0 unproved) — the endpoint text
       equality is derived per-position via expression-function
       char formulas (Image_Ipv4_Char/Image_Port_Char mirroring
       the image aggregates) + small-context component-based
       transfer lemmas (Lemma_Port_Tail_Facts/Hostname/Not_Ip4);
       Endpoint_Result is the FLAT Key_Result shape (GNAT 13.2
       miscompiles returns of records with discriminant-constrained
       components).  268/268 model differential incl. fixed points
       + L1 divergences.  WG PEER FIELD SEMANTICS DONE (per-peer
       TOML semantics): Valid_Wg_Key (the 44-char/one-pad/b64
       accept language, exactly crypto.rs valid_wg_key),
       Valid_Peer_Desc, Peer_Ok (psk exactly-one-of, endpoint
       grammar, keepalive 1-3600) vs the verbatim peer_ref oracle;
       323/323; gate 2717 checks, 0 unproved; the Max_Peer_Aps=32
       bound is a recorded divergence asserted in the corpus.
       SECTION-LEVEL COMPOSITE DONE: Wg_Section_Ok /
       No_Dup_Peer_Keys — the wgN name grammar, the
       [interfaces.<name>] presence (a shell-supplied lookup, like
       the X25519-derived own public key — the core owns the
       decision over them), private_key/private_key_file
       exactly-one-of, self-peer, listen_port 1-65535,
       duplicate-free peer keys; Max_Section_Peers = 128 bound
       (recorded divergence, asserted).  peer_ref oracle now
       carries the daemon's real X25519 (verified against the
       RFC 7748 vector); 365/365; gate 2726 checks, 0 unproved.
       The [wireguard.*] TOML semantics are now CLOSED END TO
       END in the proved core.  DHCPD HOST RESERVATIONS DONE
       ([dhcpd.hosts]): Valid_Host_Name (non-empty, <= 64,
       alnum + - _ .; a leading '-' is FINE here), Host_Ok (MAC
       via the proved Parse_Mac, address via Parse_Ipv4, inside
       some subnet via the proved Ip_In_Prefix), and the section
       aggregation No_Dup_Host_Macs (values, i.e. mixed-case
       spellings are duplicates) + No_Dup_Host_Addrs; Max_Hosts
       = 128 / Max_Subnets = 16 bounds (recorded divergences,
       asserted with boundary-adjacent goldens); 411/411; gate
       2749 checks, 0 unproved; host_ref oracle (verbatim
       valid_mac/parse_ipv4/parse_addr_prefix/ip_in_prefix).
       NEXT: the state-hash/SHA-256 port, or W4 shell
       port (sys.rs) — the [dhcpd] header slice is DONE
       (see below; the state-hash lane is now ALSO DONE —
       see the SHA-256 block above).
       **LANE CLAIMED (2026-12-03, session 2): the state-hash/
       SHA-256 port** — Omnid.Sha256 (proved SHA-256: padding
       + hex-render Gold, FIPS K/differential conformance;
       Filter_Rules for the omnid_m_ marker lines of
       pf.rs state_hash @ 93-105) + sha256_ref oracle
       (verbatim filter chain + system sha256sum) + sha256/
       statehash CLI modes + run_sha256.sh.  The sys.rs W4
       lane remains free.
       **DONE (same session): the state-hash/SHA-256 port
       landed — Omnid.Sha256, the NINTH module.  SHA-256
       (FIPS K/IV, padding, 64-round compression, hex
       render) + Filter_Into (the pf.rs state_hash filter:
       omnid_m_ lines dropped, Rust .lines() semantics
       mirrored exactly — a final LF-less line GAINS one, so
       Out_Len <= Raw'Length + 1 is the proved bound; one
       trailing CR of a CRLF terminator is stripped; the
       corpus caught BOTH the CRLF semantics AND an 8-vs-9
       marker-length off-by-one whose crash-at-match
       signature masqueraded as a GNAT miscompile for a
       multi-hour detour).  GOLD: the FIPS padding shape
       and the 64-char render are machine-checked Posts;
       all hash arithmetic is modular (zero overflow VCs by
       construction); the filter's length bound proved via
       a Pending-accounting invariant.  SCOPE (documented
       in spec + README): FIPS round conformance and
       marker-freedom are carried by the DIFFERENTIAL —
       a Merkle-Damgård-fold Gold is unusable (pitfall 21)
       and the per-window no-marker existential resisted
       three restructurings (future Gold).  Max_Hash_Input
       = 1 MiB recorded bound.  Gate: 3189 checks, 3165
       proved, 0 unproved at level 3/120 (the whole unit
       at zero after 4 fix rounds; the copy-bridge was a
       load-flake that a slice-assignment rewrite removed).
       NEW sha256/statehash differential 222/222: NIST KAT
       goldens checked THREE ways (SPARK = golden =
       sha256sum), byte-length sweep 0..135, NUL/high-byte
       transparency, the CRLF edge set, marker near-miss
       and split-across-lines, transaction-independence
       (marker ruleset ≡ stripped control), 1000-line
       ruleset, 1 MiB just-at/just-over divergences.  All
       regressions green.  Pitfalls 52-54 recorded in the
       skill (invariant-less while-loops are black holes;
       out-param init for flow; check YOUR constants before
       blaming the compiler).**
       NEXT: the W4 shell port (sys.rs) — the state-hash
       lane is DONE.  (Also queued: the [unbound]/[bgpd]
       composites, the Capi/live wiring of the composites +
       sha256 when an operator consumer exists.)
       **DONE (session 3, commit 24e4286): the [unbound]
       composite landed — Valid_Fqdn (static-A grammar,
       UPPERCASE legal, 2-labels == contains-a-dot),
       Valid_Forwarder ("ip"/"ip#tls-name" — the WHOLE split
       inside the core via the skolem-free for-all-# spelling
       (every '#' a valid split point == split_once
       semantics) + Valid_Hostname's S'First >= 1 Pre
       admitting the P+1-based tls slice; the v0.8.0
       tls_upstream silent-MITM-downgrade fence), Unbound_Ok
       (enabled gate on forwarders, the 'lo' special case,
       strict access prefixes; record dups unrepresentable
       upstream).  Recorded bounds Max_Ub_Listen/Access = 16,
       Max_Ub_Fw = 8, Max_Ub_Records = 128.  Gate 3235
       checks, 3211 proved, 0 unproved at level 3/120 — FIRST
       TRY (+46 checks).  NEW unbound differential 210/210
       (edges + 150 seeded randoms + 4 bound + 5 L1
       '+/024/08' divergences).  Oracle gotcha: model.rs's
       valid_hostname is now the spark-core DISPATCHER — the
       oracle carries the retained valid_hostname_rust
       reference (cross-checked vs valid_ref).  All 10 suites
       green.  NEXT: [bgpd] composites, or W4 sys.rs; Capi
       live-wiring of composites+sha256 when an operator
       consumer exists.**
       **DONE (session 4, commit 37154c0): the [bgpd] header +
       networks + raw-policy slice landed — Valid_Raw_Line
       (the raw_line_lexeme discipline: 1..512, printable
       ASCII+space — excludes newlines AND tabs by
       construction — no #/- leading, the md5sig keyword
       banned anywhere), First_Token_Is (skolem-free
       first-token equality; W'Last needed bounding in the
       Pre for the I + W'Length overflow), rules headed
       allow|deny|match, defines free of the typed-owned
       tokens, strict router_id/local_as/networks.  Bounds
       Max_Bgpd_Networks/Defines/Rules = 64/32/64.  Gate
       3285 checks, 3261 proved, 0 unproved at level 3/120.
       NEW bgpd differential 163/163.  BUGFIX carried: an
       else-less Ada if-expression is the IMPLICATION
       operator — Valid_Fqdn (landed 24e4286) accepted the
       EMPTY record name (Rust rejects); both guards now
       carry explicit 'else False'; empty-string cases added
       to the unbound corpus (212/212).  The neighbors
       composite (valid_ip46 — the std Ipv6Addr parser
       leaf) remains; the bgpd_ref oracle already carries
       the verbatim neighbors machinery for it.  All 11
       suites green.**
       **LANE CLAIMED (2026-12-03, this session): the [dhcpd]
       header slice** — Valid_Listen_Iface/Valid_Domain/
       Dhcpd_Ok in Omnid.Model + dhcpd_ref oracle (model.rs
       @ 1562-1592 verbatim) + vdhcpd CLI mode.  Parallel
       sessions: the state-hash and sys.rs lanes remain
       free (no file overlap with this one).
       **DONE (this session, same day): the [dhcpd] header
       composite landed — Valid_Listen_Iface ([a-z0-9]{1,15}),
       Valid_Domain (1..128 graphic ASCII minus " ' \ — the
       dhcpd.conf injection class), Dhcpd_Ok (enabled gate on
       listen/subnets presence — N_Subnets is a shell-supplied
       count fact; global dns via the strict Parse_Ipv4; the
       lease-time rule firing ONLY when both times are set, the
       Rust quirk mirrored exactly, over a mod 2**64 Lease_T);
       Max_Dhcpd_Listen = 16 / Max_Dhcpd_Dns = 8 recorded
       bounds, asserted with just-at/just-over goldens.  Proof
       FIRST-TRY at level 3/120: gate 2836 checks, 2828 proved,
       0 unproved (+18 for the slice).  dhcpd_ref oracle
       (model.rs @ 1562-1592 extracted verbatim, 6 Err lines ->
       return false, opener -> fn; parse_ipv4 cross-checked
       against the subnet_ref copy) + vdhcpd CLI mode; NEW
       dhcpd header differential 166/166 (tests/run_dhcpd.sh:
       ~60 semantics edges + 100 seeded random sweeps + 4
       asserted divergences: 17-listen and 9-dns bounds, '+'
       octet dns x2).  All regressions green at the new HEAD:
       net 73, redact 21, rbidx 87, auth 35, valid 158, model
       457, cabi chain 158.  The [dhcpd.*] TOML semantics are
       now CLOSED END TO END (header + hosts + subnets).**
       DHCPD SUBNET RECORDS DONE
       ([dhcpd.subnets], model.rs @ 1593-1631):
       Valid_Shared_Network_Name ([a-z0-9-], 1..=24, no lead/
       trail '-'), Subnet_Ok — the STRICT key parse (alias keys
       are L1 divergences, asserted: '+1.2.3.4/8', '/024',
       '/+24'), optional router INSIDE the subnet, per-subnet
       dns entries (fixed 15-byte cells; oversize entries are
       unparseable in BOTH grammars, pre-rejected by the
       harness/glue), and the range pool: absent, or exactly two
       inside-and-ordered addresses (Range_Count raw:
       0/2/else-reject, mirroring the "needs exactly two
       addresses" rule); Max_Sub_Dns = 8 recorded bound (the 9th
       entry asserted as a divergence); 457/457 model
       differential; subnet_ref oracle (the check() subnet block
       extracted verbatim into a function).**
   (b) validation remainder — **DONE, LIVE (Omnid.Valid + W1(b)
       wiring landed, v1.2.0): the nine validators (valid_mac/
       valid_hostname/parse_endpoint/valid_md5_password/
       valid_secret_name/valid_secret_path/valid_wg_iface_name/
       valid_pf_table_entry/valid_pf_net — exact accept-language
       Gold Posts, Ok=Predicate both directions, 158/158
       differential, 5 L1 divergences asserted) dispatch through 9
       new Capi exports (tri-state: 1 accept / 0 reject-final /
       -1 fall back to the retained verbatim Rust reference) +
       spark_glue wrappers + model.rs dispatch. Error text stays
       in the shell (decision-boundary contract). C-ABI chain now
       drives the full 158-case valid corpus through a Rust main,
       byte-exact vs the oracle. The L1 endpoint grammar SHIPS LIVE
       (daemon now rejects '+5'/'05'/'+1.2.3.4' endpoints).
   (c) W4 shell port can start anytime (sys.rs first; kqueue + boot
       cycles fold in there).
   (d) **DONE (2026-12-04, W4.1): the sys.rs syscall layer ported
       to plain Ada — `ada/`** — `omnid-csys.ads` (thin pragma
       Import bindings; every constant and the OpenBSD struct-stat
       layout probe-extracted from r1's headers with compile-time
       size checks — st_mode FIRST, the OpenBSD quirk) +
       `omnid-sys.ad[sb]` (function-for-function: Run =
       Command::output's fork/dual-pipe/execv/waitpid with a
       CLOEXEC sync pipe for exec failure; Sha256_Hex over the
       PROVED Omnid.Sha256 — the first in-language W1→W4
       integration, the live hash path no longer needs the sha2
       crate; read_line_capped over a buffered Conn_State with
       Take(cap) semantics; the planted-FIFO refusal;
       atomic_write with the audit-H3 mode discipline; sysctl
       stderr-authority semantics; the iked check_secrecy rules;
       harden_child/harden_parent with the daemon's exact unveil
       sets and promise strings).  Differential vs the VERBATIM
       sys.rs oracle (`#[path]` inclusion — no copy can drift),
       LIVE on r1 as root: **4 pass / 0 fail** (three-mode parity
       main/harden-child/harden-parent — the pledge/unveil probes
       run for real, non-unveiled opens EPERM, exec refused — plus
       the asserted sha256-1MiB recorded-bound divergence).
       Recorded notes in ada/README.md (Now_Ms u64, sequential Run
       drains, cap-edge refusals, bare-filename fsync_dir parity
       failure).  TWO live-hit lessons recorded in the skill:
       hex-vs-octal transcription of C constants (0x200 written
       as 8#200# = 128 silently turns every O_CREAT open into a
       plain open) and the Ada statement/aggregate/slice rules.
       NEXT: W4.3 store.rs (the flock/atomic-rename half;
       atomic_write already landed in W4.1), W4.4 watcher.rs
       (kqueue), and the fork/socketpair/getpeereid/uid-drop
       channel plumbing when the W4.6 Ada main lands.
   (e) **DONE (2026-12-04, W4.2): the privsep.rs gate ported to
       plain Ada** — see the W4 table.  The parent-side validation
       now runs the PROVED core in-language (the W1(b) Capi
       pattern, one language deeper); four asserted L1 divergences
       (strict vs v1.x-liberal '+octet'/'/024').  Live hits
       recorded in the skill (pitfall 65's slice-shrink bug bit
       TWICE more — Route_Argv and the wlan .lines() loop, both
       found instantly by the differential as mid-suite crashes;
       and OpenBSD's sockaddr layout: sa_len byte 0, sa_family
       byte 1 — family-at-0 is EAFNOSUPPORT=47; probe-print
       offsetof is not enough, DUMP the record bytes).
   (f) **DONE (2026-12-04, W4.3): the store.rs datastore ported to
       plain Ada** — see the W4 table.  The on-disk JSON format
       (serde_json::to_string_pretty) is reproduced BYTE-FOR-BYTE
       by the Ada serializer/parser — the differential prints the
       raw index/pending/state bytes from both sides.  Live hits:
       OpenBSD EWOULDBLOCK is errno 35, not the Linux 11 (probe-
       verified; with 11 the lock treated contention as a hard
       error); the flock-contention test needs a post-fork delay
       in the parent or the race is scheduling luck; and Ada
       reserved words bit three parameter/type names (At, Some,
       Entry -> At_Root, Present, Item).  NEXT: the W4.5 adapter
       exec halves, then the W4.6 Ada main.
   (g) **DONE (2026-12-04, W4.4): the watcher.rs kqueue loop
       ported to plain Ada** — see the W4 table.  The loop's
       txn/event dependencies are recording seams (Rust: verbatim
       watcher.rs against stub crate modules; Ada: anonymous
       access-to-subprogram parameters — the With_Lock idiom,
       since a library-level named access type rejects local
       callbacks).  Live hits: NOTE_* values are NOT the Linux
       inotify order (probe: DELETE=0x1 WRITE=0x2 EXTEND=0x4
       ATTRIB=0x8); GNAT parse errors to remember — an anonymous
       access profile must not REUSE an outer parameter's name,
       and a missing `))` at the end of a parameter list reports
       as "procedure should be function"; local objects passed
       'Access need `aliased`.  NEXT: the remaining W4.5 adapters
       (route/resolver/unbound/dhcpd/iked/bgpd/wg/iface, then the
       mod.rs registry + pf), then the W4.6 Ada main.
   (h) **DONE (2026-12-04, W4.5.1): the sysctl adapter ported —
       the adapter lane is OPEN** — see the W4 table row 5.  The
       two new seams are recorded liberty: Omnid.Cfg (semantic
       config; the Rust oracle goes through the VERBATIM
       model.rs Config::parse + check, the Ada side through the
       Cfg constructors — the TOML front end remains the W4.7
       open decision) and Ops (the RPC surface: read-only show =
       the real sysctl(8) exec on both sides; mutating set =
       RECORDING ONLY, with scripted stub.err.*/stub.fail.* arms
       for the RPC-error and set-failure paths).  Live hits: a
       package rename does NOT give use-visibility of its
       operators — the String-to-US "+" needs an explicit
       `function "+" ... renames US.To_Unbounded_String` in each
       body (and never re-rename a spec's rename in the body);
       Ada ordered maps (Indefinite_Ordered_Maps) reproduce
       BTreeMap's sorted iteration for artifact determinism;
       bulk multi-replace scripts on Ada bodies corrupted the
       file once (a mid-file `end` + a Has_Element(C) typo) —
       REWRITE the unit in one pass instead.
   (i) **DONE (2026-12-04, W4.5.2): the resolver adapter ported**
       — see the W4 table row 5.  The differential caught two
       real port bugs on its way to green: (1) a Rust `.lines()`
       phantom-line miscount — a trailing LF must NOT add a line,
       else the want's phantom empty line loses to live's real
       third line and a converged resolv.conf re-deploys forever;
       (2) the resolvd-war remediation's [interfaces.<first>]
       token must be the RAW collected token (Rust unmanaged[0]),
       not a whitespace re-split of the ", "-joined list (the
       re-split keeps the trailing comma).  When porting joined-
       list semantics, carry the ORIGINAL elements, never re-split
       the join.  Cfg/Ops grew: Interfaces (dhcp flag) + unbound
       Present/Enabled; resolv_show/dhcpleased_running are
       FIXTURE-BACKED both sides (deterministic convergence
       coverage); resolv_deploy records only.
   (j) **DONE (2026-12-04/05, W4.5.3-6): route, unbound, dhcpd
       and iked ported — SIX of nine adapters done** (see the W4
       table row 5 for the pair's cross-cutting backslash-escape
       fix).  W4.5.6 (iked, 445 LOC) is the parent-owned-artifact
       RPC pattern — the one adapter whose artifact the CHILD can
       neither read nor write (check_secrecy), so show/deploy are
       Show/Deploy access seams (Result<Option<String>> and the
       in-place install) instead of file I/O, and validate's
       tmpdir is dead in the Rust (dropped in the port).
       resolve_iked_psk crossed IN THE BODY — the first model.rs
       secret resolver — with the path-fence DECISION in the
       PROVED core (Omnid.Valid.Valid_Secret_Path, error text by
       the reference arm incl. Rust {:?} Debug quoting via a Dq
       helper) + Sys.Read_Regfile + the even-hex/2048 rules,
       fail-closed at generate.  Differential on r1: PASS
       67/67 byte-identical (the clause-bucket REORDER proof, the
       psk 0x literal, odd/non-hex/2050/too-large/missing/empty
       secrets, the 2048 AT-BOUND accept, the path-fence and
       unknown-clause error texts, the full apply/verify/
       state_line/drift matrix incl. the reload-vs-SIGHUP and
       drift-error-JSON arms); all NINE prior suites green
       (sys 4, privsep 2, store 1, watcher 4, sysctl 22,
       resolver 29, route 34, unbound 41, dhcpd 34).  Live hit:
       Ada parameter lists separate specs with `;`, not `,` — a
       comma is a syntax error whose diagnostic lands one
       declaration LATER (one probe round blamed a phantom
       toolchain quirk).
   (k) **DONE (2026-12-05, W4.5.7): the bgpd adapter ported —
       SEVEN of nine adapters done.**  bgpd.rs (585 LOC, the
       biggest) → `omnid-bgpd.ad[sb]`: the section-ORDER render
       (defines → typed globals → neighbors → networks → the
       generated minimal filter → operator rules last,
       last-match-wins), SIGHUP reload (NOT a restart; the
       reload's nonzero pkill code is IGNORED — `let _ = ...?`,
       verify's business), and the v0.11.1 md5 ROTATION machinery
       (md5_clause_of — a `.lines()` scan of the neighbor block
       for the `tcp md5sig ` clause; changed_md5_peers — the
       old/new artifact delta, the one signal that catches a
       secret-file rotation picked up by audit --fix; per-peer
       `bgpctl neighbor clear`, best-effort via the REAL Syslog
       on both sides, never fatal).  Both md5 resolvers crossed
       in the body; the PASSWORD content decision runs the
       PROVED core (Omnid.Valid.Valid_Md5_Password); valid_md5_
       content ports with exact texts.  Differential on r1:
       PASS 73/73 byte-identical (the section-order proof, the
       md5 key/password literals, odd/non-hex/130/empty/missing
       secret arms, the 1..=80 + printable-ASCII password arms,
       the `_ => None` both-set arm, the five-case md5 rotation
       matrix (A→B, removed, form change, reset-fail,
       RPC-error) with the reload-code-IGNORED proof, the full
       validate/apply/verify/state_line/drift matrix); all TEN
       prior suites green.  Live hits: GNAT file naming
       lowercases the unit (Omnid.Bgpd → omnid-bgpd.ads, not
       -bpgd); Ada forbids `renames` of a function call (Element
       (V,I)) — constant copies + Replace_Element.  NEXT:
       W4.5.8 wg (685), then iface (858), mod.rs registry + pf,
       W4.6.
   (l) **DONE (2026-12-05, W4.5.8): the wg adapter ported —
       EIGHT of nine adapters done.**  wg.rs (685 LOC, the
       non-artifact one: declarative diff-apply over wg(8),
       secrets as FILE PATHS never argv) -> `omnid-wg.ad[sb]` +
       **`omnid-wgcrypt.ad[sb]` — the crypto crossed too**:
       X25519 transcribed limb-for-limb (51-bit limbs, u128
       via Interfaces.Unsigned_128, the Montgomery ladder),
       pinned by the RFC 7748 6.1 vectors asserted IN THE
       DRIVER (grep both transcripts for Alice's published
       key).  The ifconfig parser (indentation-scoped, exact
       .lines() semantics, sorted aips), the `{:?}` Debug
       state_line reproduced byte-for-byte (the Dbg_*
       renderers, probed with a 5-line rustc program), the
       managed-subset peer diff-apply (replace = del+re-add,
       hostname endpoints re-applied every time, strict /
       was-managed removal, the self-peer guard, the transient
       vs persistent key/psk handoff with the sweep proof),
       verify's Debug mismatch texts, drift's issues JSON.
       The endpoint parse runs the PROVED OmnIid.Model.
       Parse_Endpoint in-language (the first W4 consumer).
       Differential on r1: PASS 82/82 byte-identical, stable;
       all ELEVEN prior suites green.  Live hits: the
       slice-shrink bug x3 (index-track, never assign a
       shorter slice to a fixed-bounds String); a one-off
       prefix count ("wgdescr: " = 9, the diff showed it as a
       lost first character); corpus wg-key literals must be
       VALID keys or the oracle's check() build panics.  NEXT:
       W4.5.9 iface (858), then mod.rs registry + pf, W4.6.
2. **Everything else durable lives in:** this file (status below),
   `spark-core/README.md` (proof + differential + linking recipes),
   `SPARK-FEASIBILITY.md` (analysis of record), continuity records
   (decision, plan, milestones), skills `spark-proof-spike`,
   `differential-oracle-porting`, `omnid-router-ops`.
3. **Proof state to beat:** see the status line below (proof level
   is now 3 for the Model/Net units — level 2 does not close the
   concat-axiom and layout-witness checks; re-measure if a full
   proof gate at level 2 is ever wanted).
4. **Method for every new module:** `references/porting-workflow.md`
   in the spark-proof-spike skill (verbatim oracle first, Gold
   contract, differential corpus with the historical attack values,
   closure-anchor in the main — gnatprove analyzes the main's
   closure ONLY).  NEW (learned landing Omnid.Model): recursive
   ghost spec functions DO NOT WORK in GNATprove 13.2 (no usable
   contract axiom at call sites) — spec with non-recursive layout
   predicates + existential-over-unique-positions instead, and prove
   callers with CONCRETE local witnesses + E-matching bridge
   asserts (never rely on callee skolems being nameable).
   Divergences (v2.0 liberties, plan SS1.5) are ASSERTED against
   goldens, never silent.
5. r1 ops rules: config changes ONLY through omnid transactions;
   pf is last-match-wins; verify outbound with TCP+DNS, not ping;
   `omnid rollback` reverts pending commits, NOT candidates (clear a
   candidate with `omnid load /var/omnid/committed.conf`).

---

**Status line (2026-12-03, post state-hash/SHA-256):** GO — FULLY
COMMITTED. Proved core is the DEFAULT build, DEPLOYED LIVE on r1
(cold-boot verified ×2; the nine W1(b) validators dispatch into
it since v1.2.0 — r1 suite 128/0 with the core active). W1:
**nine modules — 3285 checks, 3261 proved, 0 unproved (gnatprove level
3, --timeout=120 gate)**; differential suites green: net 73,
redact 21, rbidx 87, auth 35, valid 158, **model 457** (images,
normalizations, fixed points, WG peer/section, [dhcpd.hosts],
[dhcpd.subnets]), **dhcpd header 166**, **sha256/statehash 222**
(NIST KATs three-way, padding sweep, CRLF edges, marker
near-misses, transaction-independence, 1 MiB bound), **unbound 210**
       ('lo' case, tls fence, split edges, bounds, L1 forms),
       **bgpd 163** (lexeme/token edges, the md5sig ban, owned
       tokens, u32 parity), C-ABI chain
       (19 redact + 6 rbidx + 158 valid).
Asserted liberty divergences: 8 Net + 7 Model-endpoint + 5 Valid
+ the model composites' recorded bounds (Max_Peer_Aps/Section_
Peers/Hosts/Subnets/Sub_Dns/Dhcpd_Listen/Dhcpd_Dns/Max_Hash_
Input/Ub_Listen/Ub_Access/Ub_Fw/Ub_Records/Bgpd_Networks/
Bgpd_Defines/Bgpd_Rules) and subnet alias
keys. Liberties
L1/L3/L4/L5 shipped; L2 leaves + Mac/Endpoint + WG TOML semantics
(closed end to end) + [dhcpd.hosts] + [dhcpd.subnets] + [dhcpd]
header composites landed (the [dhcpd.*] TOML semantics CLOSED
END TO END) + the state-hash/SHA-256 module (Omnid.Sha256, the
ninth) + the [unbound] composite (the [bgpd] TOML semantics
are the last W1(a) section) landed. NOTE (proof hygiene): the two Image_Prefix straggler
checks were made robust — a SKOLEM-FREE Len-pinning conjunct in
Net's Post (callers instantiate at their concrete asserted Q) +
one-level prefix stepping stones for the middle concat segment;
deep one-shot extensionality and skolem pinning flake under
-j8 load even when a solo per-line run closes them. r1: OpenBSD
8.0, GNAT 16.1, 8 vCPU / 32 GB. GATE A passed; risk #1 retired.
Proof gate convention: -j16 (32 threads), per-check timeout 120.
Next: **W4.5 adapter exec halves** (~2000 LOC; the render half
moves into the W1 core, the exec half is bindings over the W4.1
Run path), then the W4.6 Ada main, W5 interface, W6 assembly,
W7 validation → omnid 2.0.  The W1 proof core is COMPLETE
(4323/4323, 0 unproved); the W4 shell runs it in-language three
times now (Sha256_Hex, the privsep validators, Secret_Path).
Capi/live wiring of the composites + sha256 remains queued for
when an operator consumer exists (the W1(b) nine-validator
pattern is the recipe).

## 1. Objective and end-state definition

**The decision (2026-12-01, Joseph):** omnid becomes an all-Ada
program. The Rust daemon is retired module-by-module; the gNMI gateway
crate is **dropped** (not ported, not kept) and replaced by a small
Ada-native authenticated control interface.

**End-state semantics — stated precisely:**
- *Not* "100% SPARK" — SPARK is the provable subset. The end state is:
  **all-Ada codebase; everything provable proven** (Silver floor
  everywhere = absence of runtime errors on all inputs; Gold on the
  core = functional contracts); unproven code reduced to thin,
  explicitly-contracted bindings (C-ABI glue, `pragma Import` syscalls,
  buffer overlays).
- The authorization gate lives **inside the proven core** (the
  v0.14.0 CRITICAL class becomes a proof obligation — already
  discharged in `Omnid.Auth`).
- Remote management rides the control interface or native ssh.
- The C-ABI bridge (`Omnid.Capi` + `libsparkcore.gpr`) is the
  **migration path only** — it exists while the Rust daemon still
  runs, then disappears.

### 1.5 Port liberties (pre-deployment freedom — Joseph, 2026-12-01)

Nothing is deployed; the Rust implementation is a REFERENCE DESIGN, not
a compatibility contract. The SPARK core adopts the following
DELIBERATE divergences (each flips corpus expectations, is recorded in
the module README, and the verbatim Rust oracle becomes the reference
point against which the divergence is asserted, not matched):

| # | Liberty | Rationale |
|---|---|---|
| L1 **SHIPPED** | **Strict integer grammar everywhere**: digits only, no `+` sign forms, canonical decimal (no leading zeros). Rust's `str::parse` accepts `+1.2.3.4` and `+05` — parser side effects, not design. | Operator-facing grammar should be strict; kills the `+05` zero-check escape class |
| L2 (lands with the model types) | **Parsed, normalized, typed model**: parse once, carry `u32`+`plen` (never the original text) — `AddrPrefix.addr: String` and its alias ambiguity die | One source of truth; re-parse classes vanish |
| L3 **SHIPPED** | **Redaction classifies by parsed key token**, not prefix-with-space — the no-space escape (`private_key=x` passing through) is dead, goldens checked in | Robust under any future non-rendered-text use |
| L4 **SHIPPED** | **One auth form (token)** — the `omnid`+password credential form existed for gnmic flags; gNMI is dropped, so the form is gone | Simpler auth spec, less surface |
| L5 **SHIPPED** | **No data-dependent branch in the compare at all**: fixed 256-iteration padded-buffer loop, length difference folded in as data (no crypto needed) | Removes the last data-dependent branch — v1.x leaked token length |

NOT floating: the five product requirements (DESIGN.md), kernel/system
truths (pf last-match-wins, bgpd grammar, route semantics), the
pentest lessons. The config format stays TOML (good operator surface;
byte-compat of the v1 surface is NOT promised anymore — the grammar
may tighten, which is exactly L1).

## 2. Status dashboard

### Evidence so far (all committed on master)

| Commit | What |
|---|---|
| `f7a52a1` | Feasibility study + proved spike (35/35: rollback wrap, CIDR bit-spec, ladder) |
| `f5d44dc` | Decision docs + `Omnid.Redact` (Gold line contract; 20/20 differential vs verbatim Rust) |
| `0531b07` | `Omnid.History` (v1.0.1 wrap class, Gold; 87/87) + Rust→C-ABI→SPARK interop gate PASSED (26/26) |
| `624dd3f` | All-Ada endgame decision recorded in the study (gNMI dropped) |
| `395aa14` | `Omnid.Auth` (v0.14.0 CRITICAL as a theorem; 35/35 ct_eq differential) + `Omnid.Ladder` productionized |

### Proven core today (`spark-core/`)

| Module | Mirrors (v1.0.4) | Assurance |
|---|---|---|
| `Omnid.Redact` | `txn.rs redact_secrets` + `lines()` semantics | Gold line contract; total over all inputs; fail-closed overflow |
| `Omnid.History` | `txn.rs:457-460` rollback bounds (v1.0.1 class) | Gold: `Ok` ⇔ exactly `len-1-n` and in bounds; reject ⇔ `n ≥ len` |
| `Omnid.Ladder` | validate→apply→verify→commit ladder + revert path | Commit requires verified run (type predicate makes the bad state unrepresentable); revert reachable pre-commit (v1.0.2 wedge class) |
| `Omnid.Auth` | `gateway ct_eq` + v0.14.0 token auth | **Theorem: Denied ⇒ Committed bit-identical, all inputs**; mutators require auth ctx (call-site-enforced); Ct_Equal functional + constant-time shape |
| `Omnid.Capi` | C ABI (`omnid_redact`, `omnid_rollback_index`) | Plain Ada by design (Tier-1/Tier-2 boundary) |

Differential oracles are **verbatim copies** of the Rust originals
(`tests/redact_ref.rs`, `tests/rollback_ref.rs`, `tests/ct_ref.rs`) —
re-copy and re-run when the daemon side changes. Proof command:
`alr -n gnatprove --level=2 -j8` (196/196).

### Toolchain state

- **Dev box (Linux):** gnat-13 + gprbuild + alire (apt); gnatprove
  13.2.1 (Alire binary, CVC5/Z3/Alt-Ergo). Full core proof: seconds.
- **Target (r1 = root@45.77.111.139, OpenBSD 8.0, 8 vCPU / 32 GB as
  of 2026-12-02 — upgraded from 2 vCPU / 2 GB by Joseph; the resize
  reboot was the SECOND cold-boot of the proved-core daemon, clean):
  the ~20 h GNAT build was measured on the OLD specs — expect the
  per-release rebuild tax to drop to a few hours at MAKE_JOBS=8,
  and cargo release builds (~11 min measured) to shrink ~4x.**
  ports tree fetched; `lang/gcc/16` building with
  `env SUBPACKAGE=-ada make install` (adastrap-style prebuilt
  bootstrap — no chicken-and-egg); log `/root/gnat-build.log`;
  4 GB encrypted swapfile added. **GNATprove never runs on r1** —
  proofs on the dev box, compilation on the target.
- r1 config changes made through omnid itself: outbound pf rule
  (commits 3939 → 3940; ordering fixed for pf last-match-wins).

## 3. Target architecture

```
┌──────────────────────────────────────────────────┐
│ omnidd / omnid  (all Ada)                        │
│  ┌────────────────────────────────────────────┐  │
│  │ PROVEN CORE (SPARK, Gold where specced)    │  │
│  │  txn ladder · seq/history · validation ·   │  │
│  │  redaction · state-hash · AUTH GATE        │  │
│  └────────────────────────────────────────────┘  │
│  plain-Ada shell (runtime-checked, contracted):  │
│   pledge/unveil · kqueue · privsep · store ·     │
│   adapters (render + exec) · TOML front end     │
│  control interface (replaces gNMI):             │
│   file-token + getpeereid two-gate,             │
│   gate enforced by the proven core              │
└──────────────────────────────────────────────────┘
no tokio/axum/prost; no Rust anywhere in the end state
```

## 4. Workstreams

### W0 — Analysis & decision (DONE)

Study committed (`f7a52a1`); spike proved; endgame decided and recorded
(`624dd3f`).

### W1 — Proven core (IN PROGRESS; the proofs run on Linux now)

Method per module (established and working): read the real Rust
source → port faithfully into `spark-core/src/omnid-<module>.ad[sb]`
with Gold contracts → prove (`alr -n gnatprove --level=2 -j8`, 0
unproved accepted) → differential-test against a verbatim Rust oracle
(`tests/<module>_ref.rs` + `tests/run_<module>.sh`) → anchor the unit
in `src/omnid_core.adb` (gnatprove only analyzes the main's closure!)
→ update README table → commit.

| Module | Mirrors | Status |
|---|---|---|
| Redact | `txn.rs redact_secrets` | **DONE** (Gold, 20/20) |
| History | `txn.rs:457-460` bounds | **DONE** (Gold, 87/87) |
| Ladder | txn ladder model | **DONE** (proofs; no oracle by design) |
| Auth | v0.14.0 gate + `ct_eq` | **DONE** (theorem, 35/35) |
| Validation slice | `model.rs` pure validators — **DONE**: IPv4/CIDR via `Omnid.Net` (functional Gold), the remaining nine via `Omnid.Valid` (exact accept-language Gold, 158/158, live wiring remains) | **DONE (core)** |
| Model types (L2) | typed normalized model — **leaves DONE (canonical images, round trip, collapse, idempotence) + Mac/Endpoint leaves + WG TOML semantics (peer + section, closed end to end) + [dhcpd.hosts] + [dhcpd.subnets] + [dhcpd] header composites (457/457 model + 166/166 dhcpd header — the [dhcpd.*] semantics closed end to end) + [unbound] composite (212/212) + [bgpd] header/networks/policy (163/163) + [bgpd] neighbors composite with the std-Ipv6Addr leaf (494/494 — the [bgpd] TOML semantics closed end to end; Parse_Ipv6 soundness Gold, completeness via the std-parser differential)** — W1(a) COMPLETE; full-project gate 4323/4323 checks, 0 unproved (level 3, timeout 120, 169 subprograms — first gate including the Model composite) | **DONE (W1a)** |
| State-hash | `crypto.rs`/`store` hash preimage (v0.13.1 class) | **DONE (core)** — `Omnid.Sha256`: proved SHA-256 (padding/render Gold, modular-arithmetic totality) + the `state_hash` marker filter; FIPS round conformance + marker-freedom via the 222-case differential (scope documented in the spec); the hash-universe PREIMAGE assembly remains shell-side |
| TOML semantics | post-parse validation + normalization invariants | QUEUED — pairs with the W5 front-end decision |
| Event schema | `event.rs` log/emit shape + `omnid log` query semantics | QUEUED |
| Config render | adapters' text generation (`pf.rs` etc.) | QUEUED — the "renderer pinned to spec" proofs |

### W2 — OpenBSD toolchain gate (IN PROGRESS; the critical path)

1. ~~Fetch ports tree; confirm Ada subpackage + bootstrap~~ DONE.
2. Build GNAT 16.1 + Ada (running; hours remain; stages 1–3 of GCC).
3. Smoke: `gnat` compiles+runs hello on r1; static hello-daemon.
4. Pledged hello-daemon: pledge("rpath cpath wpath fattr proc exec
   unix")-style promises, unveil, kqueue watcher, fork'd child, C-ABI
   callback — the Phase 1 exit artifact.
5. Boot-cycle it (rc.d + 2 power cycles, the v0.13.1 standard).
6. **Gate decision:** toolchain maintained per release = acceptable
   tax, or not. No-go fallback: stop at hybrid (core-in-Rust via the
   already-proven C-ABI bridge) and revisit annually.

### W3 — Migration bridge (prototype DONE on Linux; remaining on r1)

`tests/run_cabi.sh` proves the whole chain on Linux (26/26). Remaining:
build `libsparkcore.a` on r1 with the GNAT 16 toolchain; wire into the
Rust daemon's `Cargo.toml`/`build.rs` (link recipe measured and
recorded in `spark-core/README.md`: -fPIC lib, manual
`gnatbind -n` binder, `adainit()` call, dynamic libgnat + rpath);
swap the daemon's `redact_secrets` / rollback-bounds internals to call
`omnid_capi` behind a feature flag; prove the daemon's suite still
green on r1. This makes every later core module adoptable by flag.

### W4 — Shell port (plain Ada; STARTS AFTER W2 GATE — GATE A passed, W4 OPEN)

Module list with source sizes (Rust LOC → estimated Ada effort), in
porting order (riskiest-first after the C-ABI seam exists):

| Order | Module | Rust LOC | Status |
|---|---|---|---|
| 1 | `sys.rs` syscall layer | 853 | **DONE (W4.1)** — `ada/src/omnid-csys.ads` (thin bindings, probe-verified constants/rep clauses) + `ada/src/omnid-sys.ad[sb]` (function-for-function port; Sha256_Hex over the PROVED Omnid.Sha256 — first in-language W1→W4 integration).  Differential vs the VERBATIM sys.rs oracle (#[path] inclusion, cargo --offline) LIVE on r1: 4 pass / 0 fail — three-mode parity (main/harden-child/harden-parent; pledge/unveil probes live; the planted-FIFO refusal live) + the asserted sha256-1MiB recorded-bound divergence.  Recorded notes: Now_Ms u64, sequential Run drains, cap-edge refusals, bare-filename fsync_dir failure kept.  See `ada/README.md` |
| 2 | `privsep.rs` | 1120 | **DONE (W4.2)** — `ada/src/omnid-privsep.ad[sb]`: the typed PrivReq/PrivRsp gate, all validators, `validate()`, `wlan_apply_argv`, the argv builders, `dispatch`, `stop_service`.  **Every address/prefix/hostname/wg-key decision runs in the PROVED core, called IN-LANGUAGE** (Parse_Ipv4/Parse_Addr_Prefix/Valid_Ip46/Valid_Hostname/Valid_Wg_Key — the parent's security gate is proved code).  Differential vs the VERBATIM privsep.rs (+ its real sys/crypto/model deps, feature OFF) LIVE on r1: **2 pass / 0 fail** (~140 parity lines incl. the live planted-socket/dir/symlink regfile corpus and the safe dispatch subset: pfctl -n / bgpd -n on fixtures, pgrep probes, reads) + **four asserted L1 divergences** (strict grammar rejects `+1.2.3.4` and `/024` where v1.x-liberal Rust accepts).  The mutating dispatch halves are ported+validated but not harness-executed (W6 coverage).  See `ada/README.md` |
| 3 | `store.rs` fs ops | ~250 of 443 | **DONE (W4.3)** — `ada/src/omnid-store.ad[sb]`: the layout + `Ensure` (mode tightening), candidate/committed writes (atomic_write landed in W4.1), the v0.1 `Migrate`, history with the **v1.0.2 traversal fence** at both sites, pending/state with the LOUD-corrupt discipline, `Secret_Path` (the PROVED `Omnid.Valid.Valid_Secret_Name`, third in-language integration), and **`With_Lock`** (flock + the v0.13.3 25s deadline + backoff + the v1.0.1 panic-safety).  **On-disk format compatibility proven byte-for-byte**: the Ada JSON serializer/parser mirrors `serde_json::to_string_pretty` exactly (field order, 2-space indent, serde escapes, strict numbers, unknown fields skipped, duplicates rejected) — the differential prints the RAW index/pending/state bytes from both sides, byte-equal.  Differential vs the VERBATIM store.rs on r1: **1 pass / 0 fail** (~55 cases incl. the panic-release regression, real forked-child flock contention, the poisoned index).  Recorded: OpenBSD EWOULDBLOCK is errno 35 (NOT 11) — probe-verified.  See `ada/README.md` |
| 4 | `watcher.rs` kqueue | 124 | **DONE (W4.4)** — `ada/src/omnid-watcher.ad[sb]`: open_ro (the v1.0.2 O_NONBLOCK + reg-file guard), add_vnode_watch (kqueue EV_ADD/EV_CLEAR + the six NOTE_* fflags, probe-extracted: NOTE_DELETE=0x1 WRITE=0x2 EXTEND=0x4 ATTRIB=0x8 RENAME=0x20 REVOKE=0x40; `struct kevent` rep-pinned), the loop (per-cycle INDEPENDENT re-arming — the v0.10.2 fix; 3s kevent timeout; 500ms settle; clean cycles silent; the v0.13.1 tick with the every-10th sweep, u32 modular wrap).  The txn/event deps are RECORDING SEAMS both sides (Rust: verbatim watcher.rs against stub modules; Ada: anonymous access-to-subprogram params — real txn.rs/event.rs are W4.5/W4.6, W4.6 wires them + a task for spawn).  Differential LIVE on r1: **4 pass / 0 fail** (armed/fifo/independence/sweep — vnode reactivity, the planted-FIFO refusal, independent arming, and the 10th-tick audit, all bucketed-gap diffed), stable across reruns; W4.1-3 regressions green.  See `ada/README.md` |
| 5 | `adapters/*` exec halves | ~4300 (9 modules) | **W4.5.1-8 DONE** — sysctl (214) → `omnid-sysctl`, resolver (323) → `omnid-resolver`, route (350) → `omnid-route`, unbound (416) → `omnid-unbound`, dhcpd (420) → `omnid-dhcpd`, iked (445) → `omnid-iked`, **bgpd (585) → `omnid-bgpd`**, **wg (685) → `omnid-wg` + `omnid-wgcrypt`**, all function-for-function with the recorded-liberty seams: **Omnid.Cfg** (the full unbound + dhcpd + iked + bgpd sections now; ordered maps = BTreeMap parity, the iked/bgpd neighbor lists Vecs) and **Ops** (anonymous access params; checkconf/running fixture-backed; start/stop RECORDING ONLY; iface::state a re-exported stub until W4.5.9).  Differentials on r1: sysctl 22, resolver 29, route 34, unbound 41 (the checkconf OMIT rebuild diffed byte-for-byte, the DoT ip@853#tls rewriting, the 8x250ms come-up wait, the full convergence matrix), dhcpd 34 (netmask math /20 + /23, the shared-network grouping, host reservations, the LISTEN-CHANGED restart rule, the prefix parse through the PROVED OmnIid.Net core in-language), iked 67 (the strictly-positional clause-bucket reordering, the psk 0x literal via resolve_iked_psk IN THE BODY — path fence through the PROVED OmnIid.Valid.Valid_Secret_Path, Rust {:?} texts reproduced byte-for-byte, the Show/Deploy parent-RPC seams — the child can't touch the 0600 artifact — the reload-not-SIGHUP convergence matrix, the drift error-JSON arm), **bgpd 73** (the section-ORDER render — defines before AS, the generated filter before the operator rules, route-reflector both arms, the v6 neighbor; the md5 key/password literals via BOTH resolvers in the body — the password CONTENT decision in the PROVED OmnIid.Valid.Valid_Md5_Password; the five-case md5 ROTATION matrix — A→B, removed, form change, reset-fail, RPC-error — via the changed_md5_peers artifact-delta + per-peer bgpctl reset with the REAL Syslog on both sides; the reload-code-IGNORED proof; the `_ => None` both-set arm; all secret error arms + the path fence with {:?} text).  **wg 82** (the ifconfig parser with exact .lines() semantics and the duplicate-wgpeer entry semantics; the `{:?}` Debug state_line byte-for-byte; the 24-case diff-apply matrix — the transient-vs-persistent key/PSK handoffs, the self-peer guard, hostname endpoints re-applied EVERY time, strict/was-managed removal, the sweep proof, the two-interface iteration order, the delete-even-on-error proof; verify's Debug mismatch texts; drift's issues JSON; the RFC 7748 KAT asserted in the driver).  The unbound/dhcpd pair also flushed out a cross-cutting bug: every backslash-escape arm in every helper was emitting TWO backslashes (`"\\"` in Ada is 2 chars — no escapes in Ada strings) — fixed in all landed adapters.  Remaining: iface (858), mod.rs registry + pf.  See `ada/README.md` |
| 6 | `bin/omnidd.rs` + `bin/omnid.rs` | 1336 | Ada main replaces both |
| 7 | TOML front end | (toml crate) | decision needed — see open questions |

### W5 — Control interface (replaces gNMI; design then build)

- Transport: Unix-domain socket (getpeereid two-gate, v0.13.2
  semantics) + optional authenticated TCP listener for remote reach;
  ssh is the fallback remote path. TLS optional (defer unless remote
  TCP without ssh is actually needed — YAGNI).
- Auth: v0.14.0 file-token (0600 root-owned, loaded once, never argv)
  — the gate logic is ALREADY PROVEN (`Omnid.Auth`); the interface
  adds only: token-file ownership/mode checks (assumed contracts on
  stat), per-request `Authenticate`.
- Protocol: small line-oriented or length-prefixed request/response
  mapping the existing `omnid` CLI verbs (status/check/load/commit/
  confirm/rollback/history/audit/secret/diff/log) — parser provable
  (Silver) like `Redact` was; JSON where needed via a bounded
  serializer with contracts, or a fixed text grammar (prefer the
  latter — less to prove).
- Exit criteria: differential vs the current CLI-over-UDS path, plus a
  pentest pass replaying the v0.14.0/v1.0.3 attack classes against it
  (unauth probes, port impersonation if TCP, token-file attacks).

### W6 — Assembly & Rust deletion

Ada main replaces `omnidd`+`omnid`; rc.d unit; install.sh rewritten
(no Rust toolchain requirement — `pkg_add` of the built GNAT package
or a binary package produced on the target); mdoc man pages updated;
CHANGELOG; delete `src/`, `gateway/`, `Cargo.*`; release as omnid 2.0.

**W6.1 transition decision:** make the installer and installed target
Rust-free first, removing the Rust rollback pair and gNMI production
artifacts. Keep `src/`, `gateway/`, and `Cargo.*` temporarily as UNSHIPPED
differential-oracle/test infrastructure so every behavioral gate remains
repeatable; their physical deletion is a separate later W6 slice, not
silently bundled into W6.1.

### W7 — Validation program (runs throughout, formally at the end)

- All differential suites green per module (never weaken an oracle).
- Full proof gate in CI shape: `gnatprove --level=2` 0 unproved,
  documented per-module check counts (today: 196).
- Pentest re-run against the all-Ada box: unprivileged local pass,
  compromised-child pass, boot-cycle convergence, 3am-reach (remote
  observability) pass, and the new interface pass (W5).
- Ktrace-verified pledge/unveil claims (the v0.4 discipline).

## 5. Sequencing and gates

```
W2.2 build ──> W2.4 hello-daemon ──> GATE A (toolchain tax accepted?)
                                        │ no → hybrid endgame (W3 only)
                                        │ yes
W1 core modules (parallel, anytime) ──> W3 wire C-ABI on r1 ──> GATE B
                                        (daemon suite green w/ core-in)
                                        │
                                  W4 shell port (1..7) ──> W5 interface
                                        │
                              W6 assembly ──> W7 validation ──> v2.0
```

W1 proceeds independently throughout (Linux-side, no gates).
W4/W5/W6 require GATE A. Nothing requires gNMI ever again.

## 6. Effort and schedule (single maintainer, part-time, Ada-new)

| Workstream | Remaining effort | Calendar |
|---|---|---|
| W1 core (validation, state-hash, TOML semantics, events, renderers) | ~4-5 KLOC Rust → ~7 KLOC SPARK + specs | 3-6 mo (runs in background) |
| W2 toolchain gate | build (running) + hello-daemon + boot cycle | 1-2 wk of elapsed time; mostly waiting |
| W3 bridge on r1 | link wiring + feature-flag swap + suite | 1-2 wk |
| W4 shell port | ~6.5 KLOC Rust → plain Ada + bindings | 2-4 mo |
| W5 control interface | design + build + pentest pass | 1-2 mo |
| W6 assembly + installer + man pages | — | 2-4 wk |
| W7 full validation + release | — | 3-4 wk |

**Total to v2.0: roughly 6-10 months part-time**, consistent with the
study's estimate minus the gateway work that was cut by the gNMI
decision. The Rust daemon keeps running throughout (no big-bang); W3
makes the swap incremental.

## 7. Risk register (living)

| # | Risk | Status |
|---|---|---|
| 1 | OpenBSD GNAT toolchain rot (per-release rebuild tax) | RETIRED as top risk: build measured clean (old 2 vCPU specs: ~20 h; r1 now 8 vCPU / 32 GB — expect hours), deployed live, cold-boot verified ×2, recipe recorded. Residual: re-run per OS release, unattended. |
| 2 | Spec cost is the real cost (formalizing "correct config" semantics) | Confirmed real but tractable: the Auth/Ladder/History specs took hours, not weeks, because omnid's invariants were already crisply documented in DESIGN.md. Renderers (W1 last row) will be the hard one. |
| 3 | Interop friction eroding the proof boundary | RETIRED by measurement: the C-ABI chain is byte-exact (26/26) and the recipe is written down. |
| 4 | Proof-time growth stalling CI | Watch: whole-core proof is currently seconds at level 2. Re-measure at ~10 KLOC; budget `--level=3`/per-unit limits if needed. |
| 5 | Single-maintainer bus factor (Ada skills) | Accepted with eyes open (Joseph's call). Mitigations: this plan, the README recipes, the skill, and differential oracles that a Rust-only reader can still verify. |
| 6 | State-hash/SHA-256 port drags (crypto proofs are slow) | Pre-scoped: prior art exists; if it exceeds ~2 weeks, ship the hash as plain Ada + Gold-on-schema instead and revisit. |
| 7 | GNATprove version lag (free 13.2.1 vs SPARK 25.x) | Benign so far (all constructs used are supported). Revisit if a needed feature (e.g., newer pointer model) appears. |
| 8 | Empirical half never goes away | By design: W7 keeps the pentest/boot-cycle/3am program. Proofs cover the program; the program still gets attacked on the box. |

## 8. Open questions (decide before the dependent workstream)

1. **TOML front end (blocks W4.7):** **DECIDED (2026-12-06): option
   (a) — a hand-written, differential-pinned TOML front end in plain
   Ada inside the W4 shell (`ada/src/omnid-toml.ad[sb]`),
   unproven, with the trust boundary at the ALREADY-PROVED semantic
   layer (model::check / the nine Omnid.Valid validators, which run
   in-language since v1.2.0).  Evidence (live probes of toml 0.8.23
   = toml_edit 0.22.27, the exact Cargo.lock versions):
   - The consumed surface is two functions: `Config::parse` (=
     `toml::from_str`) and `Config::normalized` / rescue_blob (=
     `toml::to_string_pretty` on a Config).  serde silently DROPS
     unknown keys (no deny_unknown_fields), so the parse direction
     must accept the FULL TOML 1.0 value grammar (dates, floats,
     hex/oct/bin ints, multiline strings, mixed arrays — all
     probe-accepted) and map only the ~90 known fields.
   - A SPARK Gold of that grammar would formalize the TOML ABNF —
     a multi-month project whose only payoff over the differential
     would be for inputs that ALREADY fail the proved validators.
     Today's Rust daemon trusts an unproven toml crate for exactly
     this; v2.0 keeps the identical trust boundary (front end
     unproven, semantics proved).
   - Byte-parity is pinned by differential: both directions are
     PURE TEXT (no syscalls), so the differential runs on the host
     GNAT as well as r1.  The error Display format ("TOML parse
     error at line L, column C / snippet / caret / message") is
     fully mechanical and probe-pinned for every class the corpus
     exercises (duplicate keys per context, wrong-type-on-known-
     field incl. serde's "invalid type: integer \`5\`, expected a
     boolean" wording and u16/u32/u64 range messages, escape
     errors, unterminated constructs, trailing garbage).
   - The render direction (to_string_pretty) rules are
     probe-pinned: struct fields in declaration order, scalars
     before sub-tables; BTreeMap keys sorted; empty tables still
     emitted; Option=None omitted, *_Present flags drive this;
     arrays inline when 0-1 elements, multiline with 4-space indent
     + trailing comma when >1; array-of-tables as [[wireguard.
     <n>.peers]] etc.; string quoting tree: control chars (incl.
     tab!) force basic with \t/\uXXXX (UPPERCASE hex) escapes,
     newline content forces multiline basic with the leading-LF
     form, both-quote-kinds content goes single-line """..."""
     (or leading-LF when a newline is also present), quote-only
     content goes literal '...', plain/apostrophe-only goes
     basic "..." — keys use the same tree (bare [A-Za-z0-9_-]+
     non-empty).
   Escape hatch kept open: if the parser misbehaves in practice,
   (b) (SPARK Silver subset parser) remains the recorded fallback;
   the parser is written SPARK-friendly (scanner state, no
   aliasing) so a Silver graduation would not be a rewrite.

2. **Control interface protocol (blocks W5):** **DECIDED (2026-12-08):
   bounded fixed-text netstring framing**, implemented and proved in W5.1
   (`Omnid.Control`). Raw fields carry TOML/comments/secrets without
   escaping; integers use strict L1 decimal grammar. The exact operation
   table and assurance boundary are in `docs/CONTROL-PROTOCOL.md`.
3. **TLS on the interface:** defer unless remote-TCP-without-ssh is a
   real requirement (YAGNI; ssh exists).
4. **Config format compatibility:** keep omnid.conf(5) TOML surface
   byte-compatible in v2.0 (yes — the promise is "one TOML file is
   the entire box").
5. **Whether `omnid` CLI stays one binary with the daemon** — current
   shape: two (omnidd + omnid). Keep two (matches rc.d + privsep).

## 9. Definition of Done — omnid 2.0 (all-Ada)

- [x] Every provable module proved: `gnatprove --level=3` → **4518/4518,
      0 unproved**, no unjustified residual checks.
- [x] Every module with a Rust predecessor has a green golden differential;
      byte-preserving oracle provenance is re-verifiable at tag `v1.6.1`.
- [x] No Rust/Cargo source in the repository or shipped artifact; neither
      tool is required by install.sh or by the 11-host/22-target test program.
- [x] Pledged/unveiled runtime ktrace-verified on r1 (v0.4 standard).
- [x] Boot-cycle convergence ×2 clean, with fresh daemon/watcher records and
      26/26 live control checks after each boot.
- [x] Pentest re-run: 399/399 integration checks, including unprivileged,
      compromised-child, interface, installer, and 3am-reach coverage.
- [x] mdoc man pages, CHANGELOG, README, and installer validated on OpenBSD
      8.0 r1; the deleted-tree installer completed twice with Cargo denied.
- [x] Committed, tagged `v2.0.0`, history intact.

## 10. Appendix

- Analysis of record: `docs/SPARK-FEASIBILITY.md` (verdict §1, decision
  §7/§8, risk §8).
- Core + recipes: `spark-core/README.md` (proof and golden replay;
  lessons 1-5) and `docs/GOLDEN-ORACLES.md` (oracle provenance and
  regeneration).
- Skills (reusable procedures): `spark-proof-spike` (proof tooling,
  17 live-hit pitfalls, proof workflow, OpenBSD target recipe in its
  references) and `differential-oracle-porting` (the verbatim-oracle +
  boundary-corpus method that produced the 20/87/35 suites);
  `omnid-router-ops` covers the box-ops lessons (pf ordering,
  convergence-vs-works, swap/log discipline).
- r1: `root@45.77.111.139` (key `~/.ssh/r1`); build log
  `/root/gnat-build.log`; omnid store `/var/omnid`.
- Proof tooling: dev box only — `apt gnat-13 gprbuild alire` +
  `alr with gnatprove` (13.2.1).
- Every historical finding class this port kills or contains:
  v1.0.1 wrap (proved dead), v1.0.2 traversal/re-fire (contracts),
  v1.0.2 wedge (ladder lemma), v0.13.1 hash lie (hash contract, W1),
  v0.14.0 auth bypass (proved dead, done), v0.13.2 gate logic
  (contracts); the deployment-side classes (v1.0.3 impersonation,
  v1.0.4 syslog forgery) remain empirical — W7's job, forever.
