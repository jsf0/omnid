# omnid SPARK/Ada security audit

## STATUS / pickup guide

- **Audit target:** `/home/joe/workspace/omnid`
- **Revision:** original audit target `86abfe3b35b6bfa037eadcaf06462e80b3e36940` (`master`, tag `v2.0.0`); the continuation started from `33a89b44fcc632aaf5812fed26e4cbedfcc8f1e7` on `fix/security-audit-v2`.
- **Started:** 2026-12-09; live r1 follow-up and the F27 continuation ran through 2026-12-10.
- **Current phase:** **COMPLETE**. The original audit, F1–F26 remediations, the F27 continuation fix, the independent post-F27 live review, F28/F29 remediations, focused regressions, full 22-suite r1 battery, real-installer verification, final scans, and exact baseline restoration are complete.
- **Result:** 31 confirmed findings: **4 HIGH, 14 MEDIUM, 13 LOW**, plus one informational generated-code timing observation. F28/F29 are newly confirmed and remediated in this continuation; F30/F31 remain host/operator remediation items. No CRITICAL finding, omnid authentication bypass, or unauthenticated remote omnid compromise path was established.
- **Method:** exposure × impact ranked system dives; full reads of security-critical traced paths; scoped vulnerability-class passes; existing proof/golden suites plus independent hostile probes. Old v1.x audit results were treated as leads only, not current evidence. The live follow-up used real r1 installation, protocol attacks, compromised-child fixtures, bounded router transactions, process kills, cold-boot verification, and a loopback-only synthetic BGP peering/control-socket fixture.
- **Live-system scope:** the dedicated r1 lab router underwent real `omnid load/commit`, service restarts, PF/interface operations with baseline-derived candidates, process termination, one reboot, and loopback-only bgpd start/reload/reset paths. Synthetic corpus keys and inert baseline content were used; no production credential was exposed, no external BGP session was manipulated, and FIB updates were disabled for the BGP fixture. Final committed configuration and control-token hashes were preserved.
- **Baseline workspace at audit completion:** production sources were unchanged at the audited revision and `FINDINGS.md` was the only untracked path. Subsequent remediation is explicitly maintained on `fix/security-audit-v2`; final verification and commit status are recorded below.

## Remediation priority

1. **F22 first:** stop recursive installer ownership changes over child-writable trees and move privileged installation writes into a root-owned staging island.
2. **Credential and secrecy controls:** F16 (WireGuard PSK rotation), F17 (BGP MD5 reset), and F21 (quoted-key redaction).
3. **Privileged availability/containment:** F1/F2/F5, then the JSON parent/parser defects F7/F8.
4. **State integrity:** F11/F12, followed by event/mutation serialization F10/F13/F14/F15.
5. **Remaining parser, resource-lifetime, and deployment-health issues:** F3/F4/F6/F9/F18/F19/F20/F23.

## Remediation ledger

All 23 findings and the authenticator timing-hardening item are implemented on branch `fix/security-audit-v2`. The entries below describe the remediated behavior; the original finding text is retained above/below as the audit record. Focused regressions use isolated r1 fixtures, record-only helpers, syscall interception, or host differential tests—never live router configuration mutation.

| Item | Implemented remediation | Focused regression evidence |
|---|---|---|
| F1 | Privileged source paths are opened component-by-component with `openat`, rejecting symlink/`.`/`..` components; the opened inode is fstat-validated as regular, single-link, and capped. Helper inputs are copied into root-owned `0700` staging and cleaned after use. | `run_security_privfile.sh`, including final- and parent-symlink, FIFO, hardlink, cap, ownership, and mode fixtures; `run_security_dispatch.sh` verifies staged paths and cleanup. |
| F2 | `IkedShow` uses the same anchored, capped read and additionally requires root ownership and `0600`. The iked writer validates its opened inode before truncation. | Privileged-file matrix plus read-only dispatch composition and successful normal controls. |
| F3 | Every failed-fork arm closes all six pipe descriptors. | Forced `RLIMIT_NPROC=0`: three failures preserve descriptor count `3 → 3`; `/usr/bin/true` positive control passes. |
| F4 | Follow deduplication is a 4,096-entry FIFO/map window; evicted events may legitimately recur. | 4,097 unique fixture events emit, then the evicted first event emits again. |
| F5 | Helpers have monotonic deadlines, bounded output, concurrent stdout/stderr draining, parent+child process-group setup, kill/reap fallback, and 30-second RPC socket deadlines. | Direct `sleep 30` times out in about 206 ms; output caps, normal exits, descriptor counts, and process-group source invariants pass. |
| F6 | Temporary WireGuard/dhcpd RPC JSON arrays are freed after compact serialization. | Alternating RPC peak RSS is 2,436 KiB near the 2,204 KiB ping baseline (baseline leak: 233,384 KiB). |
| F7 | JSON failures release partial trees and duplicate object keys are rejected; replacement frees superseded values safely. | Malformed-input peak RSS returns to valid-baseline range; duplicate rejection and valid controls pass. |
| F8 | JSON parsing uses one owned input string and a 64-container nesting limit instead of recursive whole-document copies. | Depth 64 accepted, 65/5,000 rejected safely, wide 10,000-element input accepted. |
| F9 | Dynamic syslog text is data passed through fixed `%s`; openlog/syslog/closelog is serialized. | `LD_PRELOAD` interceptor verifies fixed format and literal `%s %n %%` data without contacting syslog. |
| F10 | Temporary-name generation is one protected fetch-add. | Structural gate and 1,600-write stress preserve valid final content with no leftover temporary files. |
| F11 | Pending persistence precedes `COMMIT_OK`; pending-write failure engages revert; clear/confirmation requires verified removal; ignored terminal cleanup failures fail closed. | Denied-unlink, successful-removal, and state composition controls pass. |
| F12 | Loads over 1 MiB are rejected before candidate creation; legacy hash failure raises `Hash_Unavailable` rather than an empty identity. | Two oversized-load and candidate-not-written assertions pass. No streaming-SHA claim is made. |
| F13 | Event tail keeps a newest-line ring, caps output at 4,096, and returns immediately for `N=0`. | 4,096/4,097-line and zero-request cases pass. |
| F14 | Append/rotation and tail reads share an exception-safe lock; complaint claiming is atomic. | 1,600/1,600 concurrent events remain unique and parseable; reader-fence structural gate passes. |
| F15 | Candidate loads and secret set/delete use the store mutation lock. | State suite and complete daemon compilation pass. |
| F16 | Every PSK-bearing peer is conservatively reapplied because `wg(8)` exposes presence, not secret equality. | PSK-only rotation now produces delete/add/description updates; keepalive positive control passes. |
| F17/F27 | MD5 reset RPC failure or nonzero exit makes `Apply` return a detailed error and restores the previous artifact. The previous configuration is reloaded and its peers reset where possible; the old artifact remains as durable retry work instead of letting the next audit accept the new hash without a reset. | Mocked failures return `err:<detail>` with exactly one rollback reload/reset pair; `security_bgpd_retry_test` proves two failed attempts remain retryable and recovery succeeds. Live loopback probe: 12/12 with real bgpctl outage/recovery. |
| F18 | Complete TOML parse/diagnostic operations are serialized around legacy shared error state. | 40,000 concurrent diagnostic responses match their baselines without aborts. |
| F19 | TOML nesting is capped at 64 containers. | Depth 64 accepted; 65 and 20,000 reject safely. |
| F20 | TOML failure paths free partial arrays/tables with explicit ownership transfer on attachment. | Malformed peak RSS is 3,456 KiB near the approximately 3,300 KiB valid baseline (baseline leak: 115,240 KiB). |
| F21 | Redaction understands bare, basic/literal-quoted, and tested Unicode-escaped secret keys while preserving `_file` references. | All 23 differential/security redaction cases pass. |
| F22 | Installer stops writers, removes symlink/non-regular entries without following them, rejects hardlinks before ownership changes, rebuilds fresh trees with backups/restore-on-failure, creates root staging, and covers `resolv.conf`. | Isolated valid, hardlink, symlink, FIFO, and top-level-link fixtures preserve external sentinels; static boundary gate passes. |
| F23 | Installer requires restart results, rc checks, both sockets, `omnid status`, and authenticated control status; failure restores previous binaries and exits nonzero. | Static health/rollback gate and multiple real r1 installations with post-install health checks pass. |
| F28 | Installer check files live in a randomized root-only `0700` workspace; the tree helper also rejects symlink paths and shared-writable check parents. | Six isolated tree cases pass; real installer with both historical hostile symlinks passes 4/4 with external canary and all hashes preserved. |
| F29 | DNSSEC anchor sources require no-follow, regular, single-link, capped reads; a fresh service-owned inode is staged in a root-owned non-shared parent and atomically renamed. | Six isolated anchor cases pass; real installs preserve anchor content and pass the existing nonregular suite 3/3. |
| Authenticator | Token comparison uses numeric accumulation rather than data-dependent ghost-counter branching. | 35 functional cases pass; generated-code gate finds no `jne` instructions. This is a specific gate, not a blanket constant-time proof on every platform. |

## Trust boundaries to verify

1. Root operator → root-owned `omnid_control` Unix socket/token → fixed-text SPARK parser/authenticator → daemon JSON call.
2. Root CLI → `/var/omnid/sock` → unprivileged `_omnid` child parsers and transaction engine.
3. `_omnid` child → typed privileged RPC → pledged root parent → exec'd OpenBSD helpers.
4. Root parent → separately revalidating unpledged sysctl setter.
5. Child-writable `/var/omnid` and `/etc/omnid` → root-consumed artifacts, WAL/history/pending files, secret files, and helper input.
6. TOML/JSON/tool output → model validation → generated daemon configuration → root helper execution.
7. Installer/root shell → users, directories, credentials, rc scripts, installed binaries, symlink/non-regular-file handling.
8. SPARK-proved pure core → plain-Ada OS shell; proof claims do not automatically cover deployment, I/O, concurrency, or trust placement.

## Findings index

- **F1 — MEDIUM:** child-mutable path re-open races can wedge the privileged parent; the WireGuard PSK path lacks even the initial file-type gate.
- **F2 — MEDIUM:** `Rq_IkedShow` performs an uncapped root-parent read of a replaceable artifact.
- **F3 — LOW:** `Sys.Run` leaks six descriptors on `fork()` failure.
- **F4 — LOW:** every log-follow connection retains every distinct line forever.
- **F5 — MEDIUM:** privileged helper execution and internal RPC have no deadlines, turning one stuck helper into a full control-plane wedge.
- **F6 — LOW:** WireGuard peer and dhcpd-start RPC array encoding leaks its JSON tree.
- **F7 — MEDIUM:** malformed and duplicate-key JSON inputs leak heap in the privileged parser processes.
- **F8 — MEDIUM:** recursive JSON parsing combines unbounded depth with repeated whole-document copies, enabling stack/CPU exhaustion.
- **F9 — LOW:** dynamic messages are passed to `syslog(3)` as the format string, invoking undefined variadic behavior for `%` conversions.
- **F10 — LOW:** the temp-name counter is not an atomic fetch-add, allowing concurrent same-target writes to collide.
- **F11 — MEDIUM:** commit-confirm state transitions are not fail-safe; a commit can be live with no timer, and confirmation can succeed without disarming it.
- **F12 — MEDIUM:** configurations over the 1 MiB SHA bound silently acquire empty/falsely-equal blob hashes.
- **F13 — LOW:** event-log tail reads fail once the log exceeds fixed 4096-line arrays.
- **F14 — LOW:** event emission and rotation have no inter-task serialization, risking torn or lost audit records.
- **F15 — LOW:** candidate loads and secret mutations bypass the advertised global mutation lock.
- **F16 — MEDIUM:** WireGuard PSK-only changes are treated as already applied, skipping peer updates, verification, and drift.
- **F17 — MEDIUM:** BGP MD5 neighbor-reset failures still produce successful `Apply`/commit results.
- **F18 — LOW:** package-global TOML error state can cross-contaminate concurrent diagnostics.
- **F19 — LOW:** unbounded TOML nesting crashes the parser on roughly 40 KB documents.
- **F20 — LOW:** malformed nested TOML abandons allocated value trees and grows process memory.
- **F21 — MEDIUM:** valid quoted TOML secret keys bypass show/diff redaction.
- **F22 — HIGH:** installer hardlink/symlink handling crosses the root/child filesystem boundary.
- **F23 — LOW:** installation reports success without verifying daemon health.
- **F24 — MEDIUM:** a boundary-valid candidate exhausted a tasked SHA caller's stack.
- **F25 — MEDIUM:** frozen parent hardening broke privileged staging and drift repair.
- **F26 — LOW:** authenticated follow streams could occupy every control worker.
- **F27 — MEDIUM:** after a failed BGP MD5 session reset, the next audit skipped the reset and reported successful repair.
- **F28 — HIGH:** fixed installer check paths in `/tmp` let a local user redirect root writes through a preplanted symlink.
- **F29 — HIGH:** the installer's path-based `_unbound` anchor `chown` can change an external hardlinked inode's owner.
- **F30 — HIGH:** r1 is missing OpenBSD 8.0 errata 005–035, including local-root, resolver, TCP, kqueue, unveil, and PF fixes.
- **F31 — MEDIUM:** Internet-facing SSH permits root login and password/keyboard-interactive authentication.

Detailed entries below are retained in discovery order; identifiers above are canonical.

## Coverage ledger

| Dive | Files / scope | Read tier | Dynamic evidence | Status |
|---|---|---|---|---|
| Inventory | tracked source/docs, revision, module sizes, architecture | inventoried | `pygount`; git identity | complete |
| Control plane | `omnid-controlsrv`, `omnid-control`, `omnid-auth`, CLI forwarding, streaming | full line reads of security-critical paths | control/auth suites; generated-code comparison inspection | complete |
| Daemon/privsep | `omnidd`, `omnid-daemon`, `omnid-proto`, `omnid-privops`, `omnid-privsep`, `omnid-sys`, `omnid-csys`, RPC/JSON codec | full line reads of production paths | standalone JSON probes confirm F7/F8; F1/F2/F3/F5/F6 remain source-derived | complete |
| State/filesystem | store, txn, watcher, event, secrets, lock/WAL/history | full line reads of store/txn/watcher/event/diff/registry | real-primitive probes confirm F11/F12/F13/F14; F4/F10/F15 remain source-derived | complete |
| Parsers/adapters | TOML/JSON/config/model and all nine adapters | full line reads of all nine adapters and traced parser/validator/render paths | TOML depth/RSS probes F19/F20; WireGuard record-only probe F16; BGP mock transcript F17; redaction/parser probe F21 | complete |
| SPARK core | auth/control/redact/history/ladder/net/model/valid/sha256/wgcrypt | full line reads of security-relevant core modules | 4,518 proved checks; 2,524 independent differential cases; 100/100 X25519 vectors | complete |
| Installer/rc | `install.sh`, generated rc scripts, non-regular tests, upgrade and permissions | full installer and relevant rc/test reads | privilege-dropped hardlink and symlink fixtures confirm F22; F23 source-derived | complete |
| Scans | current/history secrets; generic static rules; dependency applicability; final dirty tree | complete | gitleaks 24+24 triaged hits; 17/17 individually clean changed paths; Semgrep 293 rules/141 files/0 findings; no package manifests | complete |

## Confirmed findings

### F11 — MEDIUM: commit-confirm persistence is not fail-safe

**Locations:** `ada/src/omnid-txn.adb:848-913`, especially `860-863` (success event before timer persistence) and `874-879` (pending-write failure returns without a revert); `ada/src/omnid-store.adb:1158-1162` (`Clear_Pending` discards unlink's result and always returns success); confirmation at `ada/src/omnid-txn.adb:924-966`, with rollback/expiry cleanup at `1000-1004, 1047-1050, 1141-1145, 1263-1268, 1311-1315`.

**Reachability and impact:** after `Run_Deploy` has applied and recorded the new config and emitted `COMMIT_OK`, failure to write `pending.json` merely returns a store error. A path-specific failure (for example a directory at `pending.json`, after earlier store writes succeeded) leaves the new config committed and live with no requested auto-revert timer; no revert ladder runs. Separately, `Clear_Pending` reports success even when unlink fails, so `omnid confirm` can emit `CONFIRM_ACK` while the stale deadline remains and later auto-reverts a confirmed change. Ignored cleanup failures can also re-fire the terminal expiry ladder the old fix intended to close.

**Dynamic confirmation:** an isolated r1 fixture used the real `Store.Write_Pending`, `Read_Pending`, and `Clear_Pending`. Running as `_omnid` with a valid readable pending file in a non-writable directory produced `before-present=TRUE clear-ok=TRUE path-exists=TRUE after-present=TRUE`: unlink failure was reported as success and the armed record survived. After making the fixture directory writable, the positive control produced `path-exists=FALSE after-present=FALSE`. The probe did not call the syslog-emitting `Txn.Confirm` wrapper; its source at `omnid-txn.adb:941-957` proceeds directly from this false success to `CONFIRM_ACK`. See `omnid-audit-pending-clear-r1.log`.

**Fix sketch:** treat pending-state durability as part of the transaction, not a post-success accessory. On pending-write failure, immediately run the verified revert ladder to the old blob and return the appropriate failure/revert result; emit `COMMIT_OK` only after the timer is durable. Make clear/unlink return success only for `ENOENT` or confirmed removal, propagate all other errors, and verify the file is absent before emitting confirmation. Add path-specific pending-write and pending-unlink failure injection for commit, confirm, rollback, and expiry.

### F12 — MEDIUM: over-bound blobs get empty and falsely-equal SHA identities

**Locations:** `ada/src/omnid-sys.adb:422-432` refuses input over 1 MiB; `ada/src/omnid-txn.adb:112-121` converts that refusal to `""`; history/WAL at `385-394, 498-503`; status at `1617-1645`; state repair at `1801-1808`; drift prefix slicing at `2052-2059`. The live-state hash path correctly returns an error instead (`ada/src/omnid-registry.adb:548-572`), making the empty-string fallback an inconsistent trust decision.

**Reachability and impact:** the external daemon accepts roughly 4 MiB requests and `Read_Regfile` has no store-size cap. A concrete reachable case is an otherwise tiny valid TOML document with more than 1 MiB of comments: parsing/model state and the live preimage remain small, but the original blob exceeds the SHA wrapper. Two different such committed/candidate blobs both hash to `""`, so `candidate_differs` becomes false. A successful deploy can also persist empty history/blob SHAs, and oversized expected/actual artifacts can turn the fixed 12-character slices into exceptions rather than a controlled error. The claim in the source that the bound is unreachable for config blobs is therefore false.

**Dynamic confirmation:** an isolated r1 probe passed two distinct 1,048,577-byte strings through the real `Sys.Sha256_Hex` and the exact `Txn.Sha` fallback logic. Both hash results were `Ok=FALSE`, both fallback strings had length zero, and `fallback-equal=TRUE`; two small distinct inputs produced distinct hashes in the positive control. See `omnid-audit-hash-bound-r1.log`.

**Fix sketch:** implement a streaming public SHA-256 API and remove the 1 MiB production limitation, or reject over-bound configs/artifacts explicitly before any status/commit/repair path. Never encode hash failure as an ordinary string. Return a typed error and propagate it through history, status, WAL, and state writes; add two different >1 MiB comment-heavy configs and >1 MiB artifact fixtures.

### F13 — LOW: `Event.Tail` exceeds its fixed arrays on ordinary large logs

**Locations:** `ada/src/omnid-event.adb:609-737`. `Count` counts every input line, but only `Lines_A(1..4096)` is populated (`628-657`); the reverse walk uses `1..Count` (`663-665`). `Out_N` is bounded only by the caller's arbitrary `N`, not by `Out_Lines'Length` (`688-715`).

**Reachability and impact:** with more than 4096 log lines—feasible within the 1 MiB active file for ordinary short events—the reverse walk reads outside the initialized/array range. With enough qualifying events and `N > 4096`, the output write also exceeds its array. `N = 0` still emits one event because the `>= N` check occurs after insertion. The daemon's outer handler catches the resulting exception and closes the request, so `omnid log` and authenticated follow fail precisely when their history is most needed.

**Dynamic confirmation:** an isolated r1 probe called the real `Event.Tail` on generated JSONL files. The 4,096-line control returned `ok=TRUE`; 4,097 lines produced `CONSTRAINT_ERROR: omnid-event.adb:665 index check failed`. On a two-line file, `N=0` returned one rendered event (`result-bytes=30`) instead of an empty result. See `omnid-audit-event-tail-r1.log`.

**Fix sketch:** use a ring of the newest at-most-4096 entries, independently cap or explicitly reject excessive `N`, and handle `N = 0` before scanning. Add 4096/4097-line fixtures, `N = 0/4096/4097/u64-max`, and follow recovery checks.

### F14 — LOW: event JSONL append/rotation is unsynchronized across tasks

**Locations:** `ada/src/omnid-event.adb:322-419, 563-604`. There is no protected object/flock around rotation, append, or the one-time `Complained` flag. The daemon starts eight client workers plus watcher and timer tasks (`ada/src/omnid-daemon.adb:821-829`).

**Reachability and impact:** concurrent ordinary events can rotate the same files, rename over one another, or append to different generations; each line's text and LF are separate stream writes (`412-416`), allowing interleaving unless every lower-layer call happens to serialize them. Lost or malformed JSONL undermines the authoritative event stream used to distinguish real events from forgeable syslog. The syslog mirror does not repair that integrity loss.

**Dynamic confirmation:** an isolated r1 probe ran eight real `Event.Append_Rotated` writers, 200 events each, against one file with a 100 MB rotation bound (so rotation could not explain loss). All eight tasks reported append failures; only 336 of 1,600 expected lines remained, just 312 event IDs survived, and 24 retained lines were malformed JSON. This was the append-only control, not a rotation-stress artifact; the validation failure stopped the run before the rotation phase. See `omnid-audit-event-race-r1.log`.

**Fix sketch:** serialize the complete emit/rotate/append operation in a protected event writer (including `Complained`), or use one dedicated event-writer task with a bounded queue. Add concurrent emit+rotation stress and require every generated event exactly once in parseable JSONL.

### F15 — LOW: the global mutation lock does not cover all mutations

**Locations:** `ada/src/omnid-txn.adb:2308-2332` writes candidates without `With_Lock`; `ada/src/omnid-daemon.adb:200-244` and `291-320` write/delete secrets without it. This contradicts the serialization contract stated at `ada/src/omnid-store.ads:152-157`.

**Reachability and impact:** a load can replace the candidate while a commit is reading/applying/recording it, after which the commit writes its older candidate back; concurrent secret set/rm operations can race each other and dependent renders. Combined with F10, same-target temporary-name collisions can turn these races into failed or lost updates. These are root/authenticated operations rather than an unprivileged remote attack, but the resulting committed/candidate and secret state can violate operator intent.

**Fix sketch:** route every candidate and secret mutation through the same bounded `With_Lock`, and define read semantics for status/diff while writes are in flight. Add concurrent load+commit and set+rm/apply tests that assert the final serialized state matches a legal operation order.

### F9 — LOW: `Sys.Syslog` treats dynamic text as a C format string

**Locations:** `ada/src/omnid-csys.ads:396-403` binds variadic C `syslog` with only `(priority, message)`; `ada/src/omnid-sys.adb:894-901` passes `Msg` directly as that parameter. `ada/src/omnid-event.adb:595-603` builds messages from event text/data, and other call sites include helper/exception text.

**Reachability and impact:** C `syslog(priority, format, ...)` interprets `%` conversions. A dynamic message containing `%s`, `%n`, `%p`, or similar therefore reads nonexistent variadic arguments and, for `%n`, may attempt a write through an unintended pointer. This can crash the process or disclose unintended memory into logs. Current direct root-parent log calls are predominantly fixed strings, while rich operator/event text is emitted by the confined child, so the demonstrated security impact is limited and this is not rated as a root-memory disclosure primitive. It is still undefined behavior in a long-lived service and can turn ordinary percent-bearing diagnostics into a child outage.

**Fix sketch:** bind/call `syslog(priority, "%s", message)` with a fixed literal format and the dynamic text as the third argument. Add `%s`, `%n`, `%p`, `%x`, and `%%` fixtures asserting byte-accurate log text and process survival. Protect the global openlog/closelog sequence if concurrent emits are retained.

### F10 — LOW: `Tmpnew_Counter` does not implement an atomic fetch-add

**Locations:** `ada/src/omnid-sys.adb:700-704, 858-864`. `with Atomic` makes the individual read and write atomic, but another task can run between `Slot := Tmpnew_Counter` and `Tmpnew_Counter := Slot + 1`. On a temp-name collision, `Atomic_Write_Inner` at `815-824` unlinks the existing path and retries, even if that path belongs to another live writer.

**Reachability and impact:** the child runs eight client workers plus watcher and timer tasks. Two same-target atomic writes (for example concurrent `secret_set` requests for one name, or a state/artifact write racing a background repair) can receive the same PID/counter name. One can unlink the other's active temporary file, producing failed or lost writes and undermining the atomic-state guarantee. The usual transaction flock reduces some state-path concurrency but does not cover direct secret writes or prove all event/repair callers safe.

**Fix sketch:** use a protected fetch-add (or another genuinely unique per-task component), and never unlink an `EEXIST` path merely because it collided—generate a fresh name instead. Add a multithreaded same-target stress test that forces the interleaving and verifies every caller's final result and cleanup.

### F6 — LOW: RPC array encoding leaks every generated JSON tree

**Locations:** `ada/src/omnid-rpc.adb:100-109`; called for WireGuard `aips` at line 175 and dhcpd `ifaces` at line 190. The ownership contract is explicit in `ada/src/omnid-jsonx.ads:22-25, 124-126`, and `Append` allocates each member at `ada/src/omnid-jsonx.adb:79-85`.

**Reachability and impact:** `String_Array` builds an access-backed `J_Arr`, serializes it, and returns without `Free_Json(A)`. Every WireGuard-peer and dhcpd-start request encoding therefore leaks the array and all its string members in the long-lived child. Ordinary repeated applies cause monotonic child-memory growth; no attacker sophistication is needed, although a compromised child only crashes itself if it does not also exploit a parent-side issue.

**Fix sketch:** bind the rendered text, call `Jx.Free_Json(A)`, and then return the text. Add repeated-encode memory/ownership instrumentation for both call sites. A broader scoped sweep should reject future `Jarrv`/`Jobjv` temporaries that are serialized without an owning return or explicit free.

### F7 — MEDIUM: JSON error and duplicate-key paths abandon allocated nodes

**Locations:** `ada/src/omnid-jsonx.adb:87-94` (`Set` uses `Include` without freeing a replaced reference), `533-624` (object/array parse errors abandon partially built containers), and `664-683` (`Parse_Ok` discards the parsed value without freeing it on `P.Bad` or trailing garbage). These paths are reached by privileged RPC decoding at `ada/src/omnid-rpc.adb:360-365, 631-637` in both the root parent and unpledged sysctl setter (`ada/src/omnid-daemon.adb:410-527`).

**Reachability and impact:** a compromised child can repeatedly send a large valid JSON document followed by trailing garbage. `Parse_Ok` builds the full document and then loses it on the trailing-garbage return. Duplicate keys similarly replace the old reference without releasing it, and nested syntax errors abandon partial containers. The privileged-line cap limits bytes per request but not the cumulative leak across requests, allowing eventual root-parent/setter memory exhaustion and supervisor respawn loops.

**Fix sketch:** make ownership explicit on every return: free partial containers and child values on every parse-error arm, and free the completed value before either `Parse_Ok` failure return. Reject duplicate keys during parsing (matching the store's stated format contract) or free the replaced value safely; rejecting them is less error-prone. Add repeated malformed/duplicate/trailing-garbage probes against parent and setter with stable-RSS assertions.

### F8 — MEDIUM: JSON nesting and whole-input copying enable stack/CPU exhaustion

**Locations:** `ada/src/omnid-jsonx.adb:281-298, 300-415, 417-520, 522-662`. Every `Skip_WS`, string-body, number, and `Parse_One` call converts the entire `Unbounded_String` to a fresh `String`; `Parse_One` recursively calls itself for each nested array/object with no depth counter.

**Reachability and impact:** the privileged parent and setter accept up to 1 MiB per RPC line (`ada/src/omnid-daemon.ads:9`, used at `ada/src/omnid-daemon.adb:416, 483`). A compromised child can send deeply nested arrays to exhaust the process stack, or a broad array to force quadratic copying/CPU consumption. This occurs before `Decode_Req` can reject the shape and before `Privsep.Validate` can help. The external daemon's larger JSON cap makes the same algorithmic problem available to root-originated requests, but the security-relevant path is the compromised-child-to-root-parent boundary.

**Fix sketch:** impose a small explicit nesting cap (and enforce it during cleanup as well), index the normalized buffer without re-copying it per token, and prefer iterative container parsing. Add deep-nesting, wide-array, and arbitrary-byte robustness corpora with wall-clock and memory bounds.

### F5 — MEDIUM: no privileged-helper or internal-RPC deadline exists

**Locations:** `ada/src/omnid-sys.adb:276-285, 378-414` drains both helper streams to EOF and then waits with no deadline; `ada/src/omnid-privops.adb:43-77` opens the RPC connection without `Set_Socket_Timeouts` and performs blocking write/read calls; `ada/src/omnid-daemon.adb:575-611` relies on that same protected RPC for its parent-liveness ping; `ada/src/omnid-daemon.adb:1009-1011` leaves the supervisor in blocking waits.

**Reachability and impact:** any helper that stops closing stdout/stderr or never exits blocks `Sys.Run`; F1 supplies concrete attacker-controlled ways to reach that state with FIFO-consuming helpers. The root parent is then stuck inside its serial loop. The child worker remains in the protected `Client.Call`, the timer task cannot complete its ping, and the supervisor continues waiting for the parent rather than respawning it. Thus the documented parent-liveness recovery handles process death but not a live-wedged parent. Unbounded helper output also has no byte cap, although concrete helper-specific amplification requires separate evidence.

**Fix sketch:** implement concurrent stdout/stderr draining with `poll(2)`, explicit output caps, and a wall-clock deadline that terminates and reaps the helper on expiry. Add bounded internal RPC read/write timeouts and a supervisor watchdog that kills a parent which has not answered a liveness request within a deadline. Test a helper that sleeps, one that emits over-cap output, and the F1 FIFO case; require respawn and a successful status/audit afterward.

### F1 — MEDIUM: child-mutable path re-open races can wedge the root parent

**Status:** source-confirmed at this revision; isolated runtime reproduction is still required. The finding does **not** claim arbitrary root filesystem access.

**Primary locations:**

- `ada/src/omnid-privsep.adb:128-142` — `Valid_Regfile` performs a standalone `lstat`, returns a Boolean, and leaves later consumers to reopen the same path by name.
- `ada/src/omnid-privsep.adb:254-255, 285-299, 331-363, 392-400` — pf, WireGuard key, dhcpd, unbound, bgpd, WLAN, and resolver requests rely on that pre-check. The WireGuard PSK arm at lines 298-299 checks only `Valid_Path`, not even `Valid_Regfile`.
- `ada/src/omnid-privsep.adb:763-789, 862-887, 896-943` — those names are subsequently passed to `pfctl`, `wg`, `dhcpd`, `unbound-checkconf`, or `bgpd`, which open them independently.
- `ada/src/omnid-privsep.adb:1023-1071` — WLAN/resolver paths are rechecked only before a separate blocking `Read_File_Capped` open (`ada/src/omnid-sys.adb:573-629`).
- `ada/src/omnid-sys.adb:1028-1069` — iked writes use separate `lstat`/`stat`/`open` operations; the `EEXIST` fallback at lines 1050-1054 opens with `O_TRUNC` and no no-follow/fstat validation.

**Reachability:** the documented attacker is a compromised `_omnid` child. That uid owns/writes `/var/omnid`, including the artifact/tmp directories, and can issue the same typed RPCs as `Omnid.Privops`. Directory write permission is enough to rename or replace even a root-owned file entry.

- For `Rq_WgSetPeer`, a FIFO at a lexically valid PSK path passes lines 298-299 directly; no race is needed before root `wg(8)` tries to read it.
- For the `Valid_Regfile` consumers, the child swaps a validated regular file for a FIFO/symlink after `lstat` and before the consumer's independent open.
- For iked writes, after the parent's unlink, a child can plant a symlink before `O_EXCL`; the `EEXIST` fallback then follows that link with `O_TRUNC`. Pledge/unveil limits targets to paths the parent can write, but that still includes sensitive locations such as `/var/unbound/db`, `/var/db`, and `/etc/resolv.conf`.

**Impact:** a planted FIFO can block the single privileged-parent request loop indefinitely, taking all privileged operations and the parent-liveness path with it; planted files survive restart. Symlink races also create constrained confused-deputy reads/writes within the parent's veil. The child already has broad network-misconfiguration capability by design, so this is triaged as a privileged availability/containment failure, not as a new arbitrary-root-code-execution primitive.

**Fix sketch:** stop passing names in child-writable directories directly to privileged consumers. Copy content through a race-resistant, nonblocking, no-follow open plus `fstat` regular/owner/mode checks and an explicit size cap into a root-owned `0700` staging directory outside `/var/omnid`, then invoke helpers only on that staged file. Apply `Valid_Regfile` to PSK paths as a necessary pre-check, but not as a sufficient race fix. Remove iked's unchecked `O_TRUNC` fallback; recreate only in the root-owned staging directory and revalidate the opened descriptor. Add deterministic swap/FIFO tests for every path-consuming RPC.

### F2 — MEDIUM: `Rq_IkedShow` performs an uncapped root-parent read

**Locations:** `ada/src/omnid-sys.adb:631-677` (`Read_Regfile` reads to EOF without a byte cap), called by `Iked_Artifact_Read` at `1087-1105`; exposed by `ada/src/omnid-privsep.adb:990-1004`.

**Reachability and impact:** `Iked_Artifact_Read` checks only that the path is regular, not that it remains root-owned or within a safe size bound. The child can rename the root-owned artifact aside and plant an arbitrarily large regular file at the same path. The root parent then reads and buffers the entire file before the child-side 16 MiB response cap can help. A compromised child can therefore drive root-parent memory exhaustion without winning a race.

**Fix sketch:** use a race-resistant regular-file open with a hard 64 KiB cap (matching `Rq_IkedTest`/`Deploy`) and verify root ownership and `0600` on the opened descriptor. Treat over-cap, owner, type, and read failures as loud errors. The root-owned staging/island design in F1 closes the replacement race as well.

### F3 — LOW: `Sys.Run` leaks all six pipe descriptors on `fork()` failure

**Location:** `ada/src/omnid-sys.adb:301-319`.

**Reachability and impact:** the three pipe pairs are successfully created before `C_Fork`. When `C_Fork` returns `< 0`, lines 318-319 return immediately without closing `Out_Fds`, `Err_Fds`, or `Sync_Fds`. Under process/fd resource pressure, each failed helper launch therefore leaks six descriptors in the long-lived privileged parent, accelerating the outage and preventing recovery. A compromised child can repeatedly request helper-launching RPCs once resource pressure exists.

**Fix sketch:** close both ends of all three pairs in the `Pid < 0` arm before returning. Add an injected-fork-failure regression test that measures descriptor count before/after repeated failures.

### F4 — LOW: log-follow state grows without bound and suppresses future duplicates forever

**Locations:** `ada/src/omnid-cli.ads:52-57` (unbounded `Seen_Maps.Map`); `ada/src/omnid-cli.adb:443-492`, especially `475-479` (every emitted line is inserted and no entry is ever removed). The state persists for the entire loops at `ada/src/omnid-cli.adb:494-509` and `ada/src/omnid-controlsrv.adb:368-389`.

**Reachability and impact:** follow is explicitly designed to stream indefinitely. Every distinct event line is retained for the life of the local CLI process or root `omnid_control` service worker, so normal long-running collectors cause monotonic heap growth. A line identical to one seen earlier is also suppressed even when it is a genuinely new event, rather than merely overlap from the polling window. Exploitation requires the authenticated/root interface, so this is an availability/correctness finding rather than an unauthenticated DoS.

**Fix sketch:** replace content-keyed global deduplication with a bounded overlap cursor (ideally an event sequence number) or a small bounded LRU tied to the maximum poll window. Test both stable memory over many unique lines and re-emission of a legitimate repeated event outside the overlap window.

### F16 — MEDIUM: WireGuard PSK changes are treated as “already applied”

**Locations:** `ada/src/omnid-wg.adb:860-901` resolves the desired PSK value, but `Peer_Matches` at `921-933` compares only `Live.Psk = Want.PsK_Present`; `Apply_One` at `1085-1092` skips the delete/re-add whenever that predicate is true; `Verify` at `1393-1438` uses the same predicate. `secret_set` merely stores the new file and says dependents re-resolve at the next commit/repair (`ada/src/omnid-daemon.adb:200-244`), so it does not provide an independent application mechanism.

**Reachability and impact:** rotate a peer's embedded `preshared_key`, or rewrite a referenced `preshared_key_file`, without changing the peer public key, allowed IPs, endpoint, keepalive, or description. The resolved `Want.Psk` changes, but both old and new configurations have `PsK_Present = True`. The existing kernel peer therefore compares as matched: no `Wg_Peer_Del`/`Wg_Peer_Add` request is issued, and verification can still return success. The committed configuration or secret store then names a new PSK while the kernel continues using the old one indefinitely; ordinary drift output also contains only live PSK presence, not an applied secret version. This silently defeats credential rotation and can prolong use of a compromised key. It is a security-control integrity failure on an authenticated/root configuration path, not a remote key-recovery primitive.

**Dynamic confirmation:** `/home/joe/.hermes/cache/scratch/omnid-audit-wg-psk-probe-r1.log` records an isolated r1/GNAT-16 run of the real adapter with record-only helper callbacks and source hashes matching this checkout. A PSK-only change produced `ok=TRUE del=0 add=0 descr=0`; `Verify` then returned `ok=TRUE` and `Drift` returned `[]`. The positive-control keepalive change produced `del=1 add=1 descr=1`, proving that the mocked update path was live. The probe used `/tmp/omnid-wg-psk-audit-v2`, synthetic corpus keys, no real secret, no service control, and no router helper execution.

**Fix sketch:** do not use kernel-reported PSK presence as proof of secret equality. Track a digest/version of the desired PSK and of the last successfully applied PSK per interface/peer, and force a peer delete/re-add whenever they differ. Embedded values and file contents must both participate; advance the applied version only after the helper succeeds. A simpler conservative fix is to reapply every PSK-bearing peer on every commit/repair, with explicit documentation that live verification cannot compare secret content. Add mock-helper tests proving that embedded-value and file-content-only rotations each issue a peer update and that helper failure cannot be reported as success.

### F17 — MEDIUM: BGP MD5 session-reset failure still produces a successful commit

**Locations:** `ada/src/omnid-bgpd.adb:749-799` identifies changed MD5 peers after reload, but every `Neighbor_Reset` failure is only sent to syslog; the loop and `Apply` then return success. `Verify` at `819-860` checks only the generated artifact and whether some bgpd process is running, not whether the changed sessions were reset.

**Reachability and impact:** after an MD5 key/password rotation, the new secret is installed in the artifact and bgpd is signalled. If `bgpctl reset <peer>` fails or returns nonzero, the existing session can remain up with its previous TCP-MD5 state—the source comment itself says the reset is required for the change to take effect. The failure is explicitly non-fatal, the artifact matches, and the process check passes, so commit/audit can report convergence while the old authentication secret remains operational. A transient helper error therefore becomes a silent failed credential rotation rather than a rollback or persistent drift condition.

**Dynamic evidence:** the isolated r1 `run_bgpd.sh` suite passed its 73-line golden transcript, which explicitly records `a.md5_reset_fail=ok` and `a.md5_reset_err=ok` after mocked reset attempts (`ada/tests/out/ada-bgpd.txt:45,48` on r1). This confirms that both a nonzero reset result and an RPC error still produce successful `Apply` results. It does not establish the exact post-failure state of a real BGP session; no live BGP session was manipulated.

**Fix sketch:** treat RPC failure or a nonzero reset exit as transaction failure, not a log-only event; ensure the revert path restores and resets the old peer state as well. Persist any per-peer convergence work that cannot be verified synchronously so later audit/repair retries it. Add nonzero and RPC-error `Neighbor_Reset` mocks and assert that `Apply` fails rather than returning `Ok`; also test successful revert/reset behavior.

### F18 — LOW: TOML error reporting uses shared mutable package state

**Locations:** `ada/src/omnid-toml.adb:789-812` stores every failure in the package-global `The_Fail`; `Wrap_Header_Fail` also mutates it at `2046-2058`; `Parse` reads it after unwinding at `3424-3448`.

**Reachability and impact:** the daemon runs eight concurrent client workers. Two failing `Toml.Parse` calls can interleave between `Fail_At`, exception unwinding, and `Format_Error`, causing one request to receive the other request's position/message or a corrupted wrapped message. Successful parses do not consult this record, and invalid input does not become valid, so this is diagnostic cross-request interference rather than a validation bypass. It can still mislead an operator during incident recovery and demonstrates that this parser is not task-safe.

**Fix sketch:** make failure state part of each parse invocation and pass it through the parser call chain, or temporarily serialize the entire `Parse` operation with a protected lock until that refactor is practical. Add concurrent distinct-error stress tests that require every response to match its own sequential baseline.

### F19 — LOW: unbounded TOML recursion crashes on modestly sized nested documents

**Locations:** recursive array parsing at `ada/src/omnid-toml.adb:1582-1613, 1944-2024`, inline-table recursion at `1631-1727`, and recursive cleanup at `935-966`; no depth counter or nesting limit exists.

**Reachability and impact:** an authenticated configuration load can supply deeply nested arrays under an ignored top-level key. In the isolated r1 probe, depth 10,000 succeeded, but depth 20,000 terminated with `Illegal instruction (core dumped)` for both a syntactically complete nested array and an unterminated one. The complete document is only about 40 KB, well below the external request cap. In the real service this is a root/authenticated availability input, not an unprivileged network attack, but a modest malformed document can crash the standalone parser process instead of returning a controlled error.

**Dynamic evidence:** `/home/joe/.hermes/cache/scratch/omnid-audit-toml-depth-r1.log`; source hashes matched the audited checkout and the probe used no daemon/service operations.

**Fix sketch:** enforce a small nesting limit during parsing, before recursive descent, and make cleanup safe at that same bound. Add valid and invalid fixtures immediately below/above the limit and test the actual daemon worker, not only a standalone parser.

### F20 — LOW: malformed nested TOML abandons allocated value trees

**Locations:** `Parse_Array` allocates its `Val_Ref` before recursively parsing members (`ada/src/omnid-toml.adb:1588-1613`), and `Parse_Inline` does the same at `1631-1727`. `Parse_Document` receives a child only after `Parse_Value` returns (`2301-2303`). If nested parsing raises `Parse_Fail`, the outer partial value is not attached to `R`; `Parse` can therefore free only the document root at `3431-3436`, not the abandoned nested chain.

**Reachability and impact:** repeated malformed authenticated loads cause monotonic process-heap growth. The isolated r1 comparison over 1,000 depth-100 parses measured 2,992 KiB maximum RSS for the valid baseline versus 20,112 KiB for malformed nesting (`/usr/bin/time -l`, recorded in `/home/joe/.hermes/cache/scratch/omnid-audit-toml-memory-r1.log`). The path requires authenticated configuration input, so this is rated below the privileged-parent JSON leak, but it is a direct resource-exhaustion primitive in the long-lived parser process.

**Fix sketch:** give every allocated value an owner before parsing its children, and free partial arrays/inline tables on every exception exit. Add repeated malformed nested/inline fixtures with stable-RSS assertions; the depth cap in F19 reduces but does not replace correct ownership.

### F21 — MEDIUM: valid quoted TOML keys bypass secret redaction

**Locations:** `spark-core/src/omnid-redact.adb:29-50` recognizes only an unquoted key token, and `76-84` redacts only when that classifier matches; `ada/src/omnid-txn.adb:157-174` is the production show/diff wrapper. The TOML key scanner accepts quoted keys and `Map_Wg_Section`/`Map_Wg_Peer` then process their decoded names, so the semantic and output layers disagree.

**Reachability and impact:** TOML permits `"private_key" = ...`, `'preshared_key' = ...`, and quoted `wpakey` forms. These are valid configuration assignments, not comments or unknown fields. `Txn.Redact_Secrets` returns their complete lines verbatim, exposing private keys, PSKs, and WPA secrets through ordinary `omnid show`/`diff` and authenticated control responses. An operator using a valid alternate TOML spelling can therefore leak credentials into a terminal, captured transcript, or log collector despite the stated guarantee that these values cannot pass through unredacted. The output channel is authenticated/root-facing, which limits the blast radius but does not satisfy the secrecy contract.

**Dynamic confirmation:** `spark-core/bin/omnid_core redact` left double-quoted private/PSK and single-quoted WPA lines byte-for-byte unchanged in `/home/joe/.hermes/cache/scratch/omnid-quoted-secrets.redacted`. Independently, the real r1 TOML parser accepted the quoted private-key assignment and set `Private_Key_Present = TRUE` (`omnid-audit-quoted-key-r1.log`). Only synthetic public corpus keys were used.

**Fix sketch:** teach the classifier the TOML quoted-key grammar (both basic and literal quotes, with diff markers and optional whitespace) while keeping `private_key_file` and other reference fields unredacted; alternatively canonicalize semantically before display, but never at the cost of losing raw diff fidelity. Add double/single-quoted, no-space, indented, and `+`/`-` diff-marker cases, and assert raw secret counts are zero and `<redacted>` is present.

### F22 — HIGH: the installer follows child-planted hardlinks and symlinks outside the managed tree

**Locations:** `install.sh:93` recursively chowns the child-writable `/var/omnid` and `/etc/omnid` before any seed validation. The seed safety helper at `install.sh:5-12` is applied to the list at `224-227`, but that list omits `resolv.conf` itself. The later operations at `319-327` chmod that path and, when `[ ! -f ]` succeeds, copy the child-writable `resolv.conf.seed` through it. Parent directories are also not required to be real non-symlink directories before writes/ownership changes (`77, 217, 223, 393-398`). The existing non-regular regression covers only `artifacts/iked.conf` (`tests/installer-nonregular.sh:8, 50-67`).

**Reachability and impact:** `/var/omnid` is deliberately `_omnid`-writable. On every installer run, a compromised child can hardlink an external file into that tree; the recursive chown then changes the external inode's owner. Hardlinks need no symlink handling and bypass every `prepare_artifact_path` check. Independently, before an upgrade the child can replace `artifacts/resolv.conf` with a symlink. The line-323 `chmod` follows that link to an arbitrary target and changes its mode. If the link is dangling, the guard at lines 324-326 copies attacker-controlled seed bytes through it and creates the target as root. A concurrent replacement between the guard and copy also creates an overwrite race for an existing target. A symlinked `artifacts`, `secrets`, or `log` directory similarly redirects later writes/chown/chmod outside the intended tree. Unlike F1, these operations are not bounded by pledge/unveil. The result is a privilege-boundary escape from the child account to arbitrary root file ownership/mode changes and file creation, with raced overwrite potential; a follow-up install/upgrade is required, and this audit does not claim a demonstrated arbitrary-command-execution chain.

**Dynamic confirmation:** in a privilege-dropped r1 fixture, `_omnid` successfully hardlinked a root-owned external file into the managed-tree analogue; the installer-equivalent recursive chown changed that external file from `root:wheel` to `_omnid:_omnid` (`omnid-audit-installer-hardlink-r1.log`). A second isolated fixture executing the exact unchecked primitives changed a symlink target from `0644` to `0600`, then used a dangling artifact symlink to create `new-target` containing `child-controlled-seed` with mode `0600` (`omnid-audit-installer-symlink-r1.log`). No production artifact was touched.

**Fix sketch:** never run recursive chown/chmod over a child-writable tree. Stop the daemon before changing ownership, move the existing tree aside under `/var` using root-only operations, and create a fresh root-owned staging island with explicitly constructed directories/files; carry forward only expected regular content after lstat, ownership, and single-link checks, then restore the intended ownership without following links. Include `resolv.conf` in the non-regular preparation, immediately revalidate every final entry with lstat semantics rather than `[ -f ]`, and reject symlinks for every ancestor (`/var/omnid`, `artifacts`, `secrets`, `log`). Checking alone is insufficient while the child can replace entries: stage writes in a separate root-owned `0700` island and atomically install entries after the daemon is stopped. Extend the non-regular matrix to every seed path, hardlinks, dangling links, parent-directory symlinks, and sentinel content/mode/owner preservation.

### F23 — LOW: installation reports success without verifying daemon health

**Locations:** `install.sh:417-424` enables both services, runs `rcctl restart omnid 2>/dev/null || true`, restarts the control listener, and then prints `installed` and `start with: omnid status` without executing a readiness or status check.

**Reachability and impact:** a new daemon binary that fails to start is silently accepted, potentially leaving the enabled control listener without a functioning backend and the router without omnid's convergence/safety tasks. The control listener's restart return code alone is also not a durable readiness check when a background process can fail immediately after launch. The administrator receives a success message despite a failed or degraded upgrade, delaying restoration of the intended control plane.

**Fix sketch:** remove the `|| true`, capture every restart result, and require post-restart `rcctl check`, socket/readiness checks, and a successful `omnid status` plus authenticated control status before printing success. On any failure, restore the saved `*.previous` binaries and restart/verify that generation, or leave a conspicuous failed-install state with actionable logs. Add a deliberately broken-binary upgrade test.

## Live r1 findings after the baseline remediation

### F24 — MEDIUM: a boundary-valid candidate exhausted a tasked SHA caller's stack

**Locations:** `spark-core/src/omnid-sha256.adb` and the tasked `Sys.Sha256_Hex` caller. The original task body copied the complete caller string into a one-million-byte local `Blob`, then copied it again into the SPARK one-shot `Sha256_Hex` input. The normal transaction loader deliberately admits `Sys.Max_Hash_Input = 1 MiB`, so this was reachable with a valid size-boundary candidate rather than an over-limit input.

**Dynamic evidence:** on r1, a 216-byte baseline candidate served as the healthy control. Loading the 1,048,339-byte candidate `/root/pentest-v2/lim/small.toml` succeeded, but the next `omnid status` exited 3 and the supervisor logged another child respawn. The real candidate was `/etc/omnid/omnid.conf.candidate`; its SHA-256 was `f94593736e73772b3c1edc344a3b033381125bbfdb20e41f394919bf92f6b286`. Scratch markers initially made JSON lifetime look plausible, but the large/small A/B and the tasked regression isolated the actual resource defect. No JSON/RPC patch was made on that rejected hypothesis.

**Impact:** a locally authenticated configuration load can leave a persistent, admitted candidate that crashes status/audit workers and repeatedly invokes supervisor recovery. The installer correctly rolled back when its new health gate encountered this generation, but management-plane availability was impaired until the candidate was removed or the binary fixed. PF forwarding state was not shown to be erased by the crash.

**Fix and verification:** the tasked implementation now validates the same 1 MiB bound, hashes full 64-byte blocks incrementally, constructs only the final one/two padding blocks, and emits the digest from the resulting state. The SPARK block compressor is exposed for that bounded caller, which reuses the existing digest renderer; no larger limit or unbounded streaming API was introduced. `security_sha_test` passes the known `abc` vector, every padding length 0–129, the exact 1 MiB input, and over-limit rejection. On the installed daemon, the exact-boundary candidate returned the correct digest with child PID `79948` unchanged, and the 1,048,639-byte candidate failed with `config exceeds the 1 MiB blob identity bound` while leaving the prior candidate unchanged.

### F25 — MEDIUM: frozen parent hardening broke privileged staging and drift repair

**Locations:** `ada/src/omnid-sys.adb`, `Openat_Path` and `Harden_Parent`. The no-follow traversal opened `/` before walking path components, but the production parent's frozen unveil admitted only the omnid data roots. After the SHA crash was fixed, normal repair exposed this independent defect as `FAILED at stage validate: parent rejected: privileged source read failed`; a baseline commit also reported that auto-revert had failed.

**Dynamic evidence:** the first anchored-traversal regression then aborting with status 134 prevented a false "fixed" claim. Its ktrace showed the anchored reads and staged write succeed, followed by `PLDG fchmod, "fattr", errno 1 Operation not permitted`. Thus the parent pledge needed one additional, specific operation for the already-required staged-file `fchmod`; the initial unveil defect and the subsequent pledge defect were separate observations.

**Impact:** the hardened privileged parent could not reliably read and stage its own managed artifacts. Normal commits and running-drift repair could fail closed, and the real installer rolled back the unhealthy generation. This is a management-plane availability/recovery defect, not evidence of a path-validation bypass: the unsafe open-of-root failed under unveil rather than escaping it.

**Fix and verification:** traversal now starts at the trusted `/var/omnid` anchor for descendants of that root and at `PRIV_STAGE_DIR` for staging descendants. Every descendant still uses component-wise `openat`, `O_NOFOLLOW`, and descriptor `fstat` validation. The parent pledge adds only `fattr`. `security_hardened_stage_test` passes parent hardening, anchored staging under frozen unveil, and content round-trip; the existing regular/FIFO/symlink/parent-symlink/hardlink/over-cap privileged-file matrix also remains green. The real installer subsequently succeeded, `omnid check` returned a valid candidate, normal baseline commits succeeded, and final status reports live equals committed.

### F26 — LOW: authenticated follow streams could occupy every control worker

**Locations:** `ada/src/omnid-controlsrv.adb`, authenticated request dispatch and `Stream_Log_Follow` completion paths. Before the gate, each accepted authenticated follow could park one of eight workers indefinitely; enough followers could starve ordinary authenticated status requests even though the daemon itself remained healthy.

**Fix and verification:** a protected follower counter admits at most four concurrent follows, reserving half the pool for bounded operations. Excess followers receive `omnid-control: too many concurrent log follows (maximum 4)`, and both normal and exceptional stream exits release the reservation. `run_control_follow.sh` now includes ordinary status during a follow, status after client disconnect, listener survival, and eight saturating followers with a six-second status bound. It passed along with the live control suite: status remained available during follow, disconnects were survived, wrong tokens were denied without operator output, and the token hash was preserved.

## Continuation live r1 finding

### F27 — MEDIUM: a failed BGP MD5 reset was skipped by the next repair

**Locations:** `ada/src/omnid-bgpd.adb`, `Apply`'s artifact-write/reload/`Changed_Md5_Peers` sequence and the F17 error return. At the prior revision, a reset RPC/nonzero failure returned an error only after the new artifact had already been written and bgpd reloaded. On the next `audit --fix`, `Current` therefore equaled the newly generated artifact: `Artifact_Changed` was false, the reset block was skipped, and repair could return success.

**Live reproduction:** the continuation used a committed loopback-only fixture with router ID `127.0.0.1`, AS 65001, neighbor `127.0.0.2`/AS 65002, `fib_update = false`, and `listen on 127.0.0.1`. No external peer or route table was touched. `bgpctl neighbor 127.0.0.2 clear` returned zero as the positive control. Renaming `/var/run/bgpd.sock.0` into the root-only evidence directory made `bgpctl show summary` fail and kept that control path unavailable during two repair attempts. After synthetic secret A was rotated to B, the first audit returned 1 with `session reset failed ... No such file or directory`; the artifact SHA changed from `0346d345…` to `6fffb41c…`. The second audit returned **0** while the socket was still unavailable, printed `bgpd drift : false` and `fixed : yes`, and status reported `live == committed: true`. Restoring the socket made the same explicit neighbor reset return zero immediately. The pre-fix transcript is retained as `/root/bgp-live-probe.red-f27.log` on r1.

**Impact:** an MD5 credential rotation can be present in the artifact while the required session reset has never occurred. The first error is accurate, but the next ordinary repair suppresses the remaining work and tells the operator that convergence was restored, potentially leaving an established session on the previous credential indefinitely. This is a credential-rotation integrity failure on an authenticated management path, not an unauthenticated BGP attack.

**Fix and verification:** reset failure now restores the previous artifact, reloads it, and attempts to reset every changed peer back to the previous session state. It returns a detailed `rotation remains pending` error; rollback reset failures are logged and do not convert the result to success. Leaving the old artifact in place makes the next repair regenerate/reload the desired artifact and retry the reset. `security_bgpd_retry_test` was RED on the old code (`second_error=false`, no old-artifact restoration or rollback operations) and is GREEN after the fix: both persistent-outage attempts fail with old-artifact restoration and old-config reload/reset, then clearing the outage applies the new generation. The ordinary BGP security suite and the 77-line differential pass with exactly one reviewed rollback reload/reset pair normalized for each failing case. The real installer preserved the config/token hashes and installed an omnidd binary matching the rebuilt artifact. The fixed live probe passed **12/12**: both outage audits returned 1, generation A's SHA was identical after both attempts, the third audit after socket recovery returned 0 and converged on generation B, and cleanup restored the original baseline. A status of `live == committed: true` after restoring generation A is valid—the committed config still names the same secret path—and is not used as the failure discriminator; repeated nonzero repairs until the real reset succeeds are.

## Hardening observations / informational

- **Authenticator timing claim:** the emitted host `omnid__auth__ct_equal` machine code contains a byte-comparison `jne` back through additional loop work, so the source-level claim of a data-independent instruction shape is not true at this revision. The control socket is inside a root-owned `0700` directory and also checks root peer credentials, so there is no demonstrated unprivileged token oracle; this is hardening/documentation debt, not an authentication bypass. Use a reviewed constant-time primitive where practical and include generated-code inspection in release checks. The same review found the X25519 `cswap` branch-free with respect to its swap bit.

## Rejected candidates

- **Empty management network list:** `Cfg.Check` accepts `[management] protect=true, ports=[22], nets=[]`, and `Pf.Generate` emits `from {  }`. An isolated `pfctl -n -v -f <fixture>` on r1 rejected that exact generated rule with `management.pf:8: syntax error`, so the normal validate-before-load path fails closed rather than installing a match-none or permissive management rule. This is not a lockout vulnerability. Rejecting an empty list in `Cfg.Check` would still provide a clearer, earlier diagnostic; the fixture and output are in `/tmp/omnid-wg-psk-audit-v2/management.{out,pf}` on r1.
- **Remaining one-shot SPARK SHA caller:** production `Pf.State_Hash` and registry combined hashes both call the remediated incremental `Sys.Sha256_Hex`. The residual whole-message `Omnid.Sha256.State_Hash_Hex` is referenced only by the standalone `omnid_core` test driver, not a production daemon path. No additional tasked-stack finding was filed.
- **bgpctl grammar false lead:** the probe initially used `bgpctl neighbor clear 127.0.0.2` and received a syntax error. OpenBSD 8.0's manpage/parser require `bgpctl neighbor 127.0.0.2 clear`, which is exactly what `Rq_BgpdNeighborReset` emits. The corrected idle-neighbor control returned zero, so this was harness error, not a production CLI defect.

## Baseline audit verification ledger

- **Repository identity:** audited `master` at `86abfe3b35b6bfa037eadcaf06462e80b3e36940`, tag `v2.0.0`. Production sources were not edited; the final `git status --short` is `?? FINDINGS.md` only. Audit-generated GNAT binder intermediates were scanned and removed.
- **Source inventory:** 45,733 Ada code lines reported by pygount (including tests and proof harnesses); 56,610 physical lines in the explicitly enumerated production/test source set.
- **SPARK proof:** `alr -n gnatprove --level=3 -j16 --timeout=120` completed from `spark-core` with **4,518 checks proved, 0 unproved, across 10 units**. This is evidence for the proved runtime-check properties, not for deployment or security-policy correctness.
- **Host SPARK suites:** `run_auth.sh`, `run_bgpd.sh`, `run_control.sh`, `run_dhcpd.sh`, `run_diff.sh`, `run_model.sh`, `run_sha256.sh`, `run_unbound.sh`, and `run_valid.sh` exited zero. `run_net.sh` was stopped/skipped on a missing old-oracle corpus key; `run_rbidx.sh` exited 97 on a missing `rollback_ref.json` key. The overall suite runner therefore correctly retained a nonzero result. These are not reported as full-suite passes.
- **Independent core differential:** `omnid_core_independent_probe.py` passed **2,524/2,524** cases against Python IP/prefix/IPv6 and rollback arithmetic oracles, including strict malformed forms and full-width unsigned values. This supplements, but does not rewrite, the incomplete golden results.
- **Screened r1 Ada suites:** the selected fixture-based suites were mostly green. `run_privsep.sh` had one parity failure; line-by-line triage found its sole mismatch was a hash of live `pfctl -sr` output, while the strict-grammar divergences and other lines passed. This is classified as fixture nondeterminism, not a security regression or a clean full-suite pass. `run_ktrace_live.sh`, `run_control_live.sh`, and `run_sys.sh` were excluded because of their live-system side effects.
- **Targeted probes:** real-code isolated probes confirmed JSON F7/F8, pending-state F11, hash-bound F12, event-tail F13, event-concurrency F14, WireGuard F16, mocked BGP F17, TOML F19/F20, redaction F21, and installer F22. Logs are under `/home/joe/.hermes/cache/scratch/omnid-audit-*.log`; probe sources are preserved in the same scratch area.
- **WireGuard cryptography:** 100/100 fresh random private keys matched Python `cryptography` public-key results, in addition to the project RFC vector. Generated r1 `cswap` code was branch-free with respect to its swap bit. No X25519 correctness finding was filed.
- **Gitleaks:** history and current-tree scans each returned **exit 1 with 24 `generic-api-key` hits**. All were triaged: 18 in `ada/tests/txn_corpus.txt`, five in `ada/w4_privsep_test.adb`, and one identifier-shaped match in `spark-core/src/omnid-model.adb`. The historical hits map to the same checked-in test/public-corpus material; no deployed credential was established. The final explicit changed/untracked-path scan was **17/17 clean with no scanner errors**. The background wrapper's own exit zero was not mistaken for the scanner verdict; the appended `EXIT=1` was used.
- **Semgrep:** `auto` completed with **293 rules, 141 files, zero findings, and zero errors** (`EXIT=0`). Ada files received generic/multilanguage coverage, not a comprehensive Ada-specific security ruleset; manual review, SPARK proof, and targeted probes remain the substantive Ada analysis.
- **Dependency applicability:** no Python requirements/lockfiles, Node/Go manifests, or production Rust/Cargo sources exist in this revision. The Alire manifests declare GNATprove tooling, not a production third-party library dependency set; a generic package-CVE scan would not provide meaningful coverage of the Ada code.

## Baseline limitations at audit completion

- **Source-derived findings:** F1, F2, F3, F4, F5, F6, F10, F15, F18, and F23 do not have full production-process runtime reproductions. Their source paths and reachable consequences are documented, but no invented dynamic confirmation is attached. F1 explicitly still needs deterministic privileged-parent swap/FIFO tests.
- **BGP impact boundary:** F17's mocked golden evidence confirms that reset failure/RPC error still returns success; the exact state of a real post-failure BGP session was not tested.
- **Concurrency coverage:** F14's append-only control failed decisively before the rotation phase, so no separate rotation-stress result is claimed. F18's concurrent diagnostic interleaving was not dynamically reproduced.
- **Golden coverage:** missing pre-v2 reference material prevented complete Net and rollback-index replay. Independent Python oracles were used instead of recording the Ada implementation as its own reference.
- **r1 identity:** remote `git` was unavailable (`ksh: git: not found`). Six security-critical source files matched the audited checkout by SHA-256, but the entire remote checkout was not proven identical to the commit.
- **Review scope:** production trust boundaries and security-critical paths received priority; test harnesses were selectively screened/read and exercised, not all given production-grade line-by-line review. This was a targeted audit, not exhaustive fuzzing or a mathematical proof of the plain-Ada OS shell.
- **Live-system scope:** no live configuration mutation, service-control attack, real credential, or production secret was used. Standalone/fixture results are not represented as live-router exploit demonstrations.

## Remediation verification ledger

- **Focused r1 security suite:** `run_security_event.sh`, `run_security_sys.sh`, `run_security_syslog.sh`, `run_security_json.sh`, `run_security_toml.sh`, `run_security_privfile.sh`, `run_security_dispatch.sh`, `run_security_state.sh`, `run_security_follow.sh`, `run_security_wg.sh`, and `run_security_bgpd.sh` all passed. Installer tree fixtures and the static health/boundary gate also passed. Subsequent review regressions added and passed parent-symlink `openat` coverage, parent-side process-group/deadline cleanup, event reader locking, and event ordering.
- **Post-remediation SPARK proof:** `alr -n gnatprove --level=3 -j16 --timeout=120` reports **4,567 total checks: 4,536 prover results plus 31 flow checks, zero unproved, across 10 units**. The first modified-tree run exposed nine new redaction obligations; explicit decoded-key bounds discharged them and the differential suite remained green.
- **Post-remediation host SPARK suites:** `run_auth_machinecode.sh`, `run_auth.sh`, `run_bgpd.sh`, `run_control.sh`, `run_dhcpd.sh`, `run_diff.sh`, `run_model.sh`, `run_sha256.sh`, `run_unbound.sh`, and `run_valid.sh` all exited zero. `run_net.sh` remained explicitly skipped for its old-oracle corpus miss; `run_rbidx.sh` remained exit 97 for its missing rollback oracle key. Overall runner exit 1 therefore reflects those known coverage limits, not a failed runnable case.
- **Changed-path secret gate:** every changed file was enumerated and scanned individually with gitleaks: **73/73 clean**, with no scanner errors. The whole-tree scan again returned the same 24 baseline `generic-api-key` matches in the same three paths and no new path/rule pairs; their synthetic-corpus/identifier triage is retained above.
- **Changed-path static scan:** explicit Semgrep discovery over all changed targets completed with **297 rules, 73 targets, zero findings, zero errors, EXIT=0**. A forced unknown-extension experiment was rejected as evidence because it misclassified Ada/Markdown as OCaml and produced parser errors plus two `/tmp`-in-report false positives. Ada security semantics are still primarily established by manual review, compilation, tests, and GNATprove.
- **Syntax/lint/diff checks:** new Python files pass AST parsing and Ruff fatal-error rules; installer ksh syntax checks pass; `git diff --check` passes.
- **Screened full r1 Ada suite:** 22 fixture-based suites ran. Twenty passed in the main run; `run_privsep.sh` and `run_wg.sh` then passed complete integrated reruns after narrowly scoped oracle handling. The final WireGuard transcript permits only 32 exact additional PSK operations and the reviewed first-peer add-failure target. Privsep normalizes only the live `pfctl -sr` SHA after validating `code=0` plus a 64-hex digest on both sides; its four strict-grammar divergences remain separately asserted. BGP permits exactly two reset-failure errors and event permits exactly the `N=0` empty-tail correction. `run_ktrace_live.sh`, `run_control_live.sh`, and `run_sys.sh` were excluded as live-mutating; the 11 security suites ran separately and passed.
- **Baseline remediation commit:** `f3e24f63894e9862ca5811787b9d4532364fd154` records the original 23 remediations and their report on `fix/security-audit-v2`. The subsequent release commit adds live findings F24–F26, their fixes/regressions, and the live verification ledger below.

## Live r1 verification ledger

- **Scope and source identity:** the target was the current all-Ada v2 deployment on r1, not the historical Rust implementation. The work started from `fix/security-audit-v2` at `f3e24f63894e9862ca5811787b9d4532364fd154`. At deployment verification, all nine changed/new implementation and regression files matched the local checkout by SHA-256, and installed `omnidd`, `omnid`, and `omnid_control` exactly matched their rebuilt r1 artifacts.
- **Installer behavior:** the first real installation failed its post-install health check, restored the previous binaries, and preserved the committed configuration. After the fixes, real `ksh install.sh` runs succeeded. No successful installation was inferred from compilation or service process presence alone.
- **Daemon protocol/resource battery:** 52/52 checks passed, covering malformed framing and JSON, duplicate keys, deep nesting, request and secret limits, numeric edges, rollback/commit argument types, 64-way valid concurrency, five slow clients, child socket-FD stability, and final convergence. EOF without a newline, invalid UTF-8 normalization, and some invalid `log n` values selecting defaults were recorded as tolerated behavior, not mislabeled as exploits.
- **Compromised-child battery:** 47/47 corrected live checks passed. They covered history-index traversal, hostile pending state, managed-artifact and secret FIFOs, hostile WAL entries, event-log tampering/restoration, rogue pf artifact repair, validation FIFOs, external hardlinks, and parent-directory symlinks. Candidates used inert committed-baseline content; the valid WireGuard FIFO case failed in three seconds with `READ_NOT_REGULAR` and verified auto-revert. Initial false alarms from inactive-adapter healing, canonical-quarantine expectations, and a relative secret path were explicitly triaged as harness errors.
- **Redaction and isolation:** 10/10 checks passed with zero raw synthetic-key occurrences in live `diff` or authenticated `config` output, strict TOML depth boundaries, denial of state/token/control/socket access to a fresh unprivileged user, no setuid omnid executable, and removal of that user.
- **Race/recovery/secrecy:** 20/20 checks passed across six watcher/commit race rounds, a 12-commit flood, child and setter replacement, and a traced WireGuard commit. `ifconfig wg9` proved that the secret-using path executed. No synthetic key appeared in kdump `ARGS`/`EXEC`/`NAMI`/`CALL` channels or the syslog mirror.
- **Focused and live suites:** all 13 focused security suites passed. `run_ktrace_live.sh` passed four checks, including its forbidden-exec positive control and zero production pledge violations. `run_control_live.sh` passed 26 checks, including token integrity, wrong-token denial, follow availability, stale-socket handling, and final authenticated status.
- **Integrated r1 battery:** the final complete `ada/tests/runall.sh` rerun exited **0** and printed `ALL-SUITES-GREEN`. All 22 fixture-based suites passed in that single run, including the full privsep differential, its four strict-grammar divergences, the 1 MiB recorded-bound divergence, and control-follow saturation. Live-mutating ktrace/control suites were run separately as recorded above.
- **Cold boot:** one `/sbin/reboot` was performed after recording committed-config/token hashes and a boot marker. The first fresh SSH response had PID 1 at 39 seconds; the rc runfile and daemon socket were newer than the marker. The post-boot checker passed 14/14 checks: preserved hashes, fresh events, healthy services, converged status, clean audit, authenticated status, wrong-token denial, outbound TCP, DNS, and parseable event JSONL. A whitespace error in the checker's original `EVENT_LINES` manifest field was corrected and the checker rerun against the same boot; no second reboot or hidden failed check was used.
- **Host/proof gates:** all ten runnable host SPARK suites passed. GNATprove exited zero with 4,567 total checks—4,536 prover results and 31 flow checks—with zero unproved across ten units. Its remaining messages are warnings, not unproved obligations.
- **Final scans:** the report-inclusive changed set passed gitleaks **10/10** with no scanner errors. Semgrep completed with **51 rules, 10 targets, zero findings, EXIT=0**. `git diff --check` also passed.
- **Evidence and cleanup:** 458 root-only files under `/root/pentest-v2` (50.2 MiB) and the installer-owned rollback backups were retained as evidence. The raw control-token backup, engagement-created crash cores, instrumented daemon/source copies, temporary key/candidate fixtures, and cold-boot manifest were removed. Older pre-engagement cores were not deleted. Omnid's transaction history and quarantine were preserved as audit evidence. Final checks found no test secret, hostile WAL entry, pending transaction, traversal fixture, probe user, or WireGuard test interface.
- **Final router state:** after cold boot, PF was enabled, candidate equaled committed, live equaled committed, both rc services were healthy, and the committed configuration still had SHA-256 `faf8bd7caa28bb2f44c5a97f1b16794e3633e605b5a9c30dbfa3ff984d474174`. The restored baseline commit was seq 4348 with state hash `21f15fa5c67aed4f48689e95be3315e320956879c192c7bd0c4e0533abf20f98`.

## F27 continuation verification ledger

- **Observed live stack and intelligence:** r1 ran OpenBSD 8.0 GENERIC.MP#2 with errata `001_ppp`, `002_nsd`, `003_aesgmac`, and `004_video`; OpenSSH 10.6/LibreSSL 4.4.0 was the only exposed base service beyond local omnid. Fresh `cve_refresh.py` runs completed with no source errors or truncation: zero matching records in the 30-day queries and seven historical candidates across OpenBSD 8.0/bgpd/OpenSSH/unbound/dhcpd/iked/WireGuard. Those seven affected obsolete releases/components or absent services and did not supply a current exploit; testing proceeded from implementation hypotheses rather than CVE absence.
- **Source and deployment identity:** seven security-critical source files initially matched local/r1 SHA-256 exactly; all nine final committed paths also match. After the fix, the real installer exited zero and preserved the committed-config and control-token hashes. Because the full battery subsequently rebuilt `ada/bin/omnidd-ada`, the real installer was run once more after that battery. The final installed `omnidd` SHA is `b0a1dbbf…`, identical to the final rebuilt artifact; CLI/control binaries also match their rebuilt artifacts. The fixed BGP suite and both live suites were rerun against this final installed generation.
- **Focused F27 gates:** `run_security_bgpd_retry.sh` proved RED on the prior adapter and GREEN after remediation. `run_security_bgpd.sh` passes, including the new retry regression, and `run_bgpd.sh` passes 77 transcript lines with only the two exact rollback-pair normalizations. The fixed loopback live battery passed 12/12, with working positive controls and baseline restoration after every run.
- **Continuation probe hygiene:** the two initial harness failures were documented as wrong `bgpctl -s` usage and wrong neighbor-command/socket spellings, not product results. The final probe uses `bgpctl show summary`, `bgpctl neighbor 127.0.0.2 clear`, and `/var/run/bgpd.sock.0`, all confirmed against OpenBSD 8.0 source/manpages and live controls. Evidence is root-only under `/root/pentest-v2-continuation`; no production secret or external peering was used.
- **Consolidated verification:** the complete r1 `ada/tests/runall.sh` exited 0 with `ALL-SUITES-GREEN` across all 22 suites. All 13 focused r1 security suites and ten runnable host SPARK suites passed. GNATprove reported 4,567 checks—4,536 prover plus 31 flow—with zero unproved across ten units. Live ktrace passed 4/4 with zero production pledge violations; live control passed 26/26.
- **Final scans:** all nine report-inclusive staged paths passed gitleaks individually; Semgrep completed with 293 rules, nine targets, zero findings; Ruff, local/remote shell syntax checks, and `git diff --check` passed. No independent reviewer is claimed; review was adversarial main-conversation self-review plus these tests/scans.
- **Exact restoration and cleanup:** the first baseline restores exposed that disabled bgpd retains its last artifact. The original `6cfbd87b…` artifact was therefore reconstructed through a disabled omnid candidate (no listener/FIB action), using the prior backup's synthetic password only through stdin. The original TOML was then restored and the temporary secret removed. Final seq 4360 has live and recorded state hash `21f15fa5c67aed4f48689e95be3315e320956879c192c7bd0c4e0533abf20f98`, committed SHA `faf8bd7c…`, candidate equals committed, clean audit, healthy rc services, outbound TCP and DNS. No bgpd process/socket, test secret/candidate, uploaded helper, or pending transaction remains. Root-only continuation evidence comprises 43 files/29,631 bytes under `/root/pentest-v2-continuation` (mode 0700); installer backups and omnid history remain as evidence.

## Residual limits after live remediation

- Live production installation, service restarts, bounded router transactions, process kills, and one cold boot were performed on the dedicated r1 lab router. The unhealthy-generation installer run exercised real health-gate rollback, but this was not an exhaustive drill of every possible corrupt-binary or failed-upgrade mode.
- Isolated harnesses and the live batteries establish the tested production paths and interleavings only. This was a targeted live pentest, not exhaustive fuzzing, a mathematical proof of the plain-Ada OS shell, or a claim that every production race is impossible.
- WireGuard still cannot compare PSK content through `wg(8)`; the remediation deliberately reapplies every PSK-bearing peer. `Verify` cannot prove secret equality.
- F27's live fixture exercised real bgpd start/reload, an idle loopback neighbor, real bgpctl success/failure/reset paths, artifact rollback, and repair recovery. No established external peering session was manipulated, so session-state impact is source/fixture-supported rather than an external-peering packet-level demonstration.
- The authenticator gate targets generated conditional `jne` branches on the tested toolchain. It is not an unqualified proof of constant-time execution on every platform.
- Net and rollback-index golden coverage remains limited by missing pre-v2 oracle material. Independent baseline differential evidence is retained, but missing golden cases are not counted as passes.
- The 1 MiB load cap and 64-container parser limits are deliberate fail-closed compatibility changes. SHA now processes that bounded input incrementally in the tasked caller, but this is not a general unbounded streaming API or a claim of unbounded safe parsing.
- EOF-without-newline acceptance, invalid UTF-8 normalization, and default handling of some invalid `log n` values remain documented compatibility observations. No security impact or specification violation was established for them.

## Independent post-F27 live review (2026-12-10)

This pass independently reran the deployed generation on r1 before editing it. All 81 production files in `ada/src`, `spark-core/src`, the release build script, and both installer scripts matched the local/r1 SHA-256 manifests; installed `omnidd`, `omnid`, and `omnid_control` also matched the rebuilt r1 artifacts. The pre-remediation revision was `4f8d307006a84702a5ed66fea6e55ca552e20387`.

The live batteries passed **198/198** checks: 67 authenticated-control, 52 daemon protocol/resource, 49 compromised-child, 10 redaction/unprivileged-isolation, and 20 race/recovery checks. Recovery after every batch restored committed SHA `faf8bd7caa28bb2f44c5a97f1b16794e3633e605b5a9c30dbfa3ff984d474174` and live/recorded state hash `21f15fa5c67aed4f48689e95be3315e320956879c192c7bd0c4e0533abf20f98`. Fresh Semgrep coverage completed with 293 rules/156 targets/zero findings; gitleaks reproduced the same 24 synthetic-corpus/identifier matches and no new path or rule. The new findings below were found by manual trust-boundary review and live probes, not by those generic scanners.

### F28 — HIGH: fixed `/tmp` installer check files permit a root-file clobber

**Pre-remediation locations:** `install.sh:114-115` passed `/tmp/omnid-install-var.check` and `/tmp/omnid-install-etc.check` to `rebuild_child_tree`; `install-tree.sh:35,40` opened the caller-selected path twice with root shell redirection. `/tmp` is world-writable and the names are fixed.

**Reachability and impact:** any local user who can create either name before root runs the installer can plant a symlink to an arbitrary root-writable target. The installer follows the link and truncates/writes the target with `find` output. A zero-entry result silently truncates it. This can destroy boot, authentication, firewall, or application configuration. The demonstration establishes arbitrary root-file truncation/overwrite, not arbitrary attacker-selected content or command execution.

**Live RED evidence:** an `_omnid`-owned `/tmp/omnid-install-var.check` symlink pointed to a synthetic root-owned `0600` canary. The real `rebuild_child_tree` returned success while the canary changed from 30 bytes with SHA `68744b987214c6609deef111fa7240520f0daf44737ebd7148954d7211f5fd2d` to zero bytes with the empty-file SHA `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`. No production file was targeted.

**Remediation:** `install.sh` now creates a randomized `0700` root-only `_install_work` and places both check files inside it, cleaning that directory on success and failure. `rebuild_child_tree` additionally refuses symlink check paths and any check parent that is not a real root-owned, non-group/other-writable directory. The permanent RED regression failed on the old helper by truncating the canary; after remediation all six isolated tree cases pass, including the new shared-`/tmp` refusal.

### F29 — HIGH: `_unbound` can hardlink the DNSSEC anchor to an external inode

**Pre-remediation locations:** `install.sh:52-63` generated into `/var/unbound/db/root.key` and ran `chown _unbound:_unbound` on that path. The directory is deliberately `_unbound`-writable for RFC5011 updates; live ownership was `/var/unbound` root-owned and `/var/unbound/db` `_unbound`-owned.

**Reachability and impact:** a process with the `_unbound` identity can hardlink `root.key` to an external same-filesystem inode before an install/upgrade. The root installer then changes the external inode's owner. A symlink also crosses the path-based ownership boundary. This is the same external-inode class as F22 but at a different service-account boundary and before the F22 tree rebuild runs. The demonstrated impact is owner modification; arbitrary command execution was not claimed.

**Live RED evidence:** `_unbound` planted a hardlink between `db/root.key` and a synthetic root-owned `0600` canary. The exact production primitive `[ -f "$DB/root.key" ] && chown _unbound:_unbound "$DB/root.key"` changed both directory entries from `root:wheel` to `_unbound:_unbound`; the external canary's inode number and content remained unchanged, isolating the ownership effect.

**Remediation:** `tools/install_unbound_anchor.py` opens an existing anchor with no-follow/nonblocking semantics, requires a regular single-link inode with a 1 MiB cap, and refuses unsafe sources. It writes or generates only in the root-owned `/var/unbound` staging parent, normalizes the fresh descriptor to `_unbound`/`0600`, and atomically renames the new inode over the directory entry. It never chowns an attacker-selected existing inode. The dynamic regression was RED because the helper was absent, then passed **6/6**: valid-anchor preservation, hardlink refusal with external owner/content intact, symlink refusal, bounded FIFO refusal, shared-staging-parent refusal, and mocked missing-anchor generation.

### F30 — HIGH: r1 has 31 pending OpenBSD 8.0 errata, including a local-root fix

**Observed state:** `syspatch -l` contained only `001_ppp`, `002_nsd`, `003_aesgmac`, and `004_video`; `syspatch -c` listed `005_dbupdate` through `035_pfafto` as pending. The official OpenBSD 8.0 errata page independently lists those 31 pending updates.[1]

**Security relevance:** this is not a claim that every pending patch is exploitable in the committed configuration. It includes a documented local root exploit through the vnode-pager/`kbind(2)` reference-count race, plus fixes for the libc stub DNS resolver, TCP SACK/SYN-cache/reassembly handling, unveil, kqueue, pty/vnode operations, and PF.[1][4] Omnid directly relies on unveil, kqueue, PF, DNS, and long-lived network-facing TCP operation, so host patch posture is part of its actual security boundary. Errata 008/031/034 require FQ-CoDel, NAT-state insertion, or TCP scrub paths respectively; the live `pfctl -v -sr` output showed no matching queue/NAT/scrub rules, so those specific packet exploits were not claimed. No global IPv6 address was present on `vio0`, limiting the present external IPv6 DAD/PF paths.

**Behavioral TCP confirmation:** a single self-identified invalid SSH session was left half-open after the server sent FIN. Its tuple `45.77.111.139:22 ↔ 96.242.114.181:45931` remained `FIN_WAIT_2` for more than 665 seconds (over ten minutes). The official errata 029 patch changes the erroneous 16-hour timeout to ten minutes, matching the observed vulnerable behavior.[2] The control was then closed. Errata 033 separately fixes peer-segment refreshes of closed `FIN_WAIT_2` connections; that distinct behavior was not fuzzed.[3]

**Safety boundary and fix:** no kernel-crash, use-after-free, packet-corruption, or local-root PoC was run. Patch the host through the normal signed `syspatch`/kernel-update process and reboot under an operator-approved maintenance window, then rerun network and omnid health checks. The pending list alone is version/configuration exposure; the timed TCP control is the only behavioral confirmation in this finding.

### F31 — MEDIUM: public SSH permits password-based root attack surface

**Observed state:** effective `sshd -T` output included `PermitRootLogin yes`, `PasswordAuthentication yes`, and `KbdInteractiveAuthentication yes`; PF passes IPv4 and IPv6 TCP from any source to `(egress)` port 22, and the public IPv4 listener was reachable. Root SSH keys are used for administration, but password and keyboard-interactive paths remain enabled. No password guessing or credential attack was performed.

**Impact and fix:** this exposes the highest-value account to online password attacks and makes any root password compromise sufficient without a second factor. Prefer `PermitRootLogin prohibit-password`, disable password and keyboard-interactive authentication, restrict omnid management networks to actual administrative sources, and retain an out-of-band recovery path before applying those changes. This is a hardening/configuration finding, not an omnid authentication bypass.

### Independent review limitations

- The 198 checks are the exact rerun totals, not a claim of exhaustive fuzzing. They supplement the earlier full source reads and remediation suites; they do not prove the absence of every race or parser defect.
- F28/F29 used synthetic canaries in isolated paths. F30 used primary vendor evidence and one bounded TCP behavior control, not destructive kernel exploitation. F31 is effective-configuration evidence only.
- The secondary CVE refresh returned 18 historical candidates with no truncated NVD queries. Four Ubuntu enrichment URLs for obsolete unrelated CVEs returned 404, so that run is `PARTIAL`; CNA records and the complete official OpenBSD errata/patch pages were available and drove the applicable conclusions. No relevant WireGuard-tools, dhcpleased, or ntpd CVE candidate was returned by those queries.

### Independent remediation deployment verification

- The independent pre-remediation `ada/tests/runall.sh` completed with `ALL-SUITES-GREEN` across all 22 suites. The only production changes after that run were installer/helper files; no Ada or SPARK source changed.
- The final 82-file local/r1 production manifest matched exactly. Isolated gates passed 6/6 tree-security and 6/6 anchor-security cases. The real installer with both historical hostile check symlinks passed 4/4: canary preservation, committed-config/token/anchor-content preservation, exact installed/rebuilt binary identity, and healthy services/audit/convergence/authenticated control. The existing two-install nonregular regression then passed 3/3.
- Final installed/rebuilt SHA pairs remained `b0a1dbbfd1cd8cd3b36f89621059fc025b7617fb23e8b710d6fcf09aae69950e` for omnidd, `a8a152a33ffd4b1886e56d9cb504b55f87e4ae4dc09fff571699efd5bdb217df` for the CLI, and `06b5522c8a35cbcc485211561cd565ee55f1d7d0c563f5ffc26d1ed15accc6b4` for omnid_control.
- Final r1 checks showed clean audit, candidate equals committed, live equals committed, matching original live/recorded state hash `21f15fa5c67aed4f48689e95be3315e320956879c192c7bd0c4e0533abf20f98`, healthy rc services and authenticated control, working outbound TCP and DNS, and no probe user, wg9 interface, pending transaction, test secret, historical check symlink, or fixture canary. The raw independent control-token backup and temporary upload helpers were removed; root-only logs and configuration evidence remain under `/root/pentest-v2-independent`.

## Sources

[1] https://www.openbsd.org/errata80.html — OpenBSD 8.0 Errata
[2] https://ftp.openbsd.org/pub/OpenBSD/patches/8.0/common/029_tcpfinwait.patch.sig — OpenBSD 8.0 errata 029
[3] https://ftp.openbsd.org/pub/OpenBSD/patches/8.0/common/033_tcpfinkeep.patch.sig — OpenBSD 8.0 errata 033
[4] https://ftp.openbsd.org/pub/OpenBSD/patches/8.0/common/014_kbind.patch.sig — OpenBSD 8.0 errata 014
