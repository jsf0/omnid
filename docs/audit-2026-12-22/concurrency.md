# omnid concurrency and synchronization audit — 2026-12-22

## Scope and verdict

- **Target:** `/home/joe/workspace/omnid`, HEAD `b5b3ba0f9fd1b6cf43a9b55b48733dadc1b6e4cc` (verified with `git rev-parse HEAD`).
- **Result:** **6 confirmed findings**: 1 HIGH, 3 MEDIUM, 2 LOW. Three additional items are hypotheses, not counted as confirmed.
- **Audit style:** read-only production source audit. No source files, installed binaries, live configuration, or services were changed. Findings are source-derived unless a command below explicitly says otherwise.
- **Important distinction:** atomic replacement of an individual file does not make a multi-file transaction or a write-then-path-RPC sequence atomic. The findings below trace the actual readers and writers rather than treating `Atomic_Write` as a global lock.

## Findings index

| ID | Severity | Finding |
|---|---|---|
| C1 | HIGH | Validation uses shared fixed pathname(s), so concurrent checks/commits can validate different configuration bytes than the caller intended. |
| C2 | MEDIUM | The global store mutex is a replaceable pathname, not a stable lock object; replacement while locked permits concurrent critical sections. |
| C3 | MEDIUM | Duplicate daemon startup is not an exclusion boundary; startup recovery can run concurrently before the later bind fails. |
| C4 | MEDIUM | SIGTERM can arrive after a generation fork but before `Server_Pid` is published, orphaning the new generation. |
| C5 | LOW | Status/diff/config/debug-hash read multiple store files without a common snapshot, allowing mixed-generation answers. |
| C6 | LOW | A persistent daemon `accept` error causes an unthrottled accept/log loop. |

## C1 — HIGH: shared validation temp paths can validate the wrong configuration

### Evidence

- `ada/src/omnid-txn.adb:1590-1610`: `Txn.Check` reads the candidate and calls `Reg.Validate` directly; it does **not** use `Store.With_Lock`.
- `ada/src/omnid-registry.adb:296-360`: `Reg.Validate` passes the same `Tmp_Dir` to PF, DHCP, Unbound, and BGP validation. `Validate_Prepared` does the same at `ada/src/omnid-registry.adb:368-403`, and is called by the commit path at `ada/src/omnid-txn.adb:583-586`.
- Fixed final names are used by:
  - `ada/src/omnid-pf.adb:178-186`: `Tmpdir & "/validate.conf"`, followed by `Pf_Validate(P)`.
  - `ada/src/omnid-dhcpd.adb:335-342`: `Tmpdir & "/dhcpd-validate.conf"`, followed by `Test(P)`.
  - `ada/src/omnid-unbound.adb:391-402`: `Tmpdir & "/unbound-validate.conf"`, followed by `Test(P)`.
  - `ada/src/omnid-unbound.adb:271-290`: native files are staged as `Tmpdir & "/unbound-file-" & name`.
- Those paths really are consumed by the privileged side, not merely written for show:
  - `ada/src/omnid-privops.adb:296-307` and `330-332` send path-bearing PF/DHCP/Unbound test RPCs.
  - `ada/src/omnid-privsep.adb:714-729`, `899-915`, and `928-942` stage/read those paths in the parent.
  - `ada/src/omnid-sys.adb:1375-1387` performs the privileged source read before invoking the helper.
- The daemon has eight workers (`ada/src/omnid-daemon.adb:896-904`) and dispatches them through `Handle_Client` at `ada/src/omnid-daemon.adb:766-780`. `Check` is reachable through `Dispatch_Checked` at `ada/src/omnid-daemon.adb:163-164`.

### Concrete interleaving

1. Worker A reads candidate X and writes X to `/var/omnid/tmp/validate.conf`.
2. A issues `PfValidate` for that path; the parent starts staging/reading it.
3. Worker B reads candidate Y (or a commit prepares Y) and replaces the same final path with Y using `Sys.Atomic_Write`.
4. The parent reads Y and returns its validation result to A. A can therefore record X as validated even though X was never the bytes checked by the parent.

`Privops.Client_T` serializes RPC calls (`ada/src/omnid-privops.adb:37-95`), but B's local write is outside that protected call. `Sys.Atomic_Write` gives each temporary `.tmpnew-*` file a unique name and prevents partial final files; it does not prevent a later writer from replacing the final pathname before the parent opens it.

### Impact

A validation gate can accept or reject the wrong configuration. A subsequent apply uses the caller's prepared artifacts, so an invalid X can be applied after a successful validation of Y, or a valid X can be rejected spuriously. The direct trigger is concurrent authenticated `check`/`load`/`commit` activity; the same shared namespace is also used by commit and repair validation.

### Fix sketch

Use a per-invocation immutable staging directory or a unique final leaf tied to a transaction ID plus a protected unique counter. Prefer passing content rather than a child-writable pathname to the privileged validator. Alternatively, hold a validation-specific mutex across write -> RPC -> parent staging -> helper completion, and clean up only that invocation's files. Add a two-task deterministic test that pauses the parent between the child's write and its read and proves that A cannot observe B's bytes.

## C2 — MEDIUM: replacing `/var/omnid/lock` breaks the global mutation mutex

### Evidence

- `ada/src/omnid-store.ads:72-76` places `Lock` at `/var/omnid/lock`.
- `ada/src/omnid-store.adb:1315-1340`: `With_Lock` opens that pathname directly with `C_Open(O_Rdwr or O_Creat)` and immediately applies `flock`. There is no no-follow open, `fstat` type/link/owner check, or stable inode identity check.
- The directory is child-writable in the documented threat model (`DESIGN.md:196-198`); `Store.Ensure` also manages its mode at `ada/src/omnid-store.adb:110-126`.
- The separate history-retention implementation demonstrates the safer pattern: `tools/history_retention.py:248-270` opens the lock with `O_NOFOLLOW` and requires a regular single-link file before `flock`.

### Concrete interleaving

1. Task/process A opens lock inode L1 and holds its exclusive flock.
2. A writer with access to `/var/omnid` renames a new file over the `lock` directory entry, producing inode L2. A's open descriptor still refers to L1.
3. Task/process B opens the pathname, obtains L2, and successfully takes an exclusive flock on L2.
4. A and B are now both in their supposedly serialized critical sections. Unlinking L1 does not revoke A's lock, and locking L2 does not exclude A.

This can happen between tasks in one daemon as well as between daemon generations or the root history helper. A symlink is another way to make the direct `C_Open` follow an unintended target, but regular-file replacement is sufficient; no symlink is required for the race.

### Impact

The claimed global serialization at `ada/src/omnid-store.ads:152-164` and `DESIGN.md:61-63` is not guaranteed. Concurrent commit/rollback/audit-repair and history retention can interleave history sequence allocation, blob/index writes, WAL, pending, committed, candidate, and state updates. The root helper can also disagree with the daemon about which inode it is locking.

### Fix sketch

Use a lock object that cannot be replaced by the child: preferably a lock file in a root-owned, non-child-writable directory, or a stable directory descriptor opened once and locked. Open with `openat`/`O_NOFOLLOW`, require a regular single-link file with the expected owner, and never unlink/replace the lock pathname while it may be in use. Add a test that replaces the pathname while another task holds the lock and proves that the second caller cannot enter.

## C3 — MEDIUM: duplicate startup can run recovery twice before bind rejects one child

### Evidence

- `ada/src/omnid-daemon.adb:825-836` checks for an existing socket, connects to it if possible, and otherwise unlinks it. The actual bind is much later at `ada/src/omnid-daemon.adb:880-887`.
- Between those operations, startup performs migration and recovery at `ada/src/omnid-daemon.adb:838-844`.
- `ada/src/omnid-txn.adb:1518-1585`: `Crash_Recovery` lists and unlinks WAL entries and calls `Revert_Ladder`; it has no `Store.With_Lock` wrapper. Its deployment writes history, committed, candidate, and state at `ada/src/omnid-txn.adb:503-541`.
- The later bind failure is handled only by exiting at `ada/src/omnid-daemon.adb:883-887`; it does not undo recovery already performed.

### Concrete interleaving

1. Children A and B start with no usable socket. Both observe the absent socket at lines 825-836 and skip the duplicate exit.
2. A leftover WAL exists. Both enter `Crash_Recovery` before either reaches the bind at line 883. Both can list/unlink the same WAL and start `Revert_Ladder` without a common mutex.
3. A binds successfully; B's bind fails and B exits. A has already served, while B's concurrent recovery/deployment side effects have already occurred.

A related stale-socket interleaving is possible: one child unlinks a path after another child has bound a new listener, allowing the pathname and the listening inode to diverge.

### Impact

Two generations can perform crash recovery or migration concurrently, causing duplicate deployments, history/state/WAL races, and live configuration changes even though only one child will ultimately serve clients. This is most reachable during overlapping supervisor/manual starts or recovery from an orphaned generation.

### Fix sketch

Make startup a single exclusive critical section before duplicate detection, migration, and recovery. Bind/listen before performing recovery side effects, and handle stale-socket removal under that same exclusion. Track the child PID in the server parent so a dead parent cannot leave an untracked child generation.

## C4 — MEDIUM: SIGTERM publication race can orphan a new daemon tree

### Evidence

- `Server_Pid` is initialized to zero at `ada/src/omnid-daemon.adb:973`.
- `On_Sigterm` checks and kills only `Server_Pid`, then exits at `ada/src/omnid-daemon.adb:981-989`.
- The handler is installed before the generation loop at `ada/src/omnid-daemon.adb:1039-1047`.
- The supervisor forks the server parent at `ada/src/omnid-daemon.adb:1079`, forks the setter at `1093`, and only then assigns `Server_Pid := Pid` at `1107`.

### Concrete interleaving

1. The supervisor executes `C_Fork` at line 1079 and the new server parent/child exists.
2. Before line 1107, SIGTERM arrives. `Server_Pid` still contains the previous value (normally zero), so the handler does not kill the new server parent and exits the supervisor at line 988.
3. The new generation has no supervising process to reap or watch it. The setter and child can remain as an orphaned tree.

The same publication gap exists on every respawn, not just initial startup. Killing only the server parent after publication also relies on the child's ping/EOF behavior rather than explicitly tracking every generation process.

### Impact

A routine stop/restart can leave an unmanaged daemon generation running, with no supervisor watchdog or clean teardown. This is an availability and lifecycle defect, not a claim that the signal handler itself is exploitable.

### Fix sketch

Block SIGTERM around fork/PID publication (or use a self-pipe/signalfd-style handoff), publish the server PID immediately after the first fork, and track setter and child PIDs for explicit teardown. Keep the handler to async-signal-safe operations and test SIGTERM at each fork/publication boundary.

## C5 — LOW: unlocked multi-file reads return mixed-generation state

### Evidence

- `ada/src/omnid-txn.adb:1724-1735`: `Status` reads committed, candidate, history, state, and pending in separate operations without a common read lock. `Record_Deploy` changes committed/candidate/state in separate writes at `ada/src/omnid-txn.adb:509-541`.
- `ada/src/omnid-txn.adb:1641-1661`: `Diff` reads candidate before committed without a common snapshot.
- `ada/src/omnid-daemon.adb:165-181`: the config operation reads committed and candidate separately.
- `ada/src/omnid-daemon.adb:329-359`: `debug_hash` reads state before committed and then combines the recorded universe with the parsed committed configuration.

### Concrete interleaving

A status/debug-hash request reads committed=A, then a commit records B and state S_B, and the request reads candidate=B and state=S_B. It can compute `state_matches_live` using committed A with the universe from S_B. That pair never represented one committed generation. `Diff` and the config RPC can similarly return a candidate/committed pair that did not coexist.

### Impact

Operator-visible status, diff, config, and debug-hash output can be impossible or misleading during a commit. This finding is limited to read consistency; it does not claim that the unlocked reads themselves corrupt the store.

### Fix sketch

Read all files belonging to one answer under a shared read lock or a versioned snapshot/generation mechanism. At minimum, protect the state+committed pair used by `debug_hash` and the committed+candidate pair used by diff/config/status. A short shared lock is preferable to holding the long mutation lock during unrelated RPC work.

## C6 — LOW: persistent accept errors spin without backoff

### Evidence

- `ada/src/omnid-daemon.adb:905-919`: every `Proto.Accept_Unix` failure takes the `else` branch, logs `child: accept failed`, and immediately loops. There is no delay or permanent-error exit.
- `ada/src/omnid-proto.adb:190-193` directly returns `C_Accept`.
- The control listener has a contrasting `delay 0.1` on accept failure at `ada/src/omnid-controlsrv.adb:553-566`.

### Concrete interleaving

If the listener descriptor is invalid, or accept persistently fails with `EMFILE`, `EINTR`, or another transient error, the daemon repeatedly calls accept and syslog without yielding. A full descriptor table makes this reachable under resource pressure; a closed listener makes it permanent.

### Impact

CPU and syslog consumption can delay all client workers, watcher, timer, and RPC progress. The result is a control-plane availability problem rather than a memory-safety issue.

### Fix sketch

Use bounded backoff for transient accept errors and exit/fail loudly on permanent descriptor errors. Preserve the existing queue/full handling and add an accept-error injection test with a bounded iteration count.

## Hypotheses (not counted as confirmed)

### H1 — Connect timeout does not cover connection establishment

`ada/src/omnid-proto.adb:169-187` performs a blocking `C_Connect`. `ada/src/omnid-cli.adb:172-177` sets socket timeouts only after that call returns, and the duplicate-daemon check at `ada/src/omnid-daemon.adb:827` uses the same function. A full Unix-socket backlog could therefore outlive the advertised 30/5-second operation timeout. This needs an OpenBSD backlog/full-listener probe before being elevated; it is not included in the confirmed count.

### H2 — Millisecond transaction IDs can collide

`ada/src/omnid-txn.adb:123-132` derives the transaction ID solely from `Sys.Now_Ms`. The normal mutation lock serializes most same-process deployments, but a fast successive operation or overlapping generations can reuse an ID. The ID is used for WAL naming at `ada/src/omnid-txn.adb:594-610` and PF marker names at `ada/src/omnid-pf.adb:108-113`. A focused same-millisecond/cross-generation stress test is needed; no collision was dynamically demonstrated.

### H3 — Forking from a tasked parent has a potential async-safety hazard

`ada/src/omnid-sys.adb:238-295` forks and then uses `ICS.New_String` and other non-async-signal-safe operations in the child before `execv`. The privileged parent also has a heartbeat task (`ada/src/omnid-daemon.adb:561-595`). A libc/Ada allocator lock held by another task at fork could deadlock the child. This is a targeted fault-injection question, not a confirmed production failure.

## Rejected candidates and prior-history de-duplication

- **Event append/tail races:** `ada/src/omnid-event.adb:36-66` has protected append/complaint locks; append/rotation is serialized at `429-444`, and tail uses the same lock at `765-783`. This is the prior F14 remediation, not a new finding.
- **TOML global error state:** `ada/src/omnid-toml.adb:895-911` and `3775-3791` serialize complete parse calls around `The_Fail`/`Reject_Unknown`. Prior F18 is not refiled.
- **Temporary-name counter:** `ada/src/omnid-sys.adb:971-983` now uses a protected fetch-add. Prior F10 is not refiled. C1 is different: it concerns the final validation pathname, not the `.tmpnew-*` name.
- **Candidate and secret writer locking:** `ada/src/omnid-txn.adb:2608-2620` and `ada/src/omnid-daemon.adb:250,305` now use the store lock. Prior F15 writer coverage is not refiled; C5 concerns read-side snapshots.
- **Late RPC response confusion:** `ada/src/omnid-privops.adb:63-92` poisons the channel after I/O/decode failure. No late-response finding is filed.
- **BGP/IKED fixed temp-name concern:** although BGP writes `bgpd-validate.conf` at `ada/src/omnid-bgpd.adb:497-505` and IKED uses a fixed validate file, their RPCs carry content (`ada/src/omnid-privops.adb:364-368,386-388`; parent handling at `ada/src/omnid-privsep.adb:1005-1008,1043-1052`). The pathname is not the validator input in those paths, so they are not counted as C1 instances.
- **Global `Current_Store`:** it is assigned before watcher/timer/worker startup at `ada/src/omnid-daemon.adb:817-819,896-904`; no later mutation was found.
- **Queues and follow gate:** the daemon/control job queues and `Follow_Gate` are protected objects (`ada/src/omnid-daemon.adb:734-762`, `ada/src/omnid-controlsrv.adb:336-360,425-454`). No queue-count or follower-leak defect was confirmed.
- **`Event.Set_Log_Path`:** the mutable path variable at `ada/src/omnid-event.adb:182-190` is a test/harness configuration seam; no concurrent production setter was found, so it is not a production finding.
- **Prior reports:** `FINDINGS.md`, `RELIABILITY.md`, `ROBUSTNESS-AUDIT.md`, `MEMORY-SAFETY.md`, and `SYNTAX-AUDIT.md` were inspected from HEAD~1 because HEAD b5b3ba0 removed those documents. Previously remediated pending durability, watcher errors, helper deadlines, event rotation, RPC poisoning, and parser locking were not duplicated.

## Coverage

- Inventoried **150 production Ada source/spec files, 47,521 lines** under `ada/src` and `spark-core/src` with `git ls-files`/`wc -l`.
- Full or substantial reads of the concurrency-critical runtime: `omnid-daemon`, `omnid-controlsrv`, `omnid-event`, `omnid-store`, `omnid-txn`, `omnid-privops`, `omnid-privsep`, `omnid-sys`, `omnid-watcher`, `omnid-cli`, `omnid-proto`, `omnid-rpc`, `omnid-csys`, `omnid-registry`, `omnid-jsonx`, `omnid-checked_config`, `omnid-artifact_read`, `omnid-process_bridge`, `omnid-file_bridge`, `omnid-history_admin`, `omnid-chown_exec`, and the ifconfig helper wrappers.
- Targeted reads of all adapter families (`iface`, `wg`, `route`, `sysctl`, `pf`, `dhcpd`, `unbound`, `bgpd`, `iked`, `resolver`) for shared temp files, process calls, and artifact lifetime. SPARK pure-core modules were inventoried for task/shared-state declarations; no claim is made that this audit re-proves the SPARK core.
- Scoped declaration/global-state scans covered the production Ada bodies. The history-retention Python helper was read because it participates in the same store lock and filesystem generation.
- No host-wide or kernel-wide audit was performed. OpenBSD API behavior was consulted only where needed to avoid a false claim about `flock`.

## Commands run and limitations

1. `python3 ada/tests/test_history_retention.py` from `/home/joe/workspace/omnid` — **16 tests, OK, 1.630s**. These are synthetic history-retention tests, including lock contention; they do not exercise C1-C6.
2. From `/home/joe/workspace/omnid/ada`:
   ```sh
   gnatmake \
     -D /home/joe/.hermes/cache/scratch/omnid-audit-2026-12-22/obj \
     -I/home/joe/workspace/omnid/ada/src \
     -I/home/joe/workspace/omnid/spark-core/src \
     -o /home/joe/.hermes/cache/scratch/omnid-audit-2026-12-22/bin/omnidd-ada \
     omnidd.adb
   ```
   **Ada compilation completed; final link failed** because the Linux host lacks OpenBSD symbols including `kevent`, `kqueue`, `__errno`, `getpeereid`, `getdents`, `unveil`, and `pledge`. No target executable was produced. Generated binder files were removed; the source tree was left clean. This is a host-link limitation, not a source compile failure.
3. `git rev-parse HEAD` and `git status --short --branch` were used to verify the requested revision and clean source state. The only intended new file is this report.

No OpenBSD target battery, live daemon restart, live socket race, fault-injected helper, or production configuration mutation was run. Consequently, the interleavings above are source-proven but not dynamically reproduced on r1. The report does not claim that the existing green history tests validate the new findings.
