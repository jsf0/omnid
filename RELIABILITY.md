# omnid reliability audit and r1 verification

**Audit date:** 2026-12-10  
**Baseline revision:** `34cf39abbca4a467217cba6c63c50412c804ec60`  
**Target:** r1, OpenBSD 8.0, all-Ada daemon/control plane  
**Scope:** omnid source and its owned runtime behavior. Unrelated host, SSH,
and OpenBSD configuration findings were excluded.

This was a reliability audit, not only a replay of the existing goldens. The
work traced supervisor liveness, parent/child RPC, helper execution, task
failure, transaction/WAL durability, rollback history, event rotation, control
timeouts, adapter read/write failures, and boot recovery. Confirmed defects
were reproduced before fixing where an isolated fixture or safe live probe was
available, then re-tested on the real target.

## Result

All defects listed below are fixed in this change set and verified on r1. The
final source was rebuilt, installed, exercised through fault injection and a
real cold boot, and left converged with the original committed configuration
and control token. Residual operational limits are listed explicitly at the
end; green tests are not a claim that arbitrary future faults are impossible.

## Findings and remediation

### R-01 — High: a live-wedged privileged parent was never recovered

The supervisor blocked in `waitpid`, while the child could not make progress
or be reaped when the privileged parent was stopped. A `SIGSTOP` probe left the
child as a zombie and `omnid status` unavailable; only manual `SIGCONT`
recovered it. A `SIGKILL` control recovered, proving that crash recovery and
hang recovery were different paths.

**Fix:** `ada/src/omnid-daemon.adb` now timestamps privileged RPC-loop
progress. A parent heartbeat emits only while that timestamp is fresh, and the
supervisor combines nonblocking `waitpid` with a 45-second monotonic watchdog.
Unexpected watcher/timer/heartbeat task termination is fatal rather than
silently removing a safety net. RPC failure drives the same clean generation
restart instead of leaving a half-alive tree.

**Proof:** a healthy tree remained unchanged for more than 50 seconds. In the
installed-daemon drill, stopping the parent and child caused automatic parent
and child replacement, a distinct `PARENT_WATCHDOG` event, healthy status, and
unchanged config/token hashes. See `ada/tests/run_reliability_live.sh` and
r1's `final-watchdog.log`.

### R-02 — High: commit-confirm WAL was deleted before its timer was durable

The original syscall order was: write committed state, unlink WAL, then begin
creating `pending.json`. A crash in that window could strand a newly committed
configuration with no confirmation deadline.

**Fix:** `ada/src/omnid-txn.adb` retains commit WAL until the requested pending
transition is written, renamed, and directory-fsynced. Non-confirmed commits
clear an older pending timer before removing their own WAL. The new
`Sys.Unlink_Durable` treats only `ENOENT` as absent, propagates other unlink
errors, and fsyncs the containing directory.

**Proof:** the post-fix transaction trace shows pending content write, pending
rename, pending-directory fsync, WAL unlink, then WAL-directory fsync. The
commit-confirm integration cases pass across restart and expiry.

### R-03 — High: live-state hash failure was reported as healthy

A scripted `pfctl -sr` failure produced audit JSON with `ok: true` and every
drift flag false. That made `omnid audit --quiet` unsafe as a cron/monitoring
gate precisely when live state could not be measured.

**Fix:** `Txn.Audit` now returns an attributed `audit` error when live-state
hashing is unavailable. A committed state without a recorded identity is
treated as drift instead of a clean empty comparison. Confirm-deadline
addition is checked for unsigned overflow before a timer is armed.

**Proof:** `ada/reliability_txn_probe.adb` exercises hash failure, missing
identity, and overflowing `confirm_secs`; all fail closed with no armed timer.
Normal clean/drift/repair/quiet behavior also passes in the 399-check live
battery.

### R-04 — High: corrupt history could overwrite rollback blobs

`History.Next_Seq` treated a malformed index as empty. A corrupted index led
to `next-seq=1`; the next append replaced `1.conf` with a new blob and emitted
a fresh one-entry index.

**Fix:** `ada/src/omnid-store.adb` refuses append when an existing history
index is corrupt, before deriving or writing a blob. Missing history still
means an empty store; malformed history never means empty.

**Proof:** the pre-fix probe changed `ORIGINAL-ROLLBACK-BLOB` to
`REPLACEMENT-BLOB`. The post-fix probe preserves the original blob and keeps
the corrupt index visible as corrupt. `ada/tests/security_store_parity.py`
normalizes only this intentional two-line divergence; every other store
assertion remains unchanged.

### R-05 — Medium: event rotation failure defeated the size bound

Generation rename failures were ignored. With every generation rename blocked,
rotation reported no error and the active file continued growing, defeating
both the 1 MiB log bound and bounded tail reads.

**Fix:** `ada/src/omnid-event.adb` propagates rotation failures. `Event.Emit`
retains its non-fatal logging/reporting boundary, but it no longer silently
continues as though rotation succeeded.

**Proof:** the fault fixture blocks all five rename generations and now fails
loudly without changing the active log. A normal-rotation positive control
also passes.

### R-06 — High: a late RPC response could answer the next request

The internal parent RPC had a 30-second timeout on a persistent stream. In a
probe where the parent replied after 31 seconds, the first request timed out
and the second consumed the late first response after 1,001 ms.

**Fix:** `ada/src/omnid-privops.adb` permanently poisons a channel after write,
read/timeout/overflow, or response-decode failure. Subsequent calls fail
immediately, allowing supervised generation recovery instead of heuristic
resynchronization.

**Proof:** `ada/reliability_rpc_probe.adb` now returns
`rpc: channel poisoned after I/O failure` for the second call in 0 ms. The
probe is part of `ada/tests/run_reliability.sh`.

### R-07 — Medium: non-regular canonical input silently disabled quarantine

`Txn.Quarantine_Canonical` treated every non-successful canonical read as
`action=none`, conflating `ENOENT` with directories, FIFOs, and other read
failures.

**Fix:** only `Read_Absent` is a no-op. Other read failures return an
attributed store error. Error paths in load/record/repair/quarantine were also
changed to reuse one `Op_Status` instead of repeating side-effecting writes
just to obtain an error value.

**Proof:** the transaction reliability fixture plants a directory at the
canonical path and requires a loud failure, then restores a valid file and
completes the remaining transaction matrix.

### R-08 — High: an iked FIFO wedged the privileged parent and caused restart loops

The first full live run exposed a regression introduced by `f3e24f6`.
`Sys.Iked_Root_Write` opened an existing path for write without `O_NONBLOCK`,
so a planted FIFO blocked before `fstat` could reject it. Its comment promised
unlink-and-recreate, but the hardened implementation only returned failure.
The result was repeated 30-second RPC timeouts, child exits, watchdog
respawns, and cascading integration failures.

**Fix:** `ada/src/omnid-sys.adb` now checks the path with `lstat`, uses checked
unlink/recreate for wrong-owner, non-regular, multiply-linked, and wrong-mode
paths, and adds `O_NONBLOCK` to close the lstat/open race. It retains anchored
`openat` traversal, no-follow semantics, `fstat` validation, root ownership,
0600 mode, single-link enforcement, and no unchecked `EEXIST` truncation.

**Proof:** the focused live drill replaced a planted iked FIFO with a
root-owned regular file in 2 seconds and left the daemon converged. Sys parity
remained green. The complete live integration battery subsequently passed
399/399 with zero failures.

### R-09 — Low: integration timing and cleanup assumptions

T14 allowed five seconds for child-crash recovery, but a legitimate supervisor
backoff plus startup convergence took 14 seconds. It now polls bounded
eventual recovery for up to 90 seconds rather than asserting scheduler timing.

The integration suite also sets live sysctl knobs and later unmanages them;
restoring committed TOML cannot infer their pre-test values. The validation
wrapper therefore snapshots/restores `net.inet.ip.forwarding` and
`kern.somaxconn` as well as the committed config and token. This was a test
cleanup issue, not a daemon differential.

## Final verification

| Gate | Final result | Evidence |
|---|---|---|
| Isolated reliability suite | All source, RPC, history, event, rotation-control, and transaction checks passed | r1 `final-reliability.log` |
| r1 differential/integration battery | 22/22 suites, `ALL-SUITES-GREEN` | r1 `final-22.log` |
| Focused security regressions | 14/14 `run_security_*.sh` scripts exited 0 | r1 `final-security-summary.log` |
| Live integration | **399 pass, 0 fail**, with zero anchored failure lines | r1 `final-integration.log` |
| Installer security | tree, check-path, and unbound-anchor scripts exited 0; integration also covers non-regular seeds | r1 `final-installer-*.log` |
| Host battery | 12/12 suites, `ALL-HOST-SUITES-GREEN` | dev-host `omnid-final-host-tests.log` |
| SPARK proof | 4,567 obligations: 31 flow + 4,536 proved; unproved column empty | `spark-core/obj/development/gnatprove/gnatprove.out` |
| Scoped ktrace | 4/4; positive control recorded, production runs had zero pledge violations | r1 `final-ktrace.log` |
| Authenticated control listener | 26/26 before and after cold boot | r1 `final-control.log`, `postboot-control.log` |
| Watchdog | Healthy soak stable; stalled parent and child autonomously replaced; state preserved | r1 `final-watchdog.log` |
| Static analysis | Semgrep: 47 rules, 0 findings on Ada source | dev-host command output |
| Secret scan | Every changed path passed Gitleaks individually; repository-wide historical/fixture hits were not relabeled as clean | dev-host per-path gate |
| Man page | No new mdoc warnings; installed `man omnidd` lookup worked after boot | r1 `final-mandoc.log`, post-boot check |
| Cold boot | New kernel boottime and runfile, fresh events, clean audit, DNS and outbound TCP working | r1 `final-postboot.log` |

### Installed artifact identity

Installed files and the final r1 build outputs matched byte-for-byte:

```text
omnidd        795cb4651adc951ec85e1873cbc4dcd6c72beb86e807e4e723a1f4565ee1e71c
omnid         902b790b176544112fe2e1fa0a05a360924f8cc31baa5c887e3a0dc7612649fd
omnid_control 1faf41885584638e30d9e94ea27b74bd12c7d8c6d90f59eb95b06433885cb27e
```

Git 2.55.0 is installed on r1. `/root/omnid` remains a deployed source tree,
not a Git repository; no repository metadata was fabricated there.

## Exact final r1 state

```text
pf enabled        : true
candidate differs : false
live == committed : true
omnid audit       : exit 0, quiet
omnid service     : ok
control service   : ok
history           : 4554 entries
sysctl            : net.inet.ip.forwarding=0, kern.somaxconn=128
```

The pre/post validation hashes were identical:

```text
committed.conf faf8bd7caa28bb2f44c5a97f1b16794e3633e605b5a9c30dbfa3ff984d474174
control token 2f5f837bc4b5f2836ac41d8e17b352854565f16da8d2752f6d79608b44777cc9
```

Cold-boot evidence included kernel boottime `1796866587 -> 1796943167`, an
omnid runfile newer than the pre-boot marker, event-log growth from 858 to 860
lines, successful `one.one.one.one` resolution, and a successful TCP connect to
`1.1.1.1:443`. No token content is included in this report or its test logs.

## Residual operational risks

1. **History growth requires a manual retention decision.** The supported
   `omnid history prune --keep N --archive DIR` operation preserves a complete
   root-only archive, verifies retained identities, uses the exclusive store
   lock, and provides crash recovery; it does not schedule automatic deletion.
   Operators must choose a retention count and archive destination appropriate
   to their recovery policy and run live commit/rollback acceptance afterward.
2. **Client/control timeouts are still flat 30-second boundaries.** Current r1
   commits complete in a few seconds, but unusually slow valid operations can
   outlive a client wait. RPC poisoning prevents response confusion and forces
   recovery; it does not provide asynchronous completion or a transaction
   result query. A future operation-duration policy should address this
   explicitly rather than merely increasing every timeout.
3. **A totally failed revert ladder still requires operator intervention.**
   This is intentional and loudly logged. The watchdog restores process
   liveness; it cannot prove that every possible last-known-good configuration
   is bootable on failed hardware or a persistently invalid external daemon.
4. **The audit is evidence, not a mathematical whole-system proof.** SPARK
   proves the designated core. The privileged Ada/C boundary remains governed
   by differential tests, fault injection, pledge/unveil traces, and live
   recovery drills.

## Reproduction and evidence locations

- `sh ada/tests/run_reliability.sh` — isolated fault fixtures and RPC probe.
- `ksh ada/tests/run_reliability_live.sh` — destructive-but-reversible parent
  watchdog drill; dedicated r1 lab only, never concurrent with other changes.
- `sh ada/tests/runall.sh` — 23-suite target battery.
- `ksh tests/integration.sh` — live 399-check integration battery; snapshot
  first and always restore through `omnid load` + `omnid commit` + `audit`.
- `sh ada/tests/run_ktrace_live.sh` and `sh ada/tests/run_control_live.sh` —
  scoped production hardening and authenticated listener verification.

Raw target evidence is retained under `/root/omnid-reliability-audit/` on r1.
The report deliberately names files and functions rather than embedding large
logs or any credential material.
