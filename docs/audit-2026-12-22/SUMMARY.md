# Parallel omnid audit — 2026-12-22

## Scope and method

- **Source revision audited:** `b5b3ba0f9fd1b6cf43a9b55b48733dadc1b6e4cc` (`master`).
- **Repository:** `/home/joe/workspace/omnid`.
- **Mode:** read-only production-source audit; no production source, live configuration, installed binaries, or services were changed by the audit.
- **Parallel workstreams:** memory safety/resource management, concurrency/synchronization, and logic/state transitions.
- **Detailed reports:**
  - `memory-resource.md`
  - `concurrency.md`
  - `logic-state.md`

The detailed reports use **D** for direct isolated probe evidence and **S** for a concrete source/data-flow or state-machine trace. A source-derived finding is not represented as having been dynamically reproduced on the OpenBSD target.

## Result

**18 distinct confirmed findings: 4 HIGH, 11 MEDIUM, 3 LOW.**

| Bug class | HIGH | MEDIUM | LOW | Total |
|---|---:|---:|---:|---:|
| Memory safety and resource management | 0 | 4 | 1 | 5 |
| Concurrency and synchronization | 1 | 3 | 2 | 6 |
| Logic errors and incorrect state transitions | 3 | 4 | 0 | 7 |
| **Total** | **4** | **11** | **3** | **18** |

Existing Jsonx/store/Unbound findings are cross-referenced rather than double-counted. Three concurrency items and several memory items remain hypotheses or rejected candidates and are not included in the confirmed count.

## Highest-priority findings

1. **C1 — HIGH: concurrent validation can check different bytes than the caller intended.** `Txn.Check` calls `Reg.Validate` without a common validation exclusion; PF/DHCP/Unbound validation uses fixed pathnames under the shared temporary directory, while other workers can replace those paths. A parent can therefore validate another worker's configuration. Use per-invocation immutable staging content/directories or a validation-specific mutex across write, RPC, parent staging, and helper completion.
2. **L3 — HIGH: valid native Unbound artifacts can exceed the 1 MiB state-hash bound.** Admission permits raw input within 1 MiB and expansion up to 15 MiB, but `Unbound.Generate_At` adds a banner and optional LF without the BGP-style whole-artifact guard. The post-apply hash can fail before `Record_Deploy`, after apply has already occurred. Enforce the generated-artifact bound before apply or implement streaming identity accounting.
3. **L4 — HIGH: crash recovery can discard WAL evidence and report false success.** `Crash_Recovery` unlinks leftover WAL entries before knowing whether `Revert_Ladder` succeeds, then unconditionally sets outer `ok=true` and `recovered=true` even when the nested revert failed. Preserve WAL entries until verified recovery and propagate the actual result/unlink failures.
4. **L7 — HIGH: commit-comment limits make history self-corrupt.** The wire accepts commit comments up to 4 MiB, while public/history values accept only 4096 bytes. A 5000-byte comment can be appended into an index that subsequent readers reject; later history appends refuse to replace it. Enforce one bound at admission and before apply/history writes, with exact-boundary tests.

## Complete findings index

### Memory safety and resource management

| ID | Severity | Finding |
|---|---|---|
| MR-1 | MEDIUM | Unbounded TOML table-header nesting can cause recursive destruction/`STORAGE_ERROR` instead of a normal parse result. |
| MR-2 | MEDIUM | Ada component opens lack `O_NONBLOCK`; a FIFO in an anchor or intermediate path can block before type checks. |
| MR-3 | MEDIUM | Python history final-file and directory-component reads can block on FIFOs, including while holding the history lock. |
| MR-4 | MEDIUM | The history byte cap does not bound JSON structure; a cap-compliant index can cause hundreds of MiB of helper RSS. |
| MR-5 | LOW | Helper exec can inherit unrelated parent descriptors despite the “only stdio survives” contract. |

### Concurrency and synchronization

| ID | Severity | Finding |
|---|---|---|
| C1 | HIGH | Shared validation temporary pathnames permit wrong-configuration validation races. |
| C2 | MEDIUM | The global store mutex is a replaceable pathname; replacement while locked permits concurrent critical sections. |
| C3 | MEDIUM | Duplicate startup can run migration/crash recovery concurrently before the later bind rejects one generation. |
| C4 | MEDIUM | SIGTERM between generation fork and `Server_Pid` publication can orphan a new daemon tree. |
| C5 | LOW | Status/diff/config/debug-hash reads lack a common snapshot and can return mixed-generation state. |
| C6 | LOW | Persistent daemon accept errors cause an unthrottled accept/log loop. |

### Logic errors and incorrect state transitions

| ID | Severity | Finding |
|---|---|---|
| L1 | MEDIUM | `Jsonx` over-advances after Unicode escapes, rejecting escape-only strings and silently dropping following characters. |
| L2 | MEDIUM | Store JSON accepts isolated low surrogates, admitting invalid UTF-8 into pending state. |
| L3 | HIGH | Native Unbound generation can exceed the state-hash input bound after admission and validation. |
| L4 | HIGH | Crash recovery deletes WAL evidence before verified revert and reports success despite revert failure. |
| L5 | MEDIUM | Corrupt pending state disables the confirmation timer and is projected as no pending commit. |
| L6 | MEDIUM | A non-confirming commit can remain applied/recorded when clearing an older pending timer fails, without a revert. |
| L7 | HIGH | Wire/history comment-length mismatch allows a commit to make the history index unreadable. |

## Prior findings revalidated

- **M1 — remediated:** `Txn.Redact_Secrets` now uses bounded heap-backed output; the focused tasked-input redaction test passed.
- **M2 — remediated:** `Wgcrypt.B64_Decode` checks destination capacity before writing; focused valid/short/oversized decode tests passed.
- **M3 — source-remediated, target dynamic suite not rerun:** regular/privileged/UTF-8 readers now have capped-read paths. FIFO-open issues are separate MR-2/MR-3 findings.
- **M4 — remediated:** checked redaction failure no longer returns the original secret text.
- The native BGP exact-limit generation/hash path passed its isolated controls. The earlier store non-hex `\u` exception issue is also remediated; L1/L2 are distinct Unicode cases.

## Verification performed

Direct checks from the main session:

```text
python3 ada/tests/test_history_retention.py
Ran 16 tests in 1.630s
OK

sh tests/run_io_boundary.sh
PASS release I/O dependency gate
PASS compile refusal and exact private plan checks
PASS bounded ABI, digest, public-line, history, directory, adapter, and public-reply checks
PASS I/O boundary gates
```

The parallel workers additionally ran focused Ada/Python parser, redaction, base64, native generation/hash, descriptor, FIFO, and memory-amplification probes; the logic worker ran isolated OpenBSD/r1 probes and `unbound-checkconf`. Exact commands and outputs are in the detailed reports.

## Limitations and recommended next steps

- The main host is Linux/GNAT 13; the documented target is OpenBSD 8.0/GNAT 16. Full OpenBSD `runall.sh`, live-daemon, live-socket, kqueue/pledge, and race tests were not run.
- SPARK proof obligations were not re-proved. C1–C6 and L4–L6 are source-traced unless the detailed report explicitly says otherwise.
- Recommended fix order: **C1, L3, L4, L7** first; then startup/lock/signal races **C2–C4**, pending/commit transitions **L5–L6**, and resource-exhaustion paths **MR-1–MR-4**.
- Add deterministic regression tests for each finding, especially concurrent validation, WAL failure injection, exact artifact/comment boundaries, FIFO components, and corrupt pending state.

## Artifact status

The four Markdown files in this directory are audit artifacts, not production source changes. The detailed reports contain exact source locations, trigger sequences, fix sketches, rejected candidates, coverage, and command limitations.
