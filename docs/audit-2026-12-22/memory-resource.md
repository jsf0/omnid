# omnid memory-safety and resource-management audit — 2026-12-22

## Scope and verdict

- **Repository:** `/home/joe/workspace/omnid`
- **Audited revision:** `b5b3ba0f9fd1b6cf43a9b55b48733dadc1b6e4cc` (verified with `git rev-parse HEAD`).
- **Result:** **5 new confirmed findings**: 4 MEDIUM and 1 LOW. No new CRITICAL or HIGH finding was established in this memory/resource pass.
- **De-duplication:** the existing `docs/audit-2026-12-22/logic-state.md` already reports the Jsonx cursor defect (L1), the store isolated-low-surrogate defect (L2), and the native Unbound artifact/hash-bound defect (L3). They remain open, but are **not counted again** here. The BGP native exact-limit path is separately checked below and is not L3.
- **Audit mode:** read-only production audit. No production source was edited, no package was installed, no service was restarted, and no live configuration or socket was changed. Probe sources, objects, binaries, fixtures, and OpenBSD compatibility stubs were confined to `/home/joe/.hermes/cache/scratch/omnid-audit-2026-12-22/`.
- **Evidence notation:** **D** means the real function was exercised in an isolated probe; **S** means the defect is established by a concrete source/data-flow trace but was not fault-injected on the OpenBSD target. Host limitations are listed at the end; they are not silently treated as target passes.

## Findings index

| ID | Severity | Evidence | Finding |
|---|---|---|---|
| MR-1 | MEDIUM | D+S | TOML table-header nesting has no depth bound; recursive value destruction can raise `STORAGE_ERROR` instead of returning a parse result. |
| MR-2 | MEDIUM | D+S | `Openat_Path` opens anchor and intermediate components without `O_NONBLOCK`; a planted FIFO component can block a reader before its final-file checks. |
| MR-3 | MEDIUM | D | The Python history reader has the same final/intermediate FIFO blocking problem, including while holding the history lock. |
| MR-4 | MEDIUM | D | `history_retention.py` byte-caps but does not bound JSON structure; a small cap-compliant JSON index can cause hundreds of MiB of RSS in the root helper. |
| MR-5 | LOW | D+S | `Sys.Run_With_Limits` does not close unrelated inherited descriptors in the exec'd child, despite its “only stdio survives” contract. |

### Existing findings cross-reference (not included in the count)

- **L1, Jsonx Unicode cursor:** `ada/src/omnid-jsonx.adb:391-431` still over-advances after `\uXXXX`; isolated probes reproduced rejection of an escape-only string, dropping of a following character, invalid surrogate output, and acceptance of raw invalid UTF-8/control bytes. This is already L1 in `logic-state.md`; it is not a new MR finding.
- **L2, store low surrogate:** `ada/src/omnid-store.adb:471-504` accepts an isolated low surrogate through `Append_Utf8`; this is already L2 in `logic-state.md`.
- **L3, native Unbound artifact bound:** `ada/src/omnid-unbound.adb:133-162` still emits the banner, expanded native text, and optional final LF without a `Max_Hash_Input` check; `ada/src/omnid-cfg.adb:640-650,817-823` limits expansion to 15 MiB, not the 1 MiB hash domain. This is already L3 in `logic-state.md`.
- The concurrency report's C1–C6 and the historical F1–F29/M1–M4 remediations are also not refiled without new evidence.

## MR-1 — MEDIUM: unbounded TOML table nesting can exhaust the stack during cleanup

### Evidence and reachability

- `ada/src/omnid-toml.adb:2082-2084` enforces depth 64 only in `Parse_Value` for array/inline-value recursion. Table headers are handled by the separate `Parse_Document` path at `ada/src/omnid-toml.adb:2194-2520`, which has no corresponding header-depth counter.
- `ada/src/omnid-toml.adb:1048-1078` implements `Free` recursively for both array values and table entries. A deeply nested table therefore makes destruction recursive even though the value parser's depth guard was never applied to headers.
- `ada/src/omnid-toml.adb:3730-3773` copies the input once, but its outer `when others` handler calls the same recursive `Free (R)` at line 3762. If that destruction is the operation that exhausted the stack, the handler can raise again instead of returning the intended `Parse_Result_T` internal-error result. `Parse` releases its lock and re-raises at `3775-3791`.
- `ada/src/omnid-checked_config.adb:4-15` does not translate such an exception into an `Admission` error. `Txn.Load_Unlocked` caps input at 1 MiB at `ada/src/omnid-txn.adb:2576-2589`, so the limit does not prevent a roughly 100 KiB deeply nested header document.
- The daemon client handler catches and logs the exception and closes that client at `ada/src/omnid-daemon.adb:725-730`; thus an authenticated load can lose its response rather than receive a normal parse error. The watcher task is more serious: its exception handler exits the child at `ada/src/omnid-daemon.adb:638-643`, and non-strict committed/candidate parsing is used by repair/watch paths.

### Dynamic confirmation

The scratch probe called the real `Omnid.Toml.Parse` and `Omnid.Checked_Config.Decode` on `[a.a....a]` documents:

```text
depth=20000  bytes=40002   accepted=TRUE   (non-strict admission)
depth=50000  bytes=100002  exception=STORAGE_ERROR message=s-intman.adb:136 explicit raise
depth=100000 bytes=200002  exception=STORAGE_ERROR message=s-intman.adb:136 explicit raise
```

The raw `Toml.Parse` probe also returned `ok=TRUE` through depth 20,000 and raised `STORAGE_ERROR` at 50,000 and 100,000. Strict admission rejected the 20,000-level unknown root normally, but still raised at 50,000; thus strict field checking is not a depth defense.

### Impact and fix sketch

A malformed or tampered stored configuration can terminate a request or a watcher/child rather than failing closed with a parse result. The input is below the production 1 MiB cap and requires no memory-corruption primitive. **Severity: MEDIUM** (availability; authenticated load plus child-writable persisted state).

Enforce a header/path depth limit during `Parse_Document` (and preferably during table construction), and make `Free` iterative or otherwise bounded so error cleanup cannot recurse without limit. Ensure all exception handlers release the tree without performing a second unbounded recursive destruction. Add exact 64/65 and large table-header tests, plus a watcher-level corrupt-state test; retain the existing array-depth tests as separate coverage.

## MR-2 — MEDIUM: intermediate FIFO opens can wedge Ada readers

### Evidence and reachability

- `ada/src/omnid-sys.adb:754-859` is the common component walker. Its anchor open at `808-810` and every intermediate `openat` at `835-837` use only `O_Rdonly or O_Nofollow`; neither includes `O_Nonblock`.
- The final open at `855-856` does use the caller's flags. The regular-file readers pass `O_Nonblock` at `678-679` (`Read_Regfile_Capped`) and `893-894` (`Read_Privileged_Capped`), but that flag arrives too late to protect the anchor/intermediate opens.
- The privileged path is concrete: `omnid-privsep.adb:716-728` calls `Files.Stage`; `omnid-file_bridge.adb:5-15` calls `Sys.Stage_Privileged` or `Sys.Read_Privileged_Capped`; `omnid-sys.adb:1366-1394` reaches `Read_Privileged_Capped`. The source paths are child-managed store paths, and `DESIGN.md:172-198` explicitly gives the `_omnid` child ownership of history, WAL, pending, and artifact state.
- The same walker is used by watched-file, managed-directory, size, and atomic-write paths (`omnid-sys.adb:861-877,1061-1076,1164-1173,1302-1332`), so this is not limited to one adapter.

A read-only `openat` of a FIFO blocks before `fstat` can reject it. The final `O_NONBLOCK` and regular-file checks therefore do not satisfy the intended FIFO defense for a FIFO planted as a parent component.

### Dynamic confirmation and target limitation

A scratch C `openat` probe using the same blocking flags produced:

```text
BLOCKING_FLAGS       rc=124 (two-second timeout)
NONBLOCK_CONTROL     opened mode=10000 nonblock=1 rc=0
```

The mode is `S_IFIFO`; the nonblocking control opens and returns rather than waiting. This is a Linux syscall-semantics probe, not a claim of OpenBSD runtime equivalence. An exact Ada file-I/O probe on this Linux host was not target-valid because the OpenBSD `Stat_T` layout differs from Linux `struct stat`; it returned an open error before reaching the FIFO. The Ada finding itself is source-proven, with the syscall behavior independently checked.

### Impact and fix sketch

A compromised child can plant a FIFO in a store path and block a worker or the privileged parent before the parent can return an RPC error. The supervisor's watchdog may eventually recover the parent, but repeated requests can keep the control plane unavailable. **Severity: MEDIUM.**

Use `O_NONBLOCK` on the anchor and every intermediate `openat` as well as the final open, then retain the existing `fstat` directory/type checks. Add final- and intermediate-FIFO tests for `Read_Regfile_Capped`, `Read_Privileged_Capped`, and a managed write path, with normal regular-file controls. Also add an exception-safety audit for the walker (see hypotheses below).

## MR-3 — MEDIUM: Python history reads can block while holding the store lock

### Evidence and reachability

- `tools/history_retention.py:34-50` opens the final file with `os.O_RDONLY | os.O_NOFOLLOW`, without `os.O_NONBLOCK`; `fstat` and the cap are checked only after the open returns.
- `tools/history_retention.py:55-60` uses `open_directory` for the parent, and `open_directory` at `116-137` opens every component with `os.O_RDONLY | os.O_NOFOLLOW`, again without `O_NONBLOCK`. A FIFO used as a directory component blocks before the directory check.
- `load_rows` calls this reader at `182-187`; `prune` and `restore` call it at `437-461` and `473-491`; `main` acquires `lock_context` before loading at `518-542`. `prune` also holds that lock at `439` while reading and validating rows. Thus a blocked read can hold the history/store exclusion for the duration of the block.
- The Ada history wrapper has a 120-second helper timeout (`ada/src/omnid-history_admin.adb:12-16`), but direct operator invocation can block indefinitely, and the wrapper still ties up a root helper and its lock for that interval.

### Dynamic confirmation

The probe imported the real production module and called `read_regular_at`, `read_regular`, and `lock_context` on scratch fixtures:

```text
FINAL_REGULAR    ok bytes=3 rc=0
FINAL_FIFO       rc=124 (two-second timeout)
INTERMEDIATE_FIFO rc=124 (two-second timeout)
LOCK_REGULAR     ok lock acquired rc=0
LOCK_FIFO        ValueError: store lock must be a regular single-link file rc=1
```

The lock-FIFO case is **not** counted as a wedge: its `O_RDWR` open returned and the subsequent `fstat` rejected it on this host. The read and directory-component cases are the confirmed blocking paths.

### Impact and fix sketch

A child able to modify history can make the root history helper wait indefinitely on a FIFO, preventing retention/restoration and blocking other store mutations while the lock is held. **Severity: MEDIUM.**

Add `O_NONBLOCK` to final read opens and every directory-component open (and use `O_DIRECTORY` for directory traversal), then perform the existing `fstat` type checks. Add final-FIFO and intermediate-FIFO regressions for both `read_regular_at` and `open_directory`, plus a lock-held timeout test. Do not “fix” this by merely moving the cap check after `open`.

## MR-4 — MEDIUM: history JSON byte cap does not bound structural memory

### Evidence and reachability

- `tools/history_retention.py:21` sets `CAP = 16 MiB`, and `read_regular_at` at `34-50` enforces that byte cap. There is no row count, node count, or aggregate object-size budget.
- `load_rows` at `182-187` calls `json.loads(raw)` and materializes the complete list and every nested object before returning it. Callers then slice with `rows[-args.keep:]` (`437-461`, `518-542`), but the full object graph has already been allocated and remains live during validation.
- The history directory is child-managed state (`DESIGN.md:196-198`), while this helper runs as root through `ada/src/omnid-history_admin.adb:12-16`. A compromised child can therefore supply a structurally hostile but byte-compliant `index.json`.

This is distinct from the Ada Jsonx node budget: the Python helper has its own decoder and does not inherit that budget.

### Dynamic confirmation

The probe called the real `load_rows` on a regular, single-link, cap-compliant scratch JSON index (the row schema is checked only after this parse):

```text
small control: input_bytes=3       rows=0       maxrss_kib=16132
large case:    input_bytes=8000001 rows=1000000 maxrss_kib=228320
```

The large input was 1,000,000 repetitions of `{"a":1}` (8,000,001 bytes), below the 16 MiB cap. Peak RSS increased by approximately 212,188 KiB over the small control. `ru_maxrss` includes interpreter baseline and is not a precise allocation measurement, but the result directly demonstrates the structural amplification.

### Impact and fix sketch

A roughly 8 MiB hostile index can drive the root helper to hundreds of MiB; a cap-compliant 16 MiB input can be worse. This can cause OOM/kill and, because the helper holds the history lock, deny history and store mutations. **Severity: MEDIUM.**

Use a streaming JSON row reader or a real aggregate node/row budget enforced during decoding, not only after `json.loads`. Retain only the entries needed for retention/validation where possible, and reject excess structure before the full object graph is built. Add a regression with one million small objects and a cap-compliant input, asserting a bounded RSS or a clean budget error.

## MR-5 — LOW: helper exec inherits unrelated descriptors

### Evidence and reachability

- `ada/src/omnid-sys.adb:222-236` creates three ordinary pipes without `FD_CLOEXEC`. The child closes only those three pipes' relevant ends and dup2s stdout/stderr at `253-273`; it does not close other descriptors inherited from the parent.
- The comment at `262-264` says “only the dup'd stdio descriptors survive exec,” but the code does not enforce that statement for unrelated parent descriptors. `Csys.C_Pipe` itself is a plain `pipe` binding (`ada/src/omnid-csys.ads:368-369`).
- `Run_With_Limits` is used by privileged helper dispatch (`ada/src/omnid-privsep.adb:587-599`), sysctl helper execution (`ada/src/omnid-sys.adb:1463-1466`), and history administration (`ada/src/omnid-history_admin.adb:12-16`).

### Dynamic confirmation

The scratch probe opened `/dev/null` as an additional parent descriptor, called the real `Sys.Run_With_Limits` to execute a descriptor-printing helper, and compared a control run:

```text
CONTROL: 0=/dev/null 1=pipe:[...] 2=pipe:[...]
INHERIT: extra_fd=3; child has 0=/dev/null 1=pipe:[...] 2=pipe:[...] 3=/dev/null
```

The extra descriptor survived `execv`, confirming the API-level defect.

### Impact and fix sketch

Any unrelated descriptor present at a helper fork is inherited by the helper and its descendants. Long-lived helpers can consequently retain files, sockets, or pipe endpoints that the parent intended to close, with possible restart/rebind and resource-lifetime consequences. **Severity: LOW**, because the main daemon RPC socketpairs and heartbeat descriptors are already created with cloexec in the audited paths (`ada/src/omnid-daemon.adb:935-939,1056-1077`); this audit did not demonstrate a live listener leak.

Use `closefrom`/`close_range` in the child while preserving the exec-status channel (or move that channel to a reserved descriptor), and mark every descriptor cloexec at creation as defense in depth. Add a sentinel-fd regression and a long-lived-helper descriptor-lifetime test.

## Prior M1–M4 revalidation

| Prior item | Current source and test status |
|---|---|
| **M1 — `Txn.Redact_Secrets` stack amplification** | **Remediated.** `ada/src/omnid-txn.adb:176-253` uses a finalized heap owner and bounded output rather than a document-sized task-stack array. The focused `security_redact_test` passed the small control, tasked 1 MiB input, explicit over-limit failure, and compatibility no-raw-text checks. |
| **M2 — `Wgcrypt.B64_Decode` output capacity** | **Remediated.** `ada/src/omnid-wgcrypt.adb:417-486` computes `Required` and rejects `Required > Out_Buf'Length` before writing at `444-449`. The focused B64 test passed valid decode, short destination, 99-into-96/99, 128/132/4096-key, non-32-byte, and non-1-based output cases. |
| **M3 — uncapped regular/resolver reads** | **Source-remediated; target dynamic suite not rerun.** `Read_Regfile_Capped` (`ada/src/omnid-sys.adb:663-739`), `Read_Privileged_Capped` (`879-949`), and `Read_All_Utf8_Capped` (`1517-1591`) check metadata with `Abi.File_Size_Ok`, enforce `Abi.Add_Within_Cap` per chunk, and require the final total to equal the validated size. `Read_File_Capped` uses cap+1 at `590-656`. The historical M3 32 MiB/`READ_TOO_BIG` evidence is not being presented as a new run. MR-2/MR-3 are separate FIFO-open issues, not a refile of M3. |
| **M4 — redaction fail-open** | **Remediated.** `ada/src/omnid-txn.adb:256-263` returns an empty string on checked failure rather than original potentially secret text; the focused over-limit test confirmed no raw fallback. |

## Dec 17 native artifact and JSON Unicode status

- **BGP native exact-limit path:** `spark-core/src/omnid-boundary-artifacts.ads:2-18` and `.adb:2-12` account for banner, document, and optional final LF; `ada/src/omnid-bgpd.adb:357-374` allocates the checked size and renders into it. The isolated real `Bgpd.Generate` plus `Sys.Sha256_Hex` probe returned:

  ```text
  exact generate_ok=TRUE generated_bytes=1048576 hash_ok=TRUE
  exact_missing_lf generate_ok=FALSE
  over_limit generate_ok=FALSE
  ```

  This is not the open Unbound L3 issue. The full `bgpd_native_test` was not a valid host test: it failed fixture writes/reads because Linux does not provide the OpenBSD `Stat_T` ABI. Those fixture failures are not reported as source regressions.
- **Native Unbound L3:** remains open as documented in `logic-state.md`; the current generator still lacks the BGP-style whole-artifact hash-bound guard. It is not counted again here.
- **Jsonx L1/L2:** remain open as documented in `logic-state.md`. The independent probe in this audit confirmed the cursor behavior (including invalid surrogate bytes and dropped following characters), but it is not a new finding. The existing malformed-`\uZZZZ` test at `ada/boundary_store_test.adb:53-57` does not cover valid surrogate pairs or these cursor cases.

## Coverage

- Inventoried **150 production Ada files / 47,563 lines** under `ada/src` and `spark-core/src`, **42 Python files / 4,646 lines**, and **79 shell files / 8,875 lines**. Relevant Ada test drivers and probes were read separately; generated/ignored build artifacts were not counted as production source.
- Read or substantially traced the runtime in `omnid-sys`, `omnid-toml`, `omnid-jsonx`, `omnid-txn`, `omnid-daemon`, `omnid-privsep`, `omnid-privops`, `omnid-file_bridge`, `omnid-store`, `omnid-registry`, `omnid-cfg`, `omnid-bgpd`, `omnid-unbound`, `omnid-artifact_read`, `omnid-process_bridge`, `omnid-history_admin`, `omnid-proto`, `omnid-csys`, and `omnid-abiio`, plus the SPARK boundary text/ABI/digest/artifact/process/directory modules.
- Reviewed adapter families (PF, interfaces, routes, WireGuard, DHCP, Unbound, BGP, IKED, resolver), installer/build scripts, and relevant security/robustness/native/history test drivers. The SPARK proof obligations were not re-proved; the plain-Ada runtime, libc, and kernel remain outside that proof boundary, as `DESIGN.md:209-251` and `omnid-sys.ads` state.
- Existing `docs/audit-2026-12-22/concurrency.md` and `logic-state.md` were used for de-duplication, not treated as substitutes for this source pass.

## Rejected candidates and hypotheses (not counted)

- **TOML array nesting:** the existing depth-64/65 and 5,000-deep array tests passed; MR-1 is specifically the unbounded table-header/destruction path, not a claim that all TOML nesting is uncapped.
- **Compiler warnings:** `omnid-toml.adb:2132` and `2147` follow `Fail_At`, which raises at `913-925`; they are not missing-return defects. The literal BOM indexes at `2202-2205` are safe because `Parse_Unlocked` creates a 1-based `T` at `3731`. The `Boundary.Artifacts` postcondition indexes are guarded by `Output'First = 1` and `Ok`; no defect was confirmed from the GNAT warnings.
- **Resolver final FIFO:** the prior N5 final-file issue is addressed by `O_NONBLOCK` and `fstat` at `omnid-sys.adb:1530-1545`; it is not refiled. MR-2/MR-3 concern other readers and intermediate components.
- **Python lock FIFO:** the scratch `O_RDWR` lock FIFO was rejected by `fstat` without blocking on this host; it is not counted as a lock-wedge finding.
- **Legacy `Read_File_Capped`:** no production caller was found in the current tree; its cap/exception handling was not promoted to a production finding without reachability.
- **Exception cleanup hypotheses:** `Read_Privileged_Capped` lacks the close-on-exception handler present in the other readers (`omnid-sys.adb:879-949`), and `Openat_Path`/`Run_With_Limits` have allocation-exception windows. A storage-failure injection was not run, so these are hypotheses, not additional confirmed findings.
- **C accept declaration:** `Proto.Accept_Unix` currently passes null address/length at `omnid-proto.adb:190-193`; no live defect was established from the declaration alone.
- **L1/L2/L3 and C1–C6:** already reported elsewhere and deliberately excluded from this count.

## Commands run and results

1. `git rev-parse HEAD` returned the requested `b5b3ba0f9fd1b6cf43a9b55b48733dadc1b6e4cc`. `git status --short` showed only the untracked audit directory; no tracked source diff was present.
2. Focused Ada binaries were compiled from the current sources into scratch object directories. `security_toml_test` depth/deep/error-race and valid/malformed loops (2,000 each) passed. `security_json_test` depth/deep/duplicates/wide and valid/malformed loops (2,000 each) passed. `robustness_json_probe` accepted 10,000 and 100,000 members, rejected 100,001 and 500,000, and accepted a 1,000,002-byte scalar string.
3. `security_redact_test` and `security_b64_test` completed with all checks green. The deep TOML and Unicode probes described above were run; their failing/security-relevant outputs are evidence, not suite passes.
4. `audit_native_probe` passed the BGP exact-limit/hash controls described above. The full `bgpd_native_test` was also attempted and exited 1 on Linux fixture I/O (`unapproved atomic-write directory` / `artifact read failed`); it was not counted as a target result.
5. `audit_fd_probe` confirmed the inherited sentinel descriptor. The C `openat` probe timed out with blocking flags and returned with `O_NONBLOCK`.
6. `python3 ada/tests/test_history_retention.py` ran **16 tests, OK**. The scratch Python FIFO probes timed out as reported; the memory probe produced the baseline/large RSS figures above.
7. `shellcheck -s sh install.sh install-tree.sh ada/build_release_r1.sh ada/build_r1.sh tests/run_io_boundary.sh` returned **0**. A broader shellcheck invocation including test scripts returned informational SC2329/SC2016 notes, not a production source error. All **42 Python files** parsed successfully with `ast.parse` (no bytecode or source changes).
8. Initial full GNAT link attempts on this Linux host failed on OpenBSD symbols including `__errno`, `kevent`, `getpeereid`, `getdents`, `unveil`, and `pledge`. Scratch stubs allowed focused pure/logic and process probes to link; stubs return `ENOSYS` and are not a substitute for OpenBSD runtime validation.

## Limitations

- The host is Linux `7.0.0-48-generic` with GNAT 13; the documented target is OpenBSD 8.0/amd64 with GNAT 16. No OpenBSD `runall.sh`, live daemon, live socket, kqueue, pledge/unveil, or native service apply was run in this audit.
- OpenBSD and Linux C layouts/flag values differ. In particular, exact Ada file-I/O and full native fixture tests are not target-valid on this host. Pure parser, generation/hash, process, and Python probes are reported separately from source-derived OpenBSD reachability.
- No allocation-failure injection, forced fork failure, live FIFO attack on `/var/omnid`, or service restart was performed. MR-1/MR-2 have source plus isolated probe evidence; MR-3/MR-4/MR-5 have direct isolated production-function probes. The remaining target-specific impact statements are explicitly scoped.
- The requested report is the only file written by this audit. Other untracked files in `docs/audit-2026-12-22/` belong to the separate concurrency/logic audits and were not modified.
