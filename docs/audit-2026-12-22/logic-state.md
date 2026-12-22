# omnid logic and state audit — 2026-12-22

## Scope and verdict

- **Repository:** `/home/joe/workspace/omnid`
- **Audited HEAD:** `b5b3ba0f9fd1b6cf43a9b55b48733dadc1b6e4cc` (verified with `git rev-parse HEAD`).
- **Result:** **7 confirmed findings**: 3 HIGH and 4 MEDIUM. Four were reproduced with isolated OpenBSD/r1 probes; three are source-proven state-machine defects and are identified as such below.
- **Audit mode:** read-only with respect to production. No source file, installed package, live configuration, live socket, or service was changed. Test builds and probe files were confined to the repository's ignored build directories or `/tmp` on r1 and the Hermes scratch directory.
- **Evidence notation:** **D** means dynamically exercised; **S** means confirmed by a concrete source/state trace but not fault-injected in this audit.

## Findings index

| ID | Severity | Evidence | Finding |
|---|---|---|---|
| L1 | MEDIUM | D | `Jsonx` over-advances the cursor after a Unicode escape; a following character is silently discarded, and an escape-only string is rejected. |
| L2 | MEDIUM | D | The store JSON decoder accepts an isolated low surrogate and can admit invalid UTF-8 in `pending.json.prev_blob`. |
| L3 | HIGH | D | A valid native Unbound configuration can generate an artifact over the 1 MiB state-hash bound; the post-apply hash fails before commit is recorded. |
| L4 | HIGH | S | Crash recovery unlinks WAL evidence before knowing whether redeployment succeeded, then reports `ok=true, recovered=true` even when every revert rung failed. |
| L5 | MEDIUM | S | A corrupt pending file disables the commit-confirm timer and is reported by `status` as no pending commit. |
| L6 | MEDIUM | S | A non-confirming commit can be applied and recorded even when clearing an older pending timer fails; the error return does not revert it. |
| L7 | HIGH | D | The wire accepts commit comments up to 4 MiB, while history accepts only 4096 bytes; one 5000-byte comment makes the history index unreadable and blocks future history appends. |

## Detailed findings

### L1 — `Jsonx` Unicode escape cursor skips the next character

**Evidence**

- `ada/src/omnid-jsonx.adb:353-365`: `Parse_String_Body` maintains a cursor before/inside the string and returns when it sees the closing quote.
- `ada/src/omnid-jsonx.adb:349`: `Hex4` advances `P.Pos` by four for the four hex digits.
- `ada/src/omnid-jsonx.adb:391-425`: the `\u` arm additionally increments the cursor before `Hex4` and then increments it again in the common escape epilogue.
- `ada/src/omnid-jsonx.adb:431`: the outer string loop increments the cursor again.
- `ada/src/omnid-jsonx.adb:663-664`: parsed string values are returned through this same routine.

**Trigger sequence (D)**

The isolated probe called the real `Omnid.Jsonx.Parse_Ok` with JSON strings containing `"\u0041"` and `"\u0041x"`:

```text
json-ascii=ok:"A"
json-u-alone=error
json-u-followed-by-x=ok:"A"
```

The second input is valid JSON and should decode to `Ax`; it decodes to `A`, dropping `x`. The first is also valid JSON and should decode to `A`, but is rejected because the cursor runs past the closing quote. The same arm has no surrogate-pair composition logic.

**Impact / severity**

This is silent data corruption, not just a rejection: Unicode escapes in operation names, content, comments, secret values, or RPC keys can change the bytes that are subsequently validated and dispatched. It affects the authenticated control path and privileged JSON consumers. Rated MEDIUM because the control socket is authenticated/root-only; no unprivileged remote exploit is claimed.

**Fix sketch**

Rewrite the string scanner around one explicit cursor invariant (before the next unconsumed byte), or make the Unicode arm consume exactly the escape and let the common loop advance once. Add table-driven tests for `\uXXXX` at the end of a string, before every kind of following character, and for surrogate pairs. Reject isolated surrogates and invalid resulting UTF-8.

### L2 — isolated low surrogates are accepted into pending state

**Evidence**

- `ada/src/omnid-store.adb:454-470`: the store decoder reads a `\uXXXX` value.
- `ada/src/omnid-store.adb:471-502`: a high surrogate is required to be followed by a low surrogate.
- `ada/src/omnid-store.adb:503-504`: every other value, including an isolated low surrogate `DC00..DFFF`, is passed directly to `Append_Utf8`.
- `ada/src/omnid-store.adb:919-922`: `prev_blob` is assigned from that decoder.
- `ada/src/omnid-store.adb:950-953`: pending validation checks transaction ID, hash, and only the byte length of `prev_blob`; it does not require valid UTF-8.
- `ada/src/omnid-store.adb:1252-1256`: a successful parse returns `Pending_Result'(True, True, ...)`.

**Trigger sequence (D)**

A private store received a pending document with valid `txn_id`, `deadline`, `prev_state_hash`, and `ts`, but with:

```json
"prev_blob": "\uDC00"
```

The real `Store.Read_Pending` result was:

```text
pending-write=TRUE,error=
pending-low-surrogate=accepted,prev_blob_utf8=FALSE,prev_blob_bytes= 3
```

The decoded three bytes are the invalid UTF-8 encoding of a surrogate code point.

**Impact / severity**

A malformed or tampered pending record is treated as authoritative. At expiry, `Txn.Expiry_Revert` can attempt to deploy this invalid previous blob, causing a parse/deploy failure or inconsistent recovery instead of the required loud corrupt-state handling. Rated MEDIUM because it requires a writable store or a malformed persisted record, not an unauthenticated network input.

**Fix sketch**

Reject isolated low surrogates in `Parse_Str` (and validate the complete decoded string as UTF-8 at the trust boundary). In particular, require `Omnid.Boundary.Text.Valid_Utf8` for `prev_blob` before returning a present pending record. Prefer sharing one corrected Unicode decoder between store JSON and `Jsonx`.

### L3 — native Unbound artifact exceeds the state-hash limit after admission

**Evidence**

- `ada/src/omnid-checked_config.adb:5-10`: the original TOML blob is capped at `Sys.Config_Read_Cap` (1 MiB).
- `ada/src/omnid-cfg.adb:640-650`: native Unbound expansion is separately allowed up to 15 MiB.
- `ada/src/omnid-cfg.adb:817-822`: only expansion overflow is rejected; there is no corresponding 1 MiB generated-artifact check.
- `ada/src/omnid-unbound.adb:133-162`: native generation prepends a banner to the expanded document and appends a final LF when needed, without a `Max_Hash_Input` guard.
- `ada/src/omnid-sys.ads:57-67,101-110`: `Max_Hash_Input` is 1 MiB and `Sha256_Hex` refuses larger input.
- `ada/src/omnid-service_evidence.adb:6-13`: artifact observation converts that refusal into `artifact exceeds the identity budget`.
- `ada/src/omnid-registry.adb:656-660`: the registry includes Unbound observation in the universe hash.
- `ada/src/omnid-txn.adb:658-670`: post-apply hash failure returns a `verify` error; `Record_Deploy` is not reached until `681-691`.

**Trigger sequence (D)**

The probe admitted a native Unbound TOML document made from short `#x` comment lines:

```text
unbound-raw-bytes= 1048574,within-cap=TRUE
unbound-generate-ok=TRUE,artifact-bytes= 1048621,direct-hash-ok=FALSE,state-observation-ok=FALSE,state-observation-error=artifact exceeds the identity budget
unbound-large-write=TRUE
```

The generated file was also checked with the real OpenBSD validator:

```text
/usr/sbin/unbound-checkconf /tmp/omnid-unbound-large.conf
unbound-checkconf: no errors in /tmp/omnid-unbound-large.conf
```

Thus the raw input is within the 1 MiB load cap, the generated native artifact is accepted by `unbound-checkconf`, and the artifact is 45 bytes over the state-hash limit.

**Impact / severity**

A configuration that passes admission and native validation cannot complete a deploy: the post-apply observation fails before `Record_Deploy`. Depending on the prior state, the apply has already happened and must be reverted, so this is both an availability defect and a partial-state risk. Rated HIGH.

**Fix sketch**

Add an Unbound equivalent of the existing BGP native-size check (`ada/src/omnid-cfg.adb:850-861`, `ada/src/omnid-bgpd.adb:357-374`) at validation/generation time, before apply. Alternatively implement streaming SHA-256 and propagate it through artifact observation, state, history, and restore; do not silently truncate or hash a partial artifact. Add exact-limit and just-over-limit native Unbound tests, including banner/final-LF accounting.

### L4 — crash recovery discards WAL evidence and reports false success

**Evidence**

- `ada/src/omnid-txn.adb:1541-1548`: every leftover WAL is unlinked before `Revert_Ladder` is called; unlink failures and exceptions are ignored with `null`.
- `ada/src/omnid-txn.adb:1564-1579`: the committed text is collapsed and a single LKG rung is built.
- `ada/src/omnid-txn.adb:1579-1582`: after `Rb := Revert_Ladder(...)`, the outer result is unconditionally set to `ok=true` and `recovered=true`; the nested revert result is only attached as data.
- `ada/src/omnid-txn.adb:432-450`: `Revert_Json` explicitly represents `Rb.Ok=false` as `ok=false`, so the outer success can coexist with a failed nested revert.

**Trigger sequence (S)**

1. A commit dies after applying but before recording, leaving a WAL entry.
2. Startup lists the entry and unlinks it at `1543`, ignoring any unlink error.
3. The committed baseline is unreadable, or all adapter/revert rungs fail.
4. `Revert_Ladder` returns `Rb.Ok=false`, but `Crash_Recovery` returns `ok=true, recovered=true` and the WAL is already gone.

**Impact / severity**

Startup can claim recovery while the kernel and committed state remain diverged, and the next restart no longer has the WAL evidence that would have triggered another recovery attempt. This violates the crash-recovery contract in `DESIGN.md:52-60`. Rated HIGH because it is a failure of the primary crash-safety mechanism.

**Fix sketch**

Treat WAL deletion as the final step of a verified recovery. Preserve each WAL entry until `Revert_Ladder` returns `Rb.Ok=true` and the desired state is verified; propagate unlink failures. Set outer `ok`/`recovered` from the actual revert result, or return an explicit recovery-failed response with the nested detail.

### L5 — corrupt pending state disables confirmation and disappears from status

**Evidence**

- `ada/src/omnid-store.adb:1244-1256`: only genuine absence is `Present=False`; malformed or unreadable pending data returns `Ok=False`.
- `ada/src/omnid-daemon.adb:659-674`: the timer logs `PENDING_UNREADABLE` but does not call `Txn.Expiry_Revert` when `Pending.Ok` is false.
- `ada/src/omnid-txn.adb:1857-1872`: `Status` emits a pending object only for `Pnd.Ok and then Pnd.Present`; every other case emits JSON null.

**Trigger sequence (S)**

1. A commit-confirm transaction is live with a deadline.
2. `pending.json` is truncated, malformed, or unreadable.
3. The timer emits a warning once per minute but performs no expiry revert.
4. `omnid status` emits `"pending": null`, indistinguishable from the absence of a timer.

**Impact / severity**

The automatic safety net is disabled until manual repair, while the normal status response hides the armed transaction. The periodic event is a useful warning, but it does not restore the safety property. Rated MEDIUM.

**Fix sketch**

Fail closed on unreadable pending state: expose an explicit unreadable/error state to operators, block new mutations until it is repaired, and recover the deadline/previous blob from durable WAL or another verified copy. Do not convert parse/read failure to absence. Add corrupt-pending expiry and status tests.

### L6 — non-confirming commit ignores the consequences of a failed pending clear

**Evidence**

- `DESIGN.md:52-60`: non-confirmed commits clear an older pending timer before dropping their own WAL; pending/WAL unlinks must be durable before success.
- `ada/src/omnid-txn.adb:1070-1078`: after the new deploy has already run, the non-confirm branch calls `St.Clear_Pending`; failure returns a store error immediately.
- `ada/src/omnid-txn.adb:1079-1089`: WAL cleanup and `COMMIT_OK` are only reached when that clear succeeds.
- `ada/src/omnid-store.adb:1267-1284`: `Clear_Pending` correctly propagates unlink failure and verifies absence; the defect is the missing transaction response in the caller.

**Trigger sequence (S)**

1. An older pending timer `P_old` exists.
2. A non-confirming commit for `B` applies and records `B`.
3. `Clear_Pending` fails because unlink is denied or the path remains.
4. `Commit` returns an error at `1074-1076` without running a revert ladder or cleaning the new WAL. `B` remains committed/live and `P_old` remains armed; its later expiry can deploy an older `Prev_Blob`.

**Impact / severity**

The caller sees a failed commit even though a new configuration is live, and the old timer can subsequently revert an unintended generation. This is a distinct residual of the earlier pending-clear class, not the already-remediated false-success behavior of `Clear_Pending` itself. Rated MEDIUM.

**Fix sketch**

Make pending disarm part of the commit transaction. On clear failure, either engage the verified revert ladder to the pre-`B` blob while preserving WAL/pending evidence, or otherwise roll back the new commit before returning the error. Emit `COMMIT_OK` only after the old timer is confirmed absent and the new transaction is in a consistent state. Inject a denied-unlink case into the non-confirming commit path.

### L7 — commit-comment length mismatch makes history self-corrupt

**Evidence**

- `spark-core/src/omnid-boundary-commands.ads:39-45`: `V_Commit` accepts `M'Length <= 4 * 2**20` and valid UTF-8.
- `spark-core/src/omnid-boundary-public_values.ads:10-11`: the public/history comment validator accepts only `S'Length <= 4096` plus valid UTF-8.
- `ada/src/omnid-daemon.adb:159-160`: an admitted commit is passed directly to `Txn.Commit` with the wire comment; there is no 4096-byte check on this path.
- `ada/src/omnid-txn.adb:490-496`: `Record_Deploy` places the caller's comment directly into the history entry.
- `ada/src/omnid-store.adb:1144-1154`: `History` rejects the entire index when `Public_Values.Comment` is false.
- `ada/src/omnid-store.adb:1191-1202`: `Append_History` writes the blob and index without first enforcing that same comment bound.
- `ada/src/omnid-txn.adb:503-541`: `Record_Deploy` continues through committed/candidate/state writes after a successful index write, so the first bad-comment commit can be live while its index is already unreadable.
- `ada/src/omnid-store.adb:1219-1233`: after history becomes unreadable, `Next_Seq` returns 1 and later appends refuse to replace the corrupt index.

**Trigger sequence (D)**

The probe used a 5000-byte ASCII comment and the real validators/store:

```text
history-comment-5000-wire=TRUE,public-comment=FALSE
history-append- 1=TRUE,error=
history-append- 2=FALSE,error=history index corrupt; refusing to replace rollback history
history-after-two-5000-byte-comments-ok=FALSE
```

The first append succeeds and writes an index that the next read rejects; the second append is refused.

**Impact / severity**

An ordinary authenticated commit with a comment longer than 4096 bytes can disable history and rollback after the configuration has already been applied. Future history appends fail closed, so this is not recoverable by simply retrying the same operation. Rated HIGH.

**Fix sketch**

Enforce one bound at command admission and again before any apply/history write. The man page documents 4096 bytes, so the smallest consistent fix is to reject commit comments over 4096 in `Boundary.Commands.Values_Ok` (and defense-in-depth in `Txn.Commit`/`Append_History`). Alternatively raise every consumer to 4 MiB and enforce a history-index byte budget. Test 4096, 4097, and multibyte UTF-8 boundaries.

## Prior Dec 17 issues and de-duplication

- **Native BGP artifact bound:** revalidated at `ada/src/omnid-bgpd.adb:357-374` and `ada/src/omnid-cfg.adb:850-861`; the BGP native renderer has an explicit size guard, and `ada/bgpd_native_test.adb:578-605` covers the exact limit. This prior issue is not refiled. L3 is a separate Unbound path with no equivalent guard.
- **Store non-hex `\u` handling:** `ada/src/omnid-store.adb:381-393` now returns `-1` for non-hex characters and the callers reject them; the earlier `Hex_Val` exception problem is not refiled. L2 concerns a different case (isolated low surrogates), and L1 concerns the separate `Jsonx` cursor implementation.
- **Pending clear durability:** the current `Clear_Pending` implementation propagates unlink errors and verifies removal (`ada/src/omnid-store.adb:1267-1284`). L6 is not a duplicate of that remediated false-success bug; it is the non-confirming commit caller's missing revert after a correctly reported clear failure.
- **Concurrency report:** `docs/audit-2026-12-22/concurrency.md` covers concurrent recovery/startup and lock/read races. L4 is about recovery's error propagation and WAL lifetime, not C3's concurrent-startup interleaving; L5 is corrupt-state projection, not C5's mixed-generation read race. Same-millisecond transaction IDs remain its H2 hypothesis and are not counted here.

## Rejected candidates and hypotheses

- **Strict load versus non-strict commit decoding:** `Txn.Load` requests strict fields, while `Run_Deploy` uses the legacy decoder for existing revision/candidate data. The TOML decoder explicitly documents legacy compatibility; no concrete unsupported-unknown-field deployment was established, so this is not counted.
- **Empty expected artifact versus absent artifact:** the generic `Artifact_Read.Compare` distinction is not reachable as a false `Same` result in the current native/typed call paths: empty expected artifacts are skipped or generators produce a nonempty banner/document. No finding filed.
- **Validation failure automatically reverting:** the previous-config rung is an intentional safety mechanism, not by itself a defect.
- **Service probe failure treated as not running in drift paths:** audit/verify and the registry's observation path have separate failure handling; no standalone false-success transition was confirmed from this pattern alone.
- **Raw JSON control characters and surrogate-pair coverage in `Jsonx`:** included in L1's parser-correctness fix rather than filed as separate low-value findings; no additional dynamic claim is made.

## Coverage

Reviewed the configuration/TOML admission and validation path, transaction load/commit/confirm/expiry/revert/recovery/status paths, history/pending/state/WAL stores, registry apply/verify/drift paths, native artifact generation and observation for the adapter families, `Jsonx` and operator-wire decoding, public value constraints, and the daemon timer/status path. Also reviewed the existing concurrency report and prior Dec 17 native-artifact/JSON findings to avoid duplicate reports.

The audit did not attempt to re-prove the entire SPARK core or perform a memory-safety/performance audit. The findings are limited to the stated logic, persistence, parsing, and state-transition scope.

## Commands run and results

1. **Revision/status:**
   ```sh
   git rev-parse HEAD && git status --short
   ```
   Returned the requested HEAD and only the untracked `docs/audit-2026-12-22/` audit directory. No production source changes were present.

2. **Existing host boundary tests:**
   ```sh
   sh tests/run_io_boundary.sh
   ```
   **PASS**: release I/O dependency gate (3 mains, zero direct shell-to-core dependencies), Python suites of 2, 3, 4, and 16 tests all OK, and the final `I/O boundary gates` check passed.

3. **Isolated OpenBSD/r1 probe:** copied the current `ada/src` and `spark-core/src` trees plus a scratch `Logic_Audit_Probe.adb` to `/tmp/omnid-logic-audit`; built and ran against a fresh private `/tmp/omnid-logic-audit-run` root:
   ```sh
   gnatmake -D obj -Iada/src -Ispark-core/src -o probe /tmp/Logic_Audit_Probe.adb
   ./probe /tmp/omnid-logic-audit-run
   ```
   Final build succeeded. The probe exercised the real `Jsonx`, `Store`, `Checked_Config`, `Unbound`, `Service_Evidence`, and boundary validators. Key output:
   ```text
   json-ascii=ok:"A"
   json-u-alone=error
   json-u-followed-by-x=ok:"A"
   pending-write=TRUE,error=
   pending-low-surrogate=accepted,prev_blob_utf8=FALSE,prev_blob_bytes= 3
   unbound-raw-bytes= 1048574,within-cap=TRUE
   unbound-generate-ok=TRUE,artifact-bytes= 1048621,direct-hash-ok=FALSE,state-observation-ok=FALSE,state-observation-error=artifact exceeds the identity budget
   unbound-large-write=TRUE
   history-comment-5000-wire=TRUE,public-comment=FALSE
   history-append- 1=TRUE,error=
   history-append- 2=FALSE,error=history index corrupt; refusing to replace rollback history
   history-after-two-5000-byte-comments-ok=FALSE
   ```
   The host's `r1` SSH alias did not resolve in this session, so the explicit endpoint `root@45.77.111.139` with `/home/joe/.ssh/r1` was used. No live r1 configuration or service was touched.

4. **Real native validator on the probe artifact:**
   ```sh
   /usr/sbin/unbound-checkconf /tmp/omnid-unbound-large.conf
   ```
   **PASS**: `unbound-checkconf: no errors`.

5. **Existing JSON security suite in the isolated r1 copy:**
   ```sh
   sh ada/tests/run_security_json.sh
   ```
   **PASS / OVERALL=0**: depth, duplicate-key, deep hostile, wide, malformed bounded-heap, and RPC loop checks all passed. This suite does not exercise the Unicode-cursor cases in L1.

## Limitations

- The full OpenBSD `ada/tests/runall.sh`, live integration tests, and a live daemon restart were not run.
- L1, L2, L3, and L7 have direct isolated probe evidence. The probes did not run a complete `Txn.Commit` for L3 or L7; their deploy/history consequences are traced from the cited callers. L4, L5, and L6 are source-proven but were not dynamically fault-injected; their trigger sequences are stated explicitly.
- The native Unbound probe used a real `unbound-checkconf` invocation on an isolated file, not a live Unbound service apply.
- No claim is made about production runtime behavior beyond the audited source and the isolated tests above.
