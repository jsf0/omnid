# omnid second-pass robustness audit

**Date:** 2026-12-10
**Audited source revision:** `7974ed5ff79c220794ca5b22a4783b2a8e126104`
**Target:** r1, OpenBSD 8.0 / amd64
**Disposition:** the initial pass was audit-only. Follow-up remediation for
N1–N8 is implemented, deployed, and verified. N9 was retracted during
revalidation: its zero-based Ada `String` fixture is unrepresentable.

This is a fresh pass after the ABI and M1–M4 remediations. It covered the new
I/O wrappers, allocation-before-validation patterns, history/state invariants,
parser structure budgets, privileged file types, public string-buffer
contracts, watcher error paths, helper execution, and integer narrowing.
Previously closed F/R/M findings were used as regression baselines, not
re-reported as new bugs.

## Result

Eight defects were confirmed and subsequently remediated. N2 could destroy
rollback history and N1 was a wire-size-reachable worker crash. The remaining
fixes concern partial or malformed state acceptance, privileged liveness,
error-driven CPU churn, and resource budgets. N9 was retracted after the probe
was shown to fail before any production call. The root-authenticated socket
and corrupt/racing-state preconditions limit exploitability; those constraints
remain stated per finding.

| ID | Severity | Finding | Dynamic result |
|---|---|---|---|
| N1 (remediated) | Medium / availability | Secret-name validation copied wire-sized input onto the task stack before rejecting it | Before: 3 MiB and 4 MiB-minus-1-KiB names caused SIGILL. After: normal `False`, exit 0 |
| N2 (remediated) | High / rollback integrity | History order and sequence overflow were not validated before sequence-derived blob writes | Before: both fixtures replaced rollback content. After: appends refused and sentinel blobs preserved |
| N3 (remediated) | Medium / state integrity | `Read_File_Capped` converted a mid-read error into `READ_OK` with a prefix | Before: `READ_OK`, 4096 bytes. After: `READ_IO_ERR`, zero content |
| N4 (remediated) | Medium / concurrency | fstat-based readers accepted a short prefix after premature EOF | Before: `READ_OK`, 4096 bytes. After: `READ_IO_ERR`, zero content |
| N5 (remediated) | Medium / privileged liveness | Resolver reads could block before their byte cap on a non-regular path | Before: FIFO blocked until SIGKILL. After: immediate `READ_NOT_REGULAR` |
| N6 (remediated) | Medium / corrupt-state validation | Store `Skip_Value` accepted malformed JSON in unknown fields | Before: both malformed cases returned `History.Ok=True`. After: both return `False` |
| N7 (remediated) | Medium / availability | Watcher ignored `kevent` error status and lost its intended delay | Before: 1000 iterations in 19 ms. After: supervised-return path with zero drift iterations |
| N8 (remediated) | Low / resource budget | JSON byte caps did not bound structural heap amplification | A 100,001-node total budget accepts 100,000 members and rejects 100,001/500,000 |
| N9 (retracted) | Invalid fixture | Zero-based Ada `String` declarations fail before the API can be called | Valid two-based input/output controls pass with the original implementation |

Evidence is under `/root/omnid-reliability-audit/second-pass/`. Probe sources
were kept outside the production tree. Large fixtures, FIFOs, generated cores,
and injected processes were removed or terminated.

## N1 — secret-name stack exhaustion before validation

### Location and reachability

`ada/src/omnid-store.adb:121-129`:

```ada
Msg : constant String (1 .. Name'Length) := Name;
begin
   if Name'Length > Omnid.Valid.Max_Input then
      return Path_Result'(False, US.Null_Unbounded_String);
   end if;
   if not Omnid.Valid.Valid_Secret_Name (Msg) then
```

The stack copy is elaborated before either guard. `Omnid.Valid.Max_Input` is
the large core ceiling, not a small secret-name limit. Secret operations obtain
the name from the authenticated JSON request, whose frame allowance is much
larger than a worker's safe stack budget. The small control and 1 MiB case do
not establish safety at the admitted protocol maximum.

### Reproduction

The exact exported `Secret_Path` was called in a fresh task with heap-backed
input, avoiding a harness stack copy:

```text
16 bytes:       ok=TRUE,  exit 0, 2140 KiB RSS
1 MiB:          ok=FALSE, exit 0, 4152 KiB RSS
3 MiB:          SIGILL, exit 132
4 MiB - 1 KiB:  SIGILL, exit 132
4 MiB:          SIGILL, exit 132
```

The 3 MiB case fits within the request allowance even after JSON framing. The
probe therefore demonstrates a reachable malformed-request worker crash, not
merely an artificial oversized direct call. The socket remains root-gated;
this is not claimed as an unprivileged remote exploit.

### Required fix

Validate a small operational secret-name limit before any copy or indexing.
Pass a bounded slice to the proved validator or validate the original string
without an attacker-sized temporary. Add a tasked wire-minus-overhead regression
and preserve the valid-name control.

## N2 — valid JSON history can reuse and replace rollback blobs

### Location and reachability

- `ada/src/omnid-store.adb:1048-1074` validates JSON shape and filename tokens
  but not strict sequence order, uniqueness, or `file == "<seq>.conf"`.
- `ada/src/omnid-store.adb:1123-1129` returns the last entry's `Seq + 1`
  without a maximum check and without computing the maximum entry.
- `ada/src/omnid-store.adb:1077-1106` writes the derived blob before any such
  semantic validation.

Unsigned addition wraps at `u64'Last`. A reordered index can select an existing
sequence immediately; a maximum sequence wraps to zero and reaches sequence one
on the following append. These indexes pass the earlier corrupt-history guard
because their JSON and filename tokens are valid.

### Reproduction A — maximum sequence

An isolated `At_Root` store contained sequences 1 and `2^64-1`, plus a sentinel
`1.conf`:

```text
next-after-max= 0
append file=0.conf ok=TRUE
next-after-zero= 1
append file=1.conf ok=TRUE
one-conf=REPLACEMENT-BLOB
```

### Reproduction B — reordered index

An isolated store contained sequence 2 followed by sequence 1, plus a sentinel
`2.conf`:

```text
next-after-reordered= 2
append file=2.conf ok=TRUE
two-conf=REPLACEMENT-BLOB
```

Both replaced the original rollback content. Natural operation will not reach
`2^64` commits, and daemon atomic writers do not normally reorder the index;
the relevant triggers are corrupted, edited, or adversarial state—exactly the
conditions the rollback-integrity guard is supposed to survive.

### Required fix

At history load, require nonzero strictly increasing sequences, unique sequence
numbers and filenames, and exact decimal `seq ↔ filename` agreement. Make
`Next_Seq` return a checked result and reject `u64'Last`. Independently enforce
the same preconditions in `Append_History` before opening any blob. Retain both
fixtures above as permanent regressions.

## N3 — `Read_File_Capped` accepts read errors as successful prefixes

### Location and reachability

`ada/src/omnid-sys.adb:707-762` declares `N` inside the loop and exits on
`N <= 0`, but unlike the other capped readers never checks `N < 0` after the
loop. `ada/src/omnid-cli.adb:619-633` uses this function for `omnid load`.
A valid prefix can therefore be sent for parsing as though the complete file
had been read. If that prefix happens to be valid configuration, an I/O error
can become an unintended partial load.

The same call passes `Unsigned_64'Last - 1` as its cap. The daemon still applies
its 1 MiB load bound later, but the CLI can allocate the whole file plus JSON
before that rejection. That is a separate local resource issue that should be
fixed at the same call site.

### Reproduction

An LD_PRELOAD shim allowed one 4096-byte read, then returned `-1/EIO` on a
1 MiB regular file. Positive controls returned all 1,048,576 bytes.

```text
file kind=READ_OK bytes= 4096
```

The same injected error correctly produced `READ_IO_ERR` in
`Read_Regfile_Capped` and `Read_Privileged_Capped`, isolating the defect to
`Read_File_Capped`.

### Required fix

Keep the read result outside the loop, close on every path, and return
`Read_Io_Err` for any negative result before UTF-8 validation or success. Use
`Sys.Config_Read_Cap` for `omnid load`, reading cap+1 only to reject overflow.
Add the injected-error regression and a normal full-file control.

## N4 — fstat readers do not detect a shrink/short snapshot

### Location and reachability

`ada/src/omnid-sys.adb:766-837` and `942-1009` check the initial `St.Size` and
cap the running byte total, but never compare the final total with `St.Size`.
A normal EOF after a concurrent truncation is indistinguishable from an intact
file at this API. Atomic daemon renames avoid the ordinary self-write case;
external/in-place writers, crashes, and corrupt storage remain in scope for a
configuration/state daemon.

### Reproduction

After a successful 4096-byte read, the shim returned zero while the already
checked metadata still described a 1 MiB regular file:

```text
regfile kind=READ_OK bytes= 4096
priv    kind=READ_OK bytes= 4096
```

Injected `-1` at the same point produced `READ_IO_ERR`, proving these runs test
premature EOF/short-snapshot handling rather than N3's ignored error.

### Required fix

Require the final total to equal the validated initial size and reject a
mismatch as changed/short state. For stronger snapshot semantics, fstat again
after reading and reject metadata changes; atomic rename remains the preferred
writer protocol. Test shrink, growth within cap, and intact-file controls.

## N5 — resolver read can block on a FIFO before the cap

### Location and reachability

`ada/src/omnid-sys.adb:1417-1469`, `Read_All_Utf8_Capped`, uses plain
`O_Rdonly`, with no `O_NONBLOCK` and no regular-file fstat validation. The cap
applies only after open succeeds. The privileged resolver-show path uses this
reader for `/etc/resolv.conf`.

On current r1, `/etc/resolv.conf` is root-controlled; an unprivileged child
cannot plant this FIFO. This is a privileged-parent robustness issue for
corruption, misconfiguration, or root-mediated state, not a claimed current
child-to-root exploit.

### Reproduction

An isolated FIFO was passed to the exact exported function. A regular-file
control returned all bytes; the FIFO probe was still alive in `open` after one
second and required SIGKILL:

```text
allutf8-fifo-blocked=yes
```

The fixture was removed and no live resolver file was touched.

### Required fix

Open with `O_NONBLOCK`, fstat the descriptor, and require a regular file before
reading. Preserve the resolver's intentional symlink-following behavior while
validating the opened target. Add FIFO, symlink-to-regular, non-regular, and
normal-file cases.

## N6 — store unknown values are not parsed as strict JSON

### Location and reachability

`ada/src/omnid-store.adb:585-669` handles unknown object/array values by
counting `{`/`[` and `}`/`]` while ignoring all other non-string content. It
does not track delimiter types or validate values, separators, or tokens.
History, pending, and state parsers call it for unknown fields at lines 761,
879, and 997. This contradicts the module's strict-JSON contract and allows
malformed state to pass the corruption check.

### Reproduction

An otherwise valid one-entry history with unknown `"x":[garbage]` returned:

```text
malformed-history-ok=TRUE entries= 1
```

A mismatched-delimiter case, `"x":[}}`, also returned:

```text
mismatch-history-ok=TRUE entries= 1
```

The iterative implementation does avoid recursive stack exhaustion; that
separate hypothesis was rejected.

### Required fix

Replace delimiter counting with a real validating skip parser: matching
bracket types, valid primitive tokens, object key/colon rules, array/object
separators, and a depth limit. Alternatively, use the checked JSON parser on
the exact unknown-value span and require complete consumption. Add malformed
unknown values for all three state formats, not only valid unknown-field
compatibility cases.

## N7 — `kevent` errors cause a watcher busy loop

### Location and reachability

`ada/src/omnid-watcher.adb:123-139` reads `R.Count` but ignores `R.Kind`.
`ada/src/omnid-abiio.adb:107-131` correctly returns `Io_Error` with count zero
for a failed kqueue call. The watcher interprets that as a normal empty wait,
does not delay, and immediately starts another drift cycle.

The independent content comparison still runs, so this is not a silent loss of
drift detection. A persistent error instead removes the intended three-second
wait and can create CPU and audit churn.

### Reproduction

An LD_PRELOAD shim returned `-1/EIO` for every `kevent` call. The exact watcher
loop, with no-op drift actions, performed 1000 iterations before the probe
stopped it:

```text
watcher-iterations= 1000 elapsed-ms= 19
```

Normal timeout-driven iterations would take roughly 3000 seconds. No live
service was traced or modified.

### Required fix

Branch on `R.Kind`. On `Io_Error`, emit a loud rate-limited event and return for
supervised restart, or use a bounded backoff while explicitly preserving the
content sweep. Do not treat errors as a zero-timeout success. Apply the same
error discipline to failed watch registration.

## N8 — JSON structure has no aggregate node/memory budget

### Location and reachability

`ada/src/omnid-jsonx.adb` enforces nesting depth but allocates one owned value
per scalar/array member without a total node or byte-after-expansion budget.
The wire byte cap therefore does not directly cap heap use. This is a resource
robustness issue, not a demonstrated memory overwrite or an OOM claim.

### Measurement

```text
JSON string, 1,000,002 bytes:  ok=TRUE, 9,780 KiB peak RSS
JSON array,      20,001 bytes: ok=TRUE, 3,052 KiB peak RSS
JSON array,     200,001 bytes: ok=TRUE, 14,544 KiB peak RSS
JSON array,   1,000,001 bytes: ok=TRUE, 58,000 KiB peak RSS
```

The 500,000-scalar array therefore used about 58 times its input size and about
5.9 times the similar-size scalar string's RSS. The linear trend makes larger
admitted requests substantially more expensive, but no 4 MiB/OOM experiment was
run and the external socket remains root-authenticated.

### Required fix

Track total parsed nodes and retained string/container capacity, and fail with
a normal parse error at a defined budget. Consider per-request memory budgets
that include concurrency, not only per-document input bytes. Retain the array
and scalar A/B measurements.

## N9 — retracted: zero-based Ada `String` is unrepresentable

The original probe declared `String (0 .. 31)` and `String (0 .. 43)`. Ada's
`String` index subtype is `Positive`, so those declarations themselves raise
`CONSTRAINT_ERROR` before any decoder or public-key call. Mapping the exception
to the caller's declaration line initially caused the failure to be attributed
to the callee incorrectly.

The unnecessary production edits were reverted. Valid two-based direct-output
and public-output controls pass with the original implementation and are now
permanent `security_b64_test.adb` cases. N9 is therefore not a production bug
and requires no remediation.

## Broad sweep results

- Existing r1 regression battery: **22/22 suites green**.
- Focused security battery: **17/17 scripts green**.
- Host proof/differential battery: **13/13 suites green**, including
  `GNATprove: 4581 checks, 0 unproved`.
- Structured deterministic parser fuzz: **10,000 cases**, zero JSON exceptions
  and zero TOML internal-error results.
- Semgrep: **293 rules, 169 targets, 0 findings**.
- Gitleaks current-worktree scan returned 24 generic-api-key candidates. All
  were triaged as synthetic WireGuard/redaction differential material or code
  identifiers: `ada/w4_privsep_test.adb`, `ada/tests/txn_corpus.txt`, and
  `spark-core/src/omnid-model.adb`. No production credential was identified.

These green suites establish a regression baseline, not proof that the new
boundary cases are safe. Each confirmed finding above is absent from or
outside the effective coverage of those suites.

## Rejected or narrowed candidates

- **General ABI EOF/error conflation:** rejected. `Abiio.Read` returns `-1`
  for `Io_Error`, and the main regular, privileged, resolver, token, and
  protocol loops check it. N3 is the specific missed caller.
- **Silent watcher drift loss:** rejected. The three-second content sweep
  continues independently of kqueue events. N7 is the separate busy-loop bug.
- **Recursive store-parser stack exhaustion:** rejected. `Skip_Value` is
  iterative. N6 is its validation defect instead.
- **Unbounded helper stdout/stderr deadlock:** rejected. `Sys.Run_With_Limits`
  polls both streams and the exec channel, caps output, uses monotonic
  deadlines, kills the process group on failure, and reaps the child.
- **Over-1-MiB `load` TOML stack path:** rejected for the production load path.
  `Txn.Load_Unlocked` rejects content over `Sys.Max_Hash_Input` before parsing.
- **Non-1-based base64 input:** rejected. The decoder uses `S'First`; the
  two-based input control succeeded. N9 is output-side only.
- **A current unprivileged resolver FIFO exploit:** not claimed. The live path
  is root-controlled; N5 is privileged fault/misconfiguration robustness.
- **A demonstrated JSON OOM or remote unprivileged attack:** not claimed. N8
  is measured structural amplification behind root authentication.

## Remediation order

1. **N2 then N1:** preserve rollback evidence and eliminate the wire-sized
   worker crash, each with its exact fixture as a permanent regression.
2. **N3/N4/N5:** make every read error, short snapshot, and non-regular path
   fail before partial content reaches a consumer; cap CLI load at the domain
   bound.
3. **N6/N7:** restore strict state parsing and explicit watcher error handling.
4. **N8 and N9 revalidation:** add the parser memory budget, then re-check the
   decoder fixture before changing production. That revalidation retracted N9.

After implementation, rerun the original probes, all 22 r1 suites, all focused
security suites, host proof/differentials, 399-check live integration,
ktrace/control, baseline restoration, and cold boot before deployment.

## Follow-up remediation and deployment evidence

The N1–N8 fixes are implemented and deployed:

- N1 validates the proved 48-byte secret-name domain directly without a
  wire-sized stack temporary.
- N2 enforces nonzero strictly increasing sequences and exact sequence/file
  agreement at history load, and independently refuses invalid appends before
  opening a blob. Sequence exhaustion uses the unwritable zero sentinel.
- N3 propagates negative reads; `omnid load` now uses the 1 MiB capped,
  nonblocking regular-file reader. N4 requires final byte totals to match the
  validated fstat size. N5 adds nonblocking open, regular-target fstat checks,
  and the same snapshot rule to resolver reads.
- N6 replaces delimiter counting with strict bounded recursive validation of
  unknown JSON values, including numbers, strings, separators, and matching
  delimiters.
- N7 emits `WATCHER_KEVENT_FAILED` and returns for supervised restart on any
  kqueue error.
- N8 adds `Jsonx.Max_Parse_Nodes = 100001`, including the root. The permanent
  suite accepts 100,000 members and rejects 100,001 and 500,000, with normal
  scalar-string controls.
- N9 is retracted as documented above; the decoder implementation was left
  unchanged and two-based output controls were retained.

The real r1 history passed the new invariants read-only with 4,698 entries
before installation. Final verification: 22/22 r1 suites, 18/18 focused
security suites including `run_security_robustness.sh`, 13/13 host suites,
reliability fixtures, 399/399 live integration checks with exact baseline
restoration, 4/4 ktrace checks, and 26/26 authenticated control checks before
and after a real cold boot. The cold boot preserved config/token/installed
binary hashes, passed audit, emitted fresh events, parsed the final 4,770-entry
history, and retained working DNS and outbound TCP. An initial runfile-stat
race in the post-boot harness was corrected with a bounded wait and the checks
were rerun successfully on the same boot.
