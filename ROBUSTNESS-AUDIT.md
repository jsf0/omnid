# omnid second-pass robustness audit

**Date:** 2026-12-10
**Audited source revision:** `7974ed5ff79c220794ca5b22a4783b2a8e126104`
**Target:** r1, OpenBSD 8.0 / amd64
**Disposition:** audit and isolated probes only; no production implementation
files were modified and no live configuration or service state was changed.

This is a fresh pass after the ABI and M1–M4 remediations. It covered the new
I/O wrappers, allocation-before-validation patterns, history/state invariants,
parser structure budgets, privileged file types, public string-buffer
contracts, watcher error paths, helper execution, and integer narrowing.
Previously closed F/R/M findings were used as regression baselines, not
re-reported as new bugs.

## Result

Nine new findings were confirmed. N2 can destroy rollback history and N1 is a
wire-size-reachable worker crash. The remaining findings concern partial or
malformed state acceptance, privileged liveness, error-driven CPU churn, and
resource/API boundaries. The root-authenticated socket and the need for
corrupt/racing state in several cases limit exploitability; those constraints
are stated per finding rather than omitted.

| ID | Severity | Finding | Dynamic result |
|---|---|---|---|
| N1 | Medium / availability | Secret-name validation copies up to wire-sized input onto the task stack before rejecting it | 3 MiB and 4 MiB-minus-1-KiB names terminated with SIGILL/exit 132 |
| N2 | High / rollback integrity | History order and sequence overflow are not validated before sequence-derived blob writes | Reordered and max-sequence indexes both replaced `ORIGINAL-ROLLBACK-BLOB` |
| N3 | Medium / state integrity | `Read_File_Capped` converts a mid-read error into `READ_OK` with a prefix | Injected error after 4 KiB returned `READ_OK`, 4096 bytes |
| N4 | Medium / concurrency | fstat-based readers accept a short prefix after premature EOF | Both regular and privileged readers returned `READ_OK`, 4096 bytes, after an injected early EOF on 1 MiB metadata |
| N5 | Medium / privileged liveness | Resolver reads can block before their byte cap on a non-regular path | An isolated FIFO left the exact reader blocked until SIGKILL |
| N6 | Medium / corrupt-state validation | Store `Skip_Value` accepts malformed JSON in unknown fields | `[garbage]` and mismatched `[}` both produced `History.Ok=True` |
| N7 | Medium / availability | Watcher ignores `kevent` error status and loses its intended delay | 1000 drift iterations completed in 19 ms under persistent injected errors |
| N8 | Low / resource budget | JSON byte caps do not bound structural heap amplification | A 1,000,001-byte array reached 58,000 KiB RSS; a similar string used 9,780 KiB |
| N9 | Low / public API | Zero-based output buffers crash base64/public-key functions | `decode0` and `pub0` raised `CONSTRAINT_ERROR`; nonzero-based input worked |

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

## N9 — zero-based output buffers raise in base64 APIs

### Location and reachability

`ada/src/omnid-wgcrypt.adb:441` initializes `O : Natural` from
`Out_Buf'First - 1`; a zero-based output underflows before decoding.
`Wg_Public_From_Private` also uses a whole-array assignment at line 523 rather
than assigning the caller's slice by position. The public specs do not declare
a 1-based precondition. Production uses 1-based buffers, so this is an API
robustness bug, not a live daemon exploit.

### Reproduction

```text
decode0 -> CONSTRAINT_ERROR, exit 2
pub0    -> CONSTRAINT_ERROR, exit 2
input2  -> ok=TRUE len=32, exit 0
```

The nonzero-based input control works; output indexing is the failing side.

### Required fix

Use an integer output cursor initialized from `Out_Buf'First - 1`, and assign
`Pub (Pub'First .. Pub'First + 43)` from the encoded result. Add zero-, one-,
and two-based input/output controls, plus the existing capacity cases.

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
4. **N8/N9:** add parser memory budgets and total string-base-safe decoder API
   tests.

After implementation, rerun the original probes, all 22 r1 suites, all focused
security suites, host proof/differentials, 399-check live integration,
ktrace/control, baseline restoration, and cold boot before deployment.
