# omnid memory-safety audit addendum

**Date:** 2026-12-10  
**Audited source revision:** `0be0518dec9a96492bdc4b25c6c0c55394b5c525`  
**Target used for compilation and probes:** r1, OpenBSD 8.0 / amd64  
**Disposition:** the initial pass was audit-only. The follow-up ABI validation
layer and M3 remediation are implemented and deployed in the current change
set; M1, M2, and M4 remain open and are not represented as fixed.

This pass followed the completed reliability deployment. It looked specifically
for bounds/capacity errors, excessive stack allocation, unbounded allocation,
C ABI/layout mismatches, ownership/lifetime defects, and parser recursion
outside the SPARK proof boundary. The previous F1–F29 remediations were treated
as regression baselines, not rediscovered as new findings.

## Result

Three defects were reproduced in the exact production functions:

| ID | Severity | Finding | Observed result |
|---|---|---|---|
| M1 (open) | Medium | Tasked redaction allocates roughly 15× input on the stack | 1 MiB input terminated with exit 132 / SIGILL; small control passed |
| M2 (open) | Medium | Base64 decoding does not check output-buffer capacity | 128 characters returned `False`; 132 raised `CONSTRAINT_ERROR` at `omnid-wgcrypt.adb:465` |
| M3 (remediated) | Medium | Regular-file and resolver reads buffer arbitrary file sizes | Before: a 32 MiB file reached 105,976 KiB RSS. After: `READ_TOO_BIG`, 1,916 KiB RSS |
| M4 (open) | Low / latent | Redaction overflow returns the original, potentially secret text | Source-confirmed fail-open branch; normal-size reproduction was not claimed |

No silent out-of-bounds write, use-after-free, double-free, or C structure
overwrite was demonstrated. Ada's bounds checks converted M2 into an exception;
M1 killed the tasked process; M3 was unbounded resource consumption. These are
availability and memory/resource-safety defects, not evidence of arbitrary code
execution.

## M1 — Medium: 1 MiB redaction input kills a worker through stack exhaustion

### Location and reachability

`ada/src/omnid-txn.adb:160-177`, `Txn.Redact_Secrets`:

```ada
T    : constant String := One_Based (Text);
Maxb : constant Natural :=
  (if T'Length < 2 ** 26 then T'Length * 15 + 16
   else 2 ** 27 - 1);
Outp : String (1 .. Maxb);
```

The wrapper allocates `Outp` before calling the proved redactor. A normal
configuration may be 1 MiB, so `Outp` can exceed 15 MiB in a worker task.
The operation is reachable through:

- `ada/src/omnid-daemon.adb:170-183`, `config`, once for committed and once for
  candidate text;
- `ada/src/omnid-txn.adb:1559-1614`, `Diff`, on the rendered unified diff.

This is outside the SPARK proof boundary. The proved core handles insufficient
output capacity; it cannot prove that the caller's local stack allocation is
safe.

### Reproduction

An isolated Ada task called the exact exported `Txn.Redact_Secrets` function.
No configuration or service state was changed.

```text
16-byte control:
  redact-start input= 16
  redact-ok input= 16 output= 17
  exit 0

1 MiB case:
  redact-start input= 1048576
  exit 132 (128 + SIGILL)
  /usr/bin/time: Command terminated abnormally
```

An ELF core file was produced and its identity checked; engagement cores were
then removed. The small control expects redactor line semantics—the output is
the input plus its emitted trailing LF—not byte equality without the LF.

### Required fix

Do not allocate a 15× local buffer. Stream redaction into bounded heap storage,
or compute a tight line-based bound and allocate it with exception-safe heap
ownership. The proved contract bounds output by input plus 14 per line; a flat
15× buffer is both unnecessarily large and stack-unsafe. Keep the 1 MiB tasked
regression and a small valid-output control. M4 must be fixed at the same time
rather than moving this allocation to heap while retaining the raw-text error
return.

## M2 — Medium: file-backed WireGuard keys can exceed the base64 output buffer

### Location and reachability

`ada/src/omnid-wgcrypt.adb:417-479`, `B64_Decode`, derives its output count
from input length but never compares it with `Out_Buf'Length`.
`Wg_Public_From_Private` supplies a fixed 96-byte buffer at lines 484-499.

The embedded-key path validates the 44-character WireGuard key form earlier.
The file-backed path is different:

- `ada/src/omnid-wg.adb:361-377`, `Resolve_Private_Key`, reads the secret file;
- `ada/src/omnid-wg.adb:426-441`, `Expected_Pubkey`, calls
  `Wg_Public_From_Private` without first requiring 44 input characters.

Secret input may be 4096 bytes, and model validation intentionally validates
the secret path before content is resolved during apply/verify. Thus a
syntactically valid base64 value longer than 128 characters reaches the local
buffer overflow check and raises instead of returning the documented `False`.

### Reproduction

The exact exported production function was called with `'A'` repeated to the
stated length:

```text
44 chars   -> b64-result ok=FALSE, exit 0 (33 decoded bytes: normal rejection)
128 chars  -> b64-result ok=FALSE, exit 0 (96 decoded bytes: normal rejection)
132 chars  -> CONSTRAINT_ERROR at omnid-wgcrypt.adb:465, exit 2
4096 chars -> CONSTRAINT_ERROR at omnid-wgcrypt.adb:465, exit 2
```

The 132-character case decodes to 99 bytes, exceeding the 96-byte destination.
The Ada index check prevented a silent overwrite; the contract violation and
resulting availability failure remain real.

### Required fix

Reject non-44-character private-key text before decoding, and also make
`B64_Decode` itself capacity-safe by calculating the required output size and
returning `False` before any write when it exceeds `Out_Buf'Length`. Add 44,
128, 132, and 4096-character cases plus a valid 32-byte known-answer control.

## M3 — Medium: uncapped file reads permit large transient and retained allocations

### Location and reachability

`ada/src/omnid-sys.adb:762-808`, `Read_Regfile`, checks that the descriptor is
a regular file but reads until EOF without a byte limit. It is used by:

- candidate and committed reads in `ada/src/omnid-store.adb`;
- history index/blob, pending state, and recorded state reads;
- event-tail reads in `ada/src/omnid-event.adb`;
- canonical quarantine in `ada/src/omnid-txn.adb`;
- multiple secret-file readers and boot-artifact drift paths.

Large persistent state can therefore crash the long-lived child during normal
operations or startup, creating repeated recovery rather than a clean
`Read_Too_Big` error. The current history index is already larger than 1 MiB,
so a blind global 1 MiB cap would break a valid deployed system; limits must be
chosen per domain and paired with a history-retention design.

A second implementation, `ada/src/omnid-sys.adb:1378-1409`,
`Read_All_Utf8`, is also uncapped. `Rq_ResolvShow` calls it from the privileged
parent at `ada/src/omnid-privsep.adb:1180-1186`. On the audited r1 state,
`/etc/resolv.conf` was a root-owned regular file, not a symlink into the
child-writable artifact, so this audit does not claim a current child-to-parent
exploit through that path. It remains a privileged-parent robustness gap for
corrupt or unexpectedly large resolver state.

### Reproduction

The production `Read_Regfile` was run on isolated regular files and measured
with `/usr/bin/time -l`:

```text
4,096-byte file:
  READ_OK, 4,096 bytes
  peak RSS 1,960 KiB

33,554,432-byte (32 MiB) file:
  READ_OK, all 33,554,432 bytes
  peak RSS 105,976 KiB
  1.50 real seconds
```

The roughly 103 MiB process for a 32 MiB input reflects accumulation and
subsequent whole-string copies/validation, not merely the file's required
storage. Temporary large files were removed after measurement.

### Required fix

Add capped regular-file and resolver-read APIs that enforce both metadata and
actual-byte limits, closing descriptors on every exception path. Migrate each
caller to an explicit domain bound. Resolver content already has a 64 KiB
privileged deploy cap and can use a corresponding read cap. Candidate/config,
secret, event, state, and history limits should be deliberate; history needs
bounded retention rather than an arbitrary truncation that destroys rollback
continuity.

### Remediation implemented

`Read_Regfile_Capped` now enforces `Omnid.Abi.File_Size_Ok` on fstat metadata
and `Omnid.Abi.Add_Within_Cap` on every actual read total. The legacy
`Read_Regfile` is a 16 MiB capped fallback rather than an unbounded reader;
config/event callers use 1 MiB, secrets 4 KiB, resolver content 64 KiB, and
history/state/artifacts 16 MiB. `Read_All_Utf8_Capped` applies the same
actual-byte-total rule to resolver data. Descriptor exception paths are
covered, and the
secret readers translate `READ_TOO_BIG` back to their established friendly
`secret file … too large` errors.

The variable-length I/O calls are centralized in `ada/src/omnid-abiio.adb`.
Pure result/count/capacity validation is proved in
`spark-core/src/omnid-abi.ads`: 1,347 adversarial checks pass, and the full
SPARK result is 4,581 obligations across 11 units with no unproved entries.
`ada/security_abiio_test.adb` covers invalid requests before C, valid I/O,
exact/over-cap files, a 17 MiB default-cap rejection, and kqueue capacity.

The original 32 MiB A/B probe now returns `READ_TOO_BIG` with zero content
bytes in 0.01 seconds and 1,916 KiB peak RSS, versus `READ_OK` with all
33,554,432 bytes in 1.50 seconds and 105,976 KiB peak RSS before the fix.

Final verification after installation: 22/22 r1 suites, 15/15 focused security
scripts (including the new ABI suite), 13/13 host suites, 399/399 live
integration checks with exact baseline restoration, 4/4 scoped ktrace checks,
and 26/26 authenticated control checks before and after a real cold boot. The
cold boot preserved the config/token/installed binary hashes, produced fresh
boot events, passed audit, and retained working DNS and outbound TCP.

## M4 — Low / latent: redaction overflow returns unredacted input

At `ada/src/omnid-txn.adb:171-176`, any non-`Status_OK` result falls through to:

```ada
return T;
```

`T` is the original input. That contradicts the comment that the path fails
closed and can return embedded private keys, PSKs, or WPA secrets when output
capacity or the redactor's input contract is exceeded.

Normal configuration sizes are overprovisioned by the current 15× buffer, so
this audit does not claim a small production-input reproduction of the
raw-text return. It is nevertheless the wrong error semantic and becomes more
important when M1 is repaired. Change the wrapper to return an explicit error
result that callers propagate, or otherwise suppress output entirely; never
return the original text on redactor failure.

## C ABI and ownership review

A C probe compiled on r1 confirmed the deployed declarations' relevant sizes
and offsets:

```text
timespec 16: sec 0, nsec 8
timeval 16: sec 0, usec 8, suseconds_t 8
stat 128: mode 0, uid 20, size 80
pollfd 8: fd 0, events 4, revents 6
sockaddr_un 106: len 0, family 1, path 2
kevent 32: ident 0, filter 8, flags 10, fflags 12, data 16, udata 24
passwd 72: uid 16, gid 20
size_t 8
```

The `kevent` declaration was explicitly checked after an initial type-width
suspicion. OpenBSD 8.0 declares both counts as `int`, so omnid's binding is
correct; that candidate was rejected rather than reported as a bug.

The existing JSON/TOML depth caps and ownership cleanup, incremental 1 MiB SHA
caller, bounded control requests, and capped privileged artifact reads remain
in place. The focused `run_security_json.sh`, `run_security_toml.sh`,
`run_security_sha.sh`, and `run_security_wg.sh` suites all exited zero. Those
suites do not cover M1–M3's new boundary cases.

## Evidence and system state

Probe sources, build logs, outputs, RSS records, and the ABI report are retained
under `/root/omnid-reliability-audit/memory/` on r1. Probe-only binaries,
objects, large input files, and generated cores were removed after the
relevant evidence was recorded. All seven implementation files central to the
findings matched local/r1 SHA-256 before probing.

After the probes:

- `omnid status` still reported candidate equal to committed and live equal to
  committed;
- `omnid` and `omnid_control` remained healthy;
- no router configuration was loaded, committed, or reverted;
- no service was restarted for these isolated probes. Subsequent remediation
  used the real installer, full live integration, and one cold boot as recorded
  in the M3 remediation section.

## Remaining remediation order

1. Fix M1 and M4 together; add the 1 MiB tasked redaction regression and a
   fail-closed overflow test.
2. Fix M2's preflight length/capacity checks; add the exact 128/132 boundary.
3. Re-run the focused security suites, all 22 r1 suites, live control/ktrace,
   and cold-boot verification before deploying those remaining fixes. M3 is
   already implemented and verified as documented above.
