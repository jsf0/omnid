# Golden oracle provenance and replay

v2.0 removes every Rust and Cargo source file. Its regression program preserves
the pre-deletion behavior as checked-in golden data captured at tag **`v1.6.1`**
(commit `55e9544`), the final Rust-backed W7.1 checkpoint. Git history, not a
second build system in the v2.0 tree, is the source of those historical
references.

## What is checked in

- `spark-core/tests/golden/*.json` — 1,958 host reference invocations with
  argv-normalized keys, optional stdin hashes, byte-preserving stdout/stderr,
  exit status, and redaction file outputs.
- `ada/tests/golden/sys_oracle.json` — the 21 r1 shell/adapter invocations.
- `ada/tests/golden/txn_oracle.json` — the transaction pipeline reference.
- `ada/tests/golden/omnid.json` — 24 offline/fixture CLI references.
- `ada/tests/golden/watcher-*.txt` — the four raw watcher transcripts, which
  continue through the existing timestamp-bucketing comparison.

`tools/golden_oracle.py` replays these entries. A missing key exits 97 with a
diagnostic, so changed inputs cannot silently pass. File-input keys use content
hashes where temporary paths are intentionally unstable. Binary output is
base64-encoded in JSON rather than passing through UTF-8 or shell variables.

## Reproduce the v2.0 tests

```sh
cd spark-core
for t in tests/run_*.sh; do bash "$t" || exit 1; done   # 13 host suites

# on r1 as root:
sh ada/tests/runall.sh                                  # 29 target suites
```

No Cargo or Rust compiler is used. The checked-in drivers were accepted only
after each suite passed once against the live pre-v2.0 reference and again in
replay, followed by full host and r1 replay runs with both `cargo` and `rustc`
denied.

## Deterministic corpora

`tools/deterministic/sitecustomize.py` seeds successive Python interpreters
using a reproducible per-suite invocation counter. `tools/deterministic_bytes.py`
replaces OS-random fixture bytes, and the shell corpus uses a fixed `$RANDOM`
sequence. This preserves varied inputs while making record and replay
byte-identical across runs. CLI replay uses one live Ada fixture connection
plus the recorded reference result; request uniqueness is still checked.
Watcher replay injects the recorded raw log before the existing cadence
normalization.

For the two CLI usage cases, `tools/check_cli_usage_divergence.py` inserts only
the exact `history prune` and `history restore` lines after the historical
`history` line and requires every other output byte to remain identical. Its
unit tests reject missing additions, unrelated changes, and a missing anchor;
all other CLI cases continue to use byte-exact differential comparison.

## Regenerating old goldens (not required for normal development)

Build the reference executables from a **separate** `v1.6.1` checkout, then set
`GOLDEN_MODE=record` and point `GOLDEN_REAL_DIR` at that external binary
directory. Run the same drivers. Do not reintroduce Rust source or Cargo build
steps into v2.0. New behavior should generally get new explicit expected
outputs or Ada-only invariants rather than regenerating an entire historical
map blindly; review every changed golden entry.

The migration-only `Omnid.Capi`/`libsparkcore.gpr` bridge and
`tests/run_cabi.sh` were retired with the Rust foreign-main path. The remaining
C imports in `ada/src/omnid-csys.ads` are the production OpenBSD syscall
boundary, not the removed Rust C-ABI bridge.
