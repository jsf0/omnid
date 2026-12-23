# Golden oracle provenance and replay

The regression program preserves pre-v2 behavior as checked-in golden data
captured at tag `v1.6.1` (commit `55e9544`). Git history is the source of the
historical references; the current tree does not need a second build system.

## What is checked in

- `spark-core/tests/golden/*.json` — 1,958 host reference invocations with
  argv-normalized keys, optional stdin hashes, byte-preserving stdout/stderr,
  exit status, and redaction file outputs.
- `ada/tests/golden/sys_oracle.json` — the 21 target shell/adapter invocations.
- `ada/tests/golden/txn_oracle.json` — the transaction pipeline reference.
- `ada/tests/golden/omnid.json` — 24 offline/fixture CLI references.
- `ada/tests/golden/watcher-*.txt` — four raw watcher transcripts.

`tools/golden_oracle.py` replays these entries. A missing key exits 97 with a
diagnostic, so changed inputs cannot silently pass. CLI `load` inputs and the
RPC/TOML corpus inputs use content hashes, making replay independent of the
checkout path; fixture directory arguments remain unchanged. Binary output is
base64-encoded in JSON rather than passing through UTF-8 or shell variables.

## Reproduce the tests

```sh
cd spark-core
for t in tests/run_*.sh; do bash "$t" || exit 1; done

# On the OpenBSD target as root, from the repository root:
sh ada/tests/runall.sh
```

The checked-in drivers were accepted only after each suite passed against the
live pre-v2 reference and again in replay.

## Deterministic corpora

`tools/deterministic/sitecustomize.py` seeds successive Python interpreters
using a reproducible per-suite invocation counter. `tools/deterministic_bytes.py`
replaces OS-random fixture bytes, and the shell corpus uses a fixed `$RANDOM`
sequence. CLI replay uses one live Ada fixture connection plus the recorded
reference result; request uniqueness is still checked. Watcher replay injects
the recorded raw log before the existing cadence normalization.

For the two CLI usage cases, `tools/check_cli_usage_divergence.py` inserts only
the exact `history prune` and `history restore` lines after the historical
`history` line and requires every other output byte to remain identical.

## Regenerating old goldens

This is not required for normal development. Build the reference executables
from a separate `v1.6.1` checkout, then set `GOLDEN_MODE=record` and point
`GOLDEN_REAL_DIR` at that external binary directory. Run the same drivers.
Do not add a reference-build step to the current tree. New behavior should
normally get explicit expected outputs or Ada-only invariants rather than a
blind regeneration of the entire historical map; review every changed entry.

The migration-only `Omnid.Capi`/`libsparkcore.gpr` bridge and
`tests/run_cabi.sh` were retired. The remaining C imports in
`ada/src/omnid-csys.ads` are the production OpenBSD syscall boundary.
