# omnid proved core

`spark-core` contains the pure SPARK packages used by omnid's validation,
parsing, hashing, redaction, authentication, and transaction logic. The modules
are proved with GNATprove and tested with checked-in golden inputs and outputs.

## Build and prove

From this directory:

```sh
alr -n with gnatprove
alr -n gnatprove --level=3 -j16 --timeout=120
alr -n build
```

The first command may download the GNATprove toolchain. Every core package
must be referenced by `src/omnid_core.adb`; otherwise GNATprove can silently
omit it from the analyzed closure.

## Test

Use Bash for the host drivers:

```sh
for t in tests/run_*.sh; do
  bash "$t" || exit 1
done
```

The fixed shell-RNG golden inputs are not portable to POSIX `sh` implementations
such as `dash`.

## Layout

- `src/` — proved SPARK packages and the Ada CLI harness
- `tests/golden/` — byte-preserving reference results
- `tests/corpus/` and `tests/expected/` — adversarial inputs and expected output
- `tests/run_*.sh` — individual host suites

See `../docs/GOLDEN-ORACLES.md` for replay and regeneration details.
