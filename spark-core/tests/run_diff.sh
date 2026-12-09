#!/bin/sh
# run_diff.sh — differential test: SPARK Omnid.Redact vs the verbatim
# Rust original over the adversarial corpus. Byte-for-byte or the port
# is WRONG (the Rust side is the oracle, copied from src/txn.rs).
#
# Run from spark-core/:  sh tests/run_diff.sh
set -e
cd "$(dirname "$0")/.."
. tests/golden_env.sh

mkdir -p tests/out
alr -n build >/dev/null

PASS=0; FAIL=0
for f in tests/corpus/*.in; do
    name=$(basename "$f" .in)
    ./bin/omnid_core redact "$f" "tests/out/$name.ada"
    python3 ../tools/golden_oracle.py redact_ref "$f" "tests/out/$name.rs"
    if cmp -s "tests/out/$name.ada" "tests/out/$name.rs"; then
        PASS=$((PASS+1)); echo "  PASS: $name"
    else
        FAIL=$((FAIL+1)); echo "  FAIL: $name"
        echo "    ada:"; od -c "tests/out/$name.ada" | head -4
        echo "    rs: "; od -c "tests/out/$name.rs" | head -4
    fi
done
#  L3 divergences (v2.0): key-token classification — no-space and tab
#  key forms are NOW redacted; v1.x Rust passed them through verbatim.
#  Each divergent corpus file is asserted against a golden file (the
#  v2 spec) AND asserted to DIFFER from the verbatim v1.x oracle.
for f in tests/corpus-diverge/*.in; do
    name=$(basename "$f" .in)
    ./bin/omnid_core redact "$f" "tests/out/$name.div-ada"
    python3 ../tools/golden_oracle.py redact_ref "$f" "tests/out/$name.div-rs"
    if cmp -s "tests/out/$name.div-ada" "tests/expected/$name.out" \
       && ! cmp -s "tests/out/$name.div-ada" "tests/out/$name.div-rs"; then
        PASS=$((PASS+1)); echo "  PASS(diverge): $name (L3)"
    else
        FAIL=$((FAIL+1)); echo "  FAIL(diverge): $name"
        echo "    golden vs ada:"; diff "tests/expected/$name.out" "tests/out/$name.div-ada" | head -4
        echo "    ada vs rust:  "; diff "tests/out/$name.div-ada" "tests/out/$name.div-rs" | head -4
    fi
done
# Independent security regressions: these specify the desired security
# contract directly and do not require a pre-v2 oracle entry. Quoted TOML
# keys are semantically valid, so the redactor must handle them even when
# the legacy redactor did not.
for f in tests/corpus-security/*.in; do
    name=$(basename "$f" .in)
    ./bin/omnid_core redact "$f" "tests/out/$name.sec-ada"
    if cmp -s "tests/out/$name.sec-ada" "tests/expected/$name.out"; then
        PASS=$((PASS+1)); echo "  PASS(security): $name"
    else
        FAIL=$((FAIL+1)); echo "  FAIL(security): $name"
        diff "tests/expected/$name.out" "tests/out/$name.sec-ada" || true
    fi
done

echo "differential (+L3 divergences + security): $PASS pass, $FAIL fail"
[ "$FAIL" -eq 0 ]
