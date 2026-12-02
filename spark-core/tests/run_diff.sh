#!/bin/sh
# run_diff.sh — differential test: SPARK Omnid.Redact vs the verbatim
# Rust original over the adversarial corpus. Byte-for-byte or the port
# is WRONG (the Rust side is the oracle, copied from src/txn.rs).
#
# Run from spark-core/:  sh tests/run_diff.sh
set -e
cd "$(dirname "$0")/.."

mkdir -p tests/out
rustc -O tests/redact_ref.rs -o tests/out/redact_ref 2>/dev/null
alr -n build >/dev/null

PASS=0; FAIL=0
for f in tests/corpus/*.in; do
    name=$(basename "$f" .in)
    ./bin/omnid_core redact "$f" "tests/out/$name.ada"
    ./tests/out/redact_ref "$f" "tests/out/$name.rs"
    if cmp -s "tests/out/$name.ada" "tests/out/$name.rs"; then
        PASS=$((PASS+1)); echo "  PASS: $name"
    else
        FAIL=$((FAIL+1)); echo "  FAIL: $name"
        echo "    ada:"; od -c "tests/out/$name.ada" | head -4
        echo "    rs: "; od -c "tests/out/$name.rs" | head -4
    fi
done
echo "differential: $PASS pass, $FAIL fail"
[ "$FAIL" -eq 0 ]
