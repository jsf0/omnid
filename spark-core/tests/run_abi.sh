#!/bin/sh
# Adversarial ABI result/count contract tests. This suite must reject negative,
# over-capacity, and overflowing external results without indexing or wrapping.
set -u
cd "$(dirname "$0")/.." || exit 1
OUT=tests/out-abi
mkdir -p "$OUT"
alr -n build > "$OUT/build.log" 2>&1 || {
    cat "$OUT/build.log"
    exit 1
}
./bin/omnid_core abi > "$OUT/abi.out" 2>&1
RC=$?
cat "$OUT/abi.out"
if [ "$RC" -eq 0 ] && grep -q '^ABI-VALIDATORS-GREEN$' "$OUT/abi.out" \
  && ! grep -q '^FAIL abi ' "$OUT/abi.out"; then
    echo 'PASS abi validators'
    exit 0
fi
echo 'FAIL abi validators'
exit 1
