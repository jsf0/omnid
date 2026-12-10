#!/bin/sh
#  run_store.sh — the W4.3 differential: the Ada Omnid.Store port
#  vs the VERBATIM Rust store.rs (the oracle mounts store.rs with
#  its real sys/model deps; serde_json provides the reference
#  on-disk format).
#
#  The critical check: the RAW serialized bytes of index.json,
#  pending.json and state.json must be byte-identical (the Ada
#  store is drop-in compatible with the RUNNING Rust daemon's
#  files) — printed verbatim from both sides and diffed.
#
#  Fixtures live under /tmp/omnid-store-*; the flock tests fork
#  short-lived children; nothing outside /tmp is touched.
T=$(cd "$(dirname "$0")" && pwd)
A=$(cd "$T/.." && pwd)
OUT="$T/out"
mkdir -p "$OUT"
. "$T/golden_env.sh"

echo "== building Ada side (GNAT 16, gnatmake)"
sh "$A/build_r1.sh" > "$OUT/ada-build.log" 2>&1 \
  || { echo "Ada build FAILED:"; cat "$OUT/ada-build.log"; exit 1; }

PASS=0
FAIL=0

"$A/bin/w4_store_test" > "$OUT/ada-store.txt" 2> "$OUT/ada-store.err"
python3 "$T/../../tools/golden_oracle.py" sys_oracle store \
  > "$OUT/oracle-store.txt" 2> "$OUT/oracle-store.err"

if diff -u "$OUT/oracle-store.txt" "$OUT/ada-store.txt" \
     > "$OUT/diff-store.txt"; then
  echo "PASS parity [store]"
  PASS=$((PASS + 1))
else
  if python3 "$T/security_store_parity.py" \
       "$OUT/oracle-store.txt" "$OUT/ada-store.txt"; then
    echo "PASS parity [store] + intentional corrupt-history fail-closed divergence"
    PASS=$((PASS + 1))
  else
    echo "FAIL parity [store] — see $OUT/diff-store.txt"
    FAIL=$((FAIL + 1))
  fi
fi

echo "== $PASS pass, $FAIL fail"
[ "$FAIL" -eq 0 ]
