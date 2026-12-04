#!/bin/sh
#  run_unbound.sh — the W4.5.4 differential: the Ada
#  Omnid.Unbound port vs the VERBATIM src/adapters/unbound.rs.
#  Seams: running/test fixture-backed; stop/start RECORD ONLY.
#  Fixtures under /tmp/omnid-unbound-*; no service is touched.
T=$(cd "$(dirname "$0")" && pwd)
A=$(cd "$T/.." && pwd)
OUT="$T/out"
mkdir -p "$OUT"

echo "== building oracle (cargo --offline)"
(cd "$T/sys_oracle" && cargo build --release --offline) \
  > "$OUT/oracle-build.log" 2>&1 \
  || { echo "oracle build FAILED:"; tail -30 "$OUT/oracle-build.log"; exit 1; }

echo "== building Ada side (GNAT 16, gnatmake)"
sh "$A/build_r1.sh" > "$OUT/ada-build.log" 2>&1 \
  || { echo "Ada build FAILED:"; cat "$OUT/ada-build.log"; exit 1; }

OROOT=/tmp/omnid-unbound-oracle
AROOT=/tmp/omnid-unbound-ada
rm -rf "$OROOT" "$AROOT"
mkdir -p "$OROOT" "$AROOT"

"$T/sys_oracle/target/release/sys_oracle" unbound "$OROOT" \
  > "$OUT/oracle-unbound.txt" 2> "$OUT/oracle-unbound.err"
"$A/bin/w4_unbound_test" "$AROOT" \
  > "$OUT/ada-unbound.txt" 2> "$OUT/ada-unbound.err"

if [ ! -s "$OUT/oracle-unbound.txt" ] || [ ! -s "$OUT/ada-unbound.txt" ]; then
  echo "FAIL a side produced no output"
  cat "$OUT/oracle-unbound.err" "$OUT/ada-unbound.err"
  exit 1
fi

if diff -u "$OUT/oracle-unbound.txt" "$OUT/ada-unbound.txt" \
     > "$OUT/diff-unbound.txt"; then
  L=$(wc -l < "$OUT/ada-unbound.txt" | tr -d ' ')
  echo "PASS parity [unbound] ($L lines)"
  rm -rf "$OROOT" "$AROOT"
  exit 0
else
  echo "FAIL parity [unbound] — see $OUT/diff-unbound.txt"
  head -40 "$OUT/diff-unbound.txt"
  exit 1
fi
