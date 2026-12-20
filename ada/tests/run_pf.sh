#!/bin/sh
#  run_pf.sh — the W4.5.10 pf differential: the Ada Omnid.Pf port
#  vs the VERBATIM src/pf.rs.  Fixtures under /tmp/omnid-pf-*;
#  pfctl is NEVER executed (pf_validate/pf_load record with
#  ROOT-RELATIVE paths; pf_rules/pf_info fixture-backed).  All
#  case fixtures are seeded IN-MODE (both sides identically).
T=$(cd "$(dirname "$0")" && pwd)
A=$(cd "$T/.." && pwd)
OUT="$T/out"
mkdir -p "$OUT"
. "$T/golden_env.sh"

echo "== building Ada side (GNAT 16, gnatmake)"
sh "$A/build_r1.sh" > "$OUT/ada-build.log" 2>&1 \
  || { echo "Ada build FAILED:"; cat "$OUT/ada-build.log"; exit 1; }

OROOT=/tmp/omnid-pf-oracle
AROOT=/tmp/omnid-pf-ada
rm -rf "$OROOT" "$AROOT"
mkdir -p "$OROOT/tmp" "$OROOT/artifacts" "$AROOT/tmp" "$AROOT/artifacts"

W4_SVC_ROOT="$OROOT" python3 "$T/../../tools/golden_oracle.py" sys_oracle pf "$OROOT" \
  > "$OUT/oracle-pf.txt" 2> "$OUT/oracle-pf.err"
"$A/bin/w4_pf_test" "$AROOT" \
  > "$OUT/ada-pf.txt" 2> "$OUT/ada-pf.err"

if [ ! -s "$OUT/oracle-pf.txt" ] || [ ! -s "$OUT/ada-pf.txt" ]; then
  echo "FAIL a side produced no output"
  cat "$OUT/oracle-pf.err" "$OUT/ada-pf.err"
  exit 1
fi

if diff -u "$OUT/oracle-pf.txt" "$OUT/ada-pf.txt" \
     > "$OUT/diff-pf.txt"; then
  L=$(wc -l < "$OUT/ada-pf.txt" | tr -d ' ')
  echo "PASS parity [pf] ($L lines)"
  rm -rf "$OROOT" "$AROOT"
  exit 0
else
  if python3 "$T/security_pf_parity.py" "$OUT/oracle-pf.txt" "$OUT/ada-pf.txt"; then
    L=$(wc -l < "$OUT/ada-pf.txt" | tr -d ' ')
    echo "PASS parity [pf] ($L lines + intentional exact-marker hash divergence)"
    rm -rf "$OROOT" "$AROOT"
    exit 0
  fi
  echo "FAIL parity [pf] — see $OUT/diff-pf.txt"
  head -60 "$OUT/diff-pf.txt"
  exit 1
fi
