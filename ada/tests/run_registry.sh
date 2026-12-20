#!/bin/sh
#  run_registry.sh — the W4.5.10b registry differential: the Ada
#  Omnid.Registry port vs the VERBATIM src/adapters/mod.rs
#  (mounted as crate::registry, children = the real adapters).
#  Fixtures under /tmp/omnid-registry-*; every mutator seam
#  records; the sysctl knob is read via the REAL sysctl(8) on
#  both sides (stable — the mutating half records only).  Both
#  per-side roots are SED-SCRUBBED to ROOT before the diff (the
#  resolver precedent — a.deploy prints a raw path).
T=$(cd "$(dirname "$0")" && pwd)
A=$(cd "$T/.." && pwd)
OUT="$T/out"
mkdir -p "$OUT"
. "$T/golden_env.sh"

echo "== building Ada side (GNAT 16, gnatmake)"
sh "$A/build_r1.sh" > "$OUT/ada-build.log" 2>&1 \
  || { echo "Ada build FAILED:"; cat "$OUT/ada-build.log"; exit 1; }

OROOT=/tmp/omnid-registry-oracle
AROOT=/tmp/omnid-registry-ada
rm -rf "$OROOT" "$AROOT"

W4_SVC_ROOT="$OROOT" \
W4_RESOLV_ROOT="$OROOT" \
W4_ROUTE_ROOT="$OROOT" \
  python3 "$T/../../tools/golden_oracle.py" sys_oracle registry "$OROOT" \
  > "$OUT/oracle-registry.txt" 2> "$OUT/oracle-registry.err"
"$A/bin/w4_registry_test" "$AROOT" \
  > "$OUT/ada-registry.txt" 2> "$OUT/ada-registry.err"

if [ ! -s "$OUT/oracle-registry.txt" ] || [ ! -s "$OUT/ada-registry.txt" ]; then
  echo "FAIL a side produced no output"
  cat "$OUT/oracle-registry.err" "$OUT/ada-registry.err"
  exit 1
fi

#  the per-side roots must not reach the comparison
sed -i "s#$OROOT#ROOT#g" "$OUT/oracle-registry.txt"
sed -i "s#$AROOT#ROOT#g" "$OUT/ada-registry.txt"

if diff -u "$OUT/oracle-registry.txt" "$OUT/ada-registry.txt" \
     > "$OUT/diff-registry.txt"; then
  L=$(wc -l < "$OUT/ada-registry.txt" | tr -d ' ')
  echo "PASS parity [registry] ($L lines)"
  rm -rf "$OROOT" "$AROOT"
  exit 0
else
  if python3 "$T/security_registry_parity.py" "$OUT/oracle-registry.txt" "$OUT/ada-registry.txt"; then
    L=$(wc -l < "$OUT/ada-registry.txt" | tr -d ' ')
    echo "PASS parity [registry] ($L lines + intentional exact-PF-marker hash divergence)"
    rm -rf "$OROOT" "$AROOT"
    exit 0
  fi
  echo "FAIL parity [registry] — see $OUT/diff-registry.txt"
  head -80 "$OUT/diff-registry.txt"
  exit 1
fi
