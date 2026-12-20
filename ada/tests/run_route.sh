#!/bin/sh
#  run_route.sh — the W4.5.3 differential: the Ada Omnid.Route
#  port vs the VERBATIM src/adapters/route.rs, LIVE on r1.
#
#  Seams (recorded liberty): route_get reads fixture files; the
#  iface::state dependency is a fixture-backed stub module (the
#  real iface adapter is W4.5.9); route_add/route_delete RECORD
#  ONLY (never executes route(8)) with scripted stub-fail arms.
#
#  Fixtures under /tmp/omnid-route-*; nothing outside them is
#  touched; the routing table is never modified; the daemon is
#  not involved.
T=$(cd "$(dirname "$0")" && pwd)
A=$(cd "$T/.." && pwd)
OUT="$T/out"
mkdir -p "$OUT"
. "$T/golden_env.sh"

echo "== building Ada side (GNAT 16, gnatmake)"
sh "$A/build_r1.sh" > "$OUT/ada-build.log" 2>&1 \
  || { echo "Ada build FAILED:"; cat "$OUT/ada-build.log"; exit 1; }

OROOT=/tmp/omnid-route-oracle
AROOT=/tmp/omnid-route-ada
rm -rf "$OROOT" "$AROOT"
mkdir -p "$OROOT/routes" "$OROOT/ifaces" "$AROOT/routes" "$AROOT/ifaces"

python3 "$T/../../tools/golden_oracle.py" sys_oracle route "$OROOT" \
  > "$OUT/oracle-route.txt" 2> "$OUT/oracle-route.err"
"$A/bin/w4_route_test" "$AROOT" \
  > "$OUT/ada-route.txt" 2> "$OUT/ada-route.err"

if [ ! -s "$OUT/oracle-route.txt" ]; then
  echo "FAIL oracle produced no output"
  cat "$OUT/oracle-route.err"
  exit 1
fi
if [ ! -s "$OUT/ada-route.txt" ]; then
  echo "FAIL Ada side produced no output"
  cat "$OUT/ada-route.err"
  exit 1
fi

if diff -u "$OUT/oracle-route.txt" "$OUT/ada-route.txt" \
     > "$OUT/diff-route.txt"; then
  L=$(wc -l < "$OUT/ada-route.txt" | tr -d ' ')
  echo "PASS parity [route] ($L lines)"
  rm -rf "$OROOT" "$AROOT"
  exit 0
else
  if python3 "$T/security_route_parity.py" "$OUT/oracle-route.txt" "$OUT/ada-route.txt"; then
    L=$(wc -l < "$OUT/ada-route.txt" | tr -d ' ')
    echo "PASS parity [route] ($L lines + intentional exact-destination/incomplete-observation divergences)"
    rm -rf "$OROOT" "$AROOT"
    exit 0
  fi
  echo "FAIL parity [route] — see $OUT/diff-route.txt"
  head -40 "$OUT/diff-route.txt"
  exit 1
fi
