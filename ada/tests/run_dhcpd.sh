#!/bin/sh
#  run_dhcpd.sh — the W4.5.5 differential: the Ada
#  Omnid.Dhcpd port vs the VERBATIM src/adapters/dhcpd.rs.
#  Seams: running/test fixture-backed; stop/start RECORD ONLY
#  (start logs the listen set).
#  Fixtures under /tmp/omnid-dhcpd-*; no service is touched.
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

OROOT=/tmp/omnid-dhcpd-oracle
AROOT=/tmp/omnid-dhcpd-ada
rm -rf "$OROOT" "$AROOT"
mkdir -p "$OROOT" "$AROOT"

"$T/sys_oracle/target/release/sys_oracle" dhcpd "$OROOT" \
  > "$OUT/oracle-dhcpd.txt" 2> "$OUT/oracle-dhcpd.err"
"$A/bin/w4_dhcpd_test" "$AROOT" \
  > "$OUT/ada-dhcpd.txt" 2> "$OUT/ada-dhcpd.err"

if [ ! -s "$OUT/oracle-dhcpd.txt" ] || [ ! -s "$OUT/ada-dhcpd.txt" ]; then
  echo "FAIL a side produced no output"
  cat "$OUT/oracle-dhcpd.err" "$OUT/ada-dhcpd.err"
  exit 1
fi

if diff -u "$OUT/oracle-dhcpd.txt" "$OUT/ada-dhcpd.txt" \
     > "$OUT/diff-dhcpd.txt"; then
  L=$(wc -l < "$OUT/ada-dhcpd.txt" | tr -d ' ')
  echo "PASS parity [dhcpd] ($L lines)"
  rm -rf "$OROOT" "$AROOT"
  exit 0
else
  echo "FAIL parity [dhcpd] — see $OUT/diff-dhcpd.txt"
  head -40 "$OUT/diff-dhcpd.txt"
  exit 1
fi
