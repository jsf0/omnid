#!/bin/sh
#  run_iked.sh — the W4.5.6 differential: the Ada Omnid.Iked port
#  vs the VERBATIM src/adapters/iked.rs.  Seams: running/test
#  fixture-backed (the shared checkconf-result script, plus the
#  err: RPC arm); show reads the fixture artifact; deploy/
#  start/stop/reload RECORD ONLY.  Fixtures under /tmp/omnid-iked-*;
#  no service is touched.  PSK secrets seed the REAL
#  /var/omnid/secrets (the path grammar is fixed) with inert
#  omnid-iked-* names — removed afterwards; never referenced by
#  the live committed config.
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

OROOT=/tmp/omnid-iked-oracle
AROOT=/tmp/omnid-iked-ada
rm -rf "$OROOT" "$AROOT"
mkdir -p "$OROOT" "$AROOT"

#  the PSK fixtures (the real secret-store paths; the driver seeds,
#  both sides only READ)
SEC=/var/omnid/secrets
mkdir -p "$SEC"
printf 'deadbeefcafe1234\n' > "$SEC/omnid-iked-psk"
printf 'deadbee\n'          > "$SEC/omnid-iked-odd"
printf 'deadbeefzz\n'       > "$SEC/omnid-iked-nonhex"
awk 'BEGIN{s="";for(i=0;i<2050;i++)s=s "a";print s}' > "$SEC/omnid-iked-toolong"
awk 'BEGIN{s="";for(i=0;i<2048;i++)s=s "a";print s}' > "$SEC/omnid-iked-bound"
printf '\n'                 > "$SEC/omnid-iked-empty"
awk 'BEGIN{s="";for(i=0;i<4098;i++)s=s "a";print s}' > "$SEC/omnid-iked-huge"
rm -f "$SEC/omnid-iked-missing"

"$T/sys_oracle/target/release/sys_oracle" iked "$OROOT" \
  > "$OUT/oracle-iked.txt" 2> "$OUT/oracle-iked.err"
"$A/bin/w4_iked_test" "$AROOT" \
  > "$OUT/ada-iked.txt" 2> "$OUT/ada-iked.err"

#  the fixtures are done being read either way
rm -f "$SEC"/omnid-iked-*

if [ ! -s "$OUT/oracle-iked.txt" ] || [ ! -s "$OUT/ada-iked.txt" ]; then
  echo "FAIL a side produced no output"
  cat "$OUT/oracle-iked.err" "$OUT/ada-iked.err"
  exit 1
fi

if diff -u "$OUT/oracle-iked.txt" "$OUT/ada-iked.txt" \
     > "$OUT/diff-iked.txt"; then
  L=$(wc -l < "$OUT/ada-iked.txt" | tr -d ' ')
  echo "PASS parity [iked] ($L lines)"
  rm -rf "$OROOT" "$AROOT"
  exit 0
else
  echo "FAIL parity [iked] — see $OUT/diff-iked.txt"
  head -40 "$OUT/diff-iked.txt"
  exit 1
fi
