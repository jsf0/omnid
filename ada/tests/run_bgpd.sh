#!/bin/sh
#  run_bgpd.sh — the W4.5.7 differential: the Ada Omnid.Bgpd
#  port vs the VERBATIM src/adapters/bgpd.rs.  Seams: running/test
#  fixture-backed (the shared checkconf script, plus the err: RPC
#  arm); the artifact is DIRECT file I/O under the fixture root;
#  stop/start/reload/neighbor-reset RECORD ONLY.  Fixtures under
#  /tmp/omnid-bgpd-*; no service is touched.  md5 secrets seed
#  the REAL /var/omnid/secrets (the path grammar is fixed) with
#  inert omnid-bgpd-* names — removed afterwards; never
#  referenced by the live committed config.
T=$(cd "$(dirname "$0")" && pwd)
A=$(cd "$T/.." && pwd)
OUT="$T/out"
mkdir -p "$OUT"
. "$T/golden_env.sh"

echo "== building Ada side (GNAT 16, gnatmake)"
sh "$A/build_r1.sh" > "$OUT/ada-build.log" 2>&1 \
  || { echo "Ada build FAILED:"; cat "$OUT/ada-build.log"; exit 1; }

OROOT=/tmp/omnid-bgpd-oracle
AROOT=/tmp/omnid-bgpd-ada
rm -rf "$OROOT" "$AROOT"
mkdir -p "$OROOT" "$AROOT"

#  the md5 secret fixtures (the real secret-store paths; the
#  driver seeds, both sides only READ)
SEC=/var/omnid/secrets
mkdir -p "$SEC"
printf 'deadbeefcafe0102\n' > "$SEC/omnid-bgpd-key"
printf 'deadbeefcafe9911\n' > "$SEC/omnid-bgpd-key2"
printf 'mekmitasdigoat\n'   > "$SEC/omnid-bgpd-pass"
printf 'ABCDE\n'            > "$SEC/omnid-bgpd-odd"
printf 'deadbeffzz\n'       > "$SEC/omnid-bgpd-nonhex"
awk 'BEGIN{s="";for(i=0;i<130;i++)s=s "ab";print s}' > "$SEC/omnid-bgpd-keylong"
printf 'ab"cd\n'           > "$SEC/omnid-bgpd-pwbad"
awk 'BEGIN{s="";for(i=0;i<81;i++)s=s "a";print s}'  > "$SEC/omnid-bgpd-pwlong"
printf '\n'                > "$SEC/omnid-bgpd-keyempty"
rm -f "$SEC/omnid-bgpd-keymiss"

python3 "$T/../../tools/golden_oracle.py" sys_oracle bgpd "$OROOT" \
  > "$OUT/oracle-bgpd.txt" 2> "$OUT/oracle-bgpd.err"
"$A/bin/w4_bgpd_test" "$AROOT" \
  > "$OUT/ada-bgpd.txt" 2> "$OUT/ada-bgpd.err"

#  the fixtures are done being read either way
rm -f "$SEC"/omnid-bgpd-*

if [ ! -s "$OUT/oracle-bgpd.txt" ] || [ ! -s "$OUT/ada-bgpd.txt" ]; then
  echo "FAIL a side produced no output"
  cat "$OUT/oracle-bgpd.err" "$OUT/ada-bgpd.err"
  exit 1
fi

if diff -u "$OUT/oracle-bgpd.txt" "$OUT/ada-bgpd.txt" \
     > "$OUT/diff-bgpd.txt"; then
  L=$(wc -l < "$OUT/ada-bgpd.txt" | tr -d ' ')
  echo "PASS parity [bgpd] ($L lines)"
  rm -rf "$OROOT" "$AROOT"
  exit 0
else
  if python3 "$T/security_bgpd_parity.py" \
       "$OUT/oracle-bgpd.txt" "$OUT/ada-bgpd.txt"; then
    L=$(wc -l < "$OUT/ada-bgpd.txt" | tr -d ' ')
    echo "PASS parity [bgpd] ($L lines + intentional MD5 reset security divergence)"
    rm -rf "$OROOT" "$AROOT"
    exit 0
  fi
  echo "FAIL parity [bgpd] — see $OUT/diff-bgpd.txt"
  head -40 "$OUT/diff-bgpd.txt"
  exit 1
fi
