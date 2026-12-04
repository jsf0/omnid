#!/bin/sh
#  run_resolver.sh — the W4.5.2 differential: the Ada
#  Omnid.Resolver port vs the VERBATIM src/adapters/resolver.rs,
#  LIVE on r1.
#
#  Seams (recorded liberty): resolv_show / dhcpleased_running read
#  the HARNESS FIXTURES (live-resolv.conf + the dhcpleased-down
#  flag) so the convergence logic gets deterministic case
#  coverage; resolv_deploy is RECORDING ONLY (never touches
#  /etc/resolv.conf) with a scripted stub-fail arm.
#
#  Fixtures under /tmp/omnid-resolver-*; nothing outside them (and
#  the build dirs) is touched; the daemon is not involved.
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

OROOT=/tmp/omnid-resolver-oracle
AROOT=/tmp/omnid-resolver-ada
rm -rf "$OROOT" "$AROOT"
mkdir -p "$OROOT" "$AROOT"

"$T/sys_oracle/target/release/sys_oracle" resolver "$OROOT" \
  > "$OUT/oracle-resolver.txt" 2> "$OUT/oracle-resolver.err"
"$A/bin/w4_resolver_test" "$AROOT" \
  > "$OUT/ada-resolver.txt" 2> "$OUT/ada-resolver.err"

if [ ! -s "$OUT/oracle-resolver.txt" ]; then
  echo "FAIL oracle produced no output"
  cat "$OUT/oracle-resolver.err"
  exit 1
fi
if [ ! -s "$OUT/ada-resolver.txt" ]; then
  echo "FAIL Ada side produced no output"
  cat "$OUT/ada-resolver.err"
  exit 1
fi

#  normalize the per-side fixture roots out of a.deploy lines
sed -i "s#$OROOT#ROOT#g" "$OUT/oracle-resolver.txt"
sed -i "s#$AROOT#ROOT#g" "$OUT/ada-resolver.txt"

if diff -u "$OUT/oracle-resolver.txt" "$OUT/ada-resolver.txt" \
     > "$OUT/diff-resolver.txt"; then
  L=$(wc -l < "$OUT/ada-resolver.txt" | tr -d ' ')
  echo "PASS parity [resolver] ($L lines)"
  rm -rf "$OROOT" "$AROOT"
  exit 0
else
  echo "FAIL parity [resolver] — see $OUT/diff-resolver.txt"
  head -40 "$OUT/diff-resolver.txt"
  exit 1
fi
