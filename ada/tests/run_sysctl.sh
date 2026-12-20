#!/bin/sh
#  run_sysctl.sh — the W4.5.1 differential: the Ada Omnid.Sysctl
#  port vs the VERBATIM src/adapters/sysctl.rs, LIVE on r1.
#
#  Seams (recorded liberty): the ops RPC surface — show goes
#  through the REAL read-only sysctl(8) exec on both sides (the
#  oracle's ops stub calls the verbatim sys.rs sysctl_get; the
#  Ada side calls the W4.1-verified Sys.Sysctl_Get), with a
#  scripted stub.err.* refusal arm; set is RECORDING ONLY (never
#  executes a write) with a scripted stub.fail.* failure arm.
#
#  Live reads: kern.somaxconn / net.inet.ip.forwarding — both
#  stable during the run; both binaries read the same kernel and
#  build identical configs from the values.
#
#  Fixtures under /tmp/omnid-sysctl-*; artifacts written by the
#  harness's own atomic writes to the FIXTURE paths, never
#  /etc/sysctl.conf or the daemon's artifacts; the daemon is not
#  involved.
T=$(cd "$(dirname "$0")" && pwd)
A=$(cd "$T/.." && pwd)
OUT="$T/out"
mkdir -p "$OUT"
. "$T/golden_env.sh"

echo "== building Ada side (GNAT 16, gnatmake)"
sh "$A/build_r1.sh" > "$OUT/ada-build.log" 2>&1 \
  || { echo "Ada build FAILED:"; cat "$OUT/ada-build.log"; exit 1; }

OROOT=/tmp/omnid-sysctl-oracle
AROOT=/tmp/omnid-sysctl-ada
rm -rf "$OROOT" "$AROOT"
mkdir -p "$OROOT" "$AROOT"

python3 "$T/../../tools/golden_oracle.py" sys_oracle sysctl "$OROOT" \
  > "$OUT/oracle-sysctl.txt" 2> "$OUT/oracle-sysctl.err"
"$A/bin/w4_sysctl_test" "$AROOT" \
  > "$OUT/ada-sysctl.txt" 2> "$OUT/ada-sysctl.err"

if [ ! -s "$OUT/oracle-sysctl.txt" ]; then
  echo "FAIL oracle produced no output"
  cat "$OUT/oracle-sysctl.err"
  exit 1
fi
if [ ! -s "$OUT/ada-sysctl.txt" ]; then
  echo "FAIL Ada side produced no output"
  cat "$OUT/ada-sysctl.err"
  exit 1
fi

if diff -u "$OUT/oracle-sysctl.txt" "$OUT/ada-sysctl.txt" \
     > "$OUT/diff-sysctl.txt"; then
  L=$(wc -l < "$OUT/ada-sysctl.txt" | tr -d ' ')
  echo "PASS parity [sysctl] ($L lines)"
  rm -rf "$OROOT" "$AROOT"
  exit 0
else
  if python3 "$T/security_sysctl_parity.py" "$OUT/oracle-sysctl.txt" "$OUT/ada-sysctl.txt"; then
    L=$(wc -l < "$OUT/ada-sysctl.txt" | tr -d ' ')
    echo "PASS parity [sysctl] ($L lines + intentional unreadable-observation divergence)"
    rm -rf "$OROOT" "$AROOT"
    exit 0
  fi
  echo "FAIL parity [sysctl] — see $OUT/diff-sysctl.txt"
  head -40 "$OUT/diff-sysctl.txt"
  exit 1
fi
