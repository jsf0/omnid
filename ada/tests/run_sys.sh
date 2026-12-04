#!/bin/sh
#  run_sys.sh — the W4.1 differential: the Ada Omnid.Sys port vs
#  the VERBATIM Rust sys.rs (ada/tests/sys_oracle includes
#  src/sys.rs by #[path] — no copy can drift), run on r1 as root.
#
#  * parity: byte-identical stdout in all three modes
#    (main / harden-child / harden-parent)
#  * asserted divergence: the sha256 1 MiB recorded bound
#    (Ada refuses just-over where Rust hashes — the established
#    recorded-liberty pattern)
#
#  Safety: touches only its own /tmp fixtures, reads /etc/resolv.conf
#  and kern.osrelease, never sets a real sysctl (the unknown-knob set
#  is refused by the kernel), opens /dev/pf rw without any ioctl,
#  and pledge/unveil only ever run inside the probe process.
T=$(cd "$(dirname "$0")" && pwd)
A=$(cd "$T/.." && pwd)
OUT="$T/out"
mkdir -p "$OUT"

echo "== building oracle (cargo --offline)"
(cd "$T/sys_oracle" && cargo build --release --offline) \
  > "$OUT/oracle-build.log" 2>&1 \
  || { echo "oracle build FAILED:"; tail -20 "$OUT/oracle-build.log"; exit 1; }

echo "== building Ada side (GNAT 16, gnatmake)"
sh "$A/build_r1.sh" > "$OUT/ada-build.log" 2>&1 \
  || { echo "Ada build FAILED:"; cat "$OUT/ada-build.log"; exit 1; }

PASS=0
FAIL=0

for MODE in main harden-child harden-parent; do
  "$A/bin/w4_sys_test" "$MODE" > "$OUT/ada-$MODE.txt" 2> "$OUT/ada-$MODE.err"
  "$T/sys_oracle/target/release/sys_oracle" "$MODE" \
    > "$OUT/oracle-$MODE.txt" 2> "$OUT/oracle-$MODE.err"

  # the asserted divergence is excluded from the parity diff and
  # checked per side below
  grep -v '^sha256.over1m=' "$OUT/oracle-$MODE.txt" > "$OUT/oracle-$MODE.f"
  grep -v '^sha256.over1m=' "$OUT/ada-$MODE.txt" > "$OUT/ada-$MODE.f"

  if diff -u "$OUT/oracle-$MODE.f" "$OUT/ada-$MODE.f" \
       > "$OUT/diff-$MODE.txt"; then
    echo "PASS parity [$MODE]"
    PASS=$((PASS + 1))
  else
    echo "FAIL parity [$MODE] — see $OUT/diff-$MODE.txt"
    FAIL=$((FAIL + 1))
  fi
done

# the recorded bound, asserted on BOTH sides
if grep -q '^sha256.over1m=TOO_BIG$' "$OUT/ada-main.txt" \
  && grep -q '^sha256.over1m=ok,64$' "$OUT/oracle-main.txt"; then
  echo "PASS divergence [sha256 1MiB recorded bound]"
  PASS=$((PASS + 1))
else
  echo "FAIL divergence [sha256 1MiB recorded bound]"
  FAIL=$((FAIL + 1))
fi

echo "== $PASS pass, $FAIL fail"
[ "$FAIL" -eq 0 ]
