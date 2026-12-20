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
#  * daemon-fds: redirected background children release captured pipes
#  * iked-root-write: stale child-owned validate files are recreated root-owned
#
#  Safety: touches its own /tmp fixtures plus the transient
#  /var/omnid/tmp/iked-validate.conf probe, reads /etc/resolv.conf
#  and kern.osrelease, never sets a real sysctl (the unknown-knob set
#  is refused by the kernel), opens /dev/pf rw without any ioctl,
#  and pledge/unveil only ever run inside the probe process.
T=$(cd "$(dirname "$0")" && pwd)
A=$(cd "$T/.." && pwd)
OUT="$T/out"
mkdir -p "$OUT"
. "$T/golden_env.sh"

echo "== building Ada side (GNAT 16, gnatmake)"
sh "$A/build_r1.sh" > "$OUT/ada-build.log" 2>&1 \
  || { echo "Ada build FAILED:"; cat "$OUT/ada-build.log"; exit 1; }

PASS=0
FAIL=0

for MODE in main harden-child harden-parent; do
  "$A/bin/w4_sys_test" "$MODE" > "$OUT/ada-$MODE.txt" 2> "$OUT/ada-$MODE.err"
  python3 "$T/../../tools/golden_oracle.py" sys_oracle "$MODE" \
    > "$OUT/oracle-$MODE.txt" 2> "$OUT/oracle-$MODE.err"

  # the asserted divergence is excluded from the parity diff and
  # checked per side below
  grep -v -e '^sha256.over1m=' -e '^readfile_or_default.fifo=' "$OUT/oracle-$MODE.txt" > "$OUT/oracle-$MODE.f"
  grep -v -e '^sha256.over1m=' -e '^readfile_or_default.fifo=' "$OUT/ada-$MODE.txt" > "$OUT/ada-$MODE.f"

  if diff -u "$OUT/oracle-$MODE.f" "$OUT/ada-$MODE.f" \
       > "$OUT/diff-$MODE.txt"; then
    echo "PASS parity [$MODE]"
    PASS=$((PASS + 1))
  else
    echo "FAIL parity [$MODE] — see $OUT/diff-$MODE.txt"
    FAIL=$((FAIL + 1))
  fi
done

# The former empty-on-error FIFO result is an intentional fail-closed
# divergence, not a fixture change: preserve the oracle's legacy line and
# require the new Unreadable result independently in the main mode that
# executes the artifact sequence.
for MODE in main; do
  grep -qx 'readfile_or_default.fifo=err:unreadable' "$OUT/ada-$MODE.txt" || {
    echo "FAIL unreadable-artifact divergence [$MODE]"; exit 1; }
  grep -qx 'readfile_or_default.fifo=ok,0' "$OUT/oracle-$MODE.txt" || {
    echo "FAIL legacy oracle artifact case [$MODE]"; exit 1; }
done
# Both harden modes are dedicated confinement probes and end before the
# main artifact sequence.  Requiring its output there is an unreachable
# assertion, not additional coverage.
for MODE in harden-child harden-parent; do
  if grep -q '^readfile_or_default.fifo=' "$OUT/ada-$MODE.txt"; then
    echo "FAIL unreadable-artifact divergence [$MODE reached main-only case]"
    exit 1
  fi
done
echo "PASS intentional divergence [unreadable artifact]"

# Regression: a background child with redirected stdio must release the
# captured pipes immediately; it must not hold them via duplicate descriptors.
"$A/bin/w4_sys_test" daemon-fds > "$OUT/ada-daemon-fds.txt" 2>&1
python3 "$T/../../tools/golden_oracle.py" sys_oracle daemon-fds \
  > "$OUT/oracle-daemon-fds.txt" 2>&1
python3 -c 'import pathlib, sys
ok = True
for path in sys.argv[1:]:
    fields = dict(line.strip().split("=", 1) for line in pathlib.Path(path).read_text().splitlines() if "=" in line)
    ms = int(fields["daemon_fds.ms"])
    code = fields["daemon_fds.code"]
    print(f"{path}: ms={ms} code={code}")
    ok = ok and code == "0" and ms < 2000
sys.exit(not ok)' "$OUT/ada-daemon-fds.txt" "$OUT/oracle-daemon-fds.txt"
RC=$?
if [ "$RC" -eq 0 ]; then
  echo "PASS regression [daemon-fds prompt EOF]"
  PASS=$((PASS + 1))
else
  echo "FAIL regression [daemon-fds prompt EOF]"
  FAIL=$((FAIL + 1))
fi

# Regression: iked's root validator refuses a stale child-owned file.
# The parent writer must unlink and recreate it, not preserve its uid.
for SIDE in ada oracle; do
  printf 'stale-child-owned\n' > /var/omnid/tmp/iked-validate.conf
  chmod 0600 /var/omnid/tmp/iked-validate.conf
  chown _omnid:_omnid /var/omnid/tmp/iked-validate.conf
  if [ "$SIDE" = ada ]; then
    "$A/bin/w4_sys_test" iked-root-write > "$OUT/ada-iked-root.txt" 2>&1
  else
    python3 "$T/../../tools/golden_oracle.py" sys_oracle iked-root-write \
      > "$OUT/oracle-iked-root.txt" 2>&1
  fi
done
python3 -c 'import pathlib, sys
ok = True
for path in sys.argv[1:]:
    fields = dict(line.strip().split("=", 1) for line in pathlib.Path(path).read_text().splitlines() if "=" in line)
    a, u, c = (fields.get("iked_write.ok"), fields.get("iked_write.uid"), fields.get("iked_write.code"))
    print(f"{path}: ok={a} uid={u} code={c}")
    ok = ok and a == "yes" and u == "0" and c == "0"
sys.exit(not ok)' "$OUT/ada-iked-root.txt" "$OUT/oracle-iked-root.txt"
RC=$?
if [ "$RC" -eq 0 ]; then
  echo "PASS regression [iked-root-write owner repair]"
  PASS=$((PASS + 1))
else
  echo "FAIL regression [iked-root-write owner repair]"
  FAIL=$((FAIL + 1))
fi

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
