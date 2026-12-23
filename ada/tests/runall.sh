#!/bin/sh
#  runall.sh — all-Ada golden/conformance battery on the target (30 suites)
# Preserve every suite's exit status and complete log. A printed PASS is not
# sufficient: a later FAIL or nonzero exit makes the whole battery fail.
set -u
T=$(cd "$(dirname "$0")" && pwd)
LOGROOT=$(mktemp -d "${TMPDIR:-/tmp}/omnid-runall.XXXXXXXX") || exit 1
FAIL=0
COUNT=0
for s in sys privsep store watcher sysctl resolver route unbound unbound_native unbound_files \
         dhcpd iked bgpd bgpd_native bgpd_native_txn wg iface pf registry native_syntax event toml txn rpc daemon cli operator history_admin controlsrv regressions; do
  LOG="$LOGROOT/$s.log"
  sh "$T/run_$s.sh" >"$LOG" 2>&1
  RC=$?
  grep -E "^(PASS|FAIL)" "$LOG" | sed "s/^/$s: /"
  if [ "$RC" -ne 0 ] || ! grep -q '^PASS' "$LOG" || grep -q '^FAIL' "$LOG"; then
    echo "FAIL $s: exit=$RC log=$LOG"
    FAIL=1
  fi
  COUNT=$((COUNT + 1))
done
if [ "$COUNT" -ne 30 ]; then
  echo "FAIL suite-count=$COUNT expected=30"
  FAIL=1
fi
echo "RUNALL-LOGS: $LOGROOT"
if [ "$FAIL" = 0 ]; then echo "ALL-SUITES-GREEN"; else echo "BATTERY-FAILED"; fi
exit "$FAIL"
