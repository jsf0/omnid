#!/bin/sh
#  runall.sh — all-Ada golden/conformance battery on r1 (28 suites)
T=$(cd "$(dirname "$0")" && pwd)
FAIL=0
for s in sys privsep store watcher sysctl resolver route unbound unbound_native unbound_files \
         dhcpd iked bgpd bgpd_native bgpd_native_txn wg iface pf registry native_syntax event toml txn rpc daemon cli operator controlsrv; do
  R=$(sh "$T/run_$s.sh" 2>&1 | grep -E "^(PASS|FAIL)")
  echo "$s: $R"
  case "$R" in PASS*) ;; *) FAIL=1 ;; esac
done
if [ "$FAIL" = 0 ]; then echo "ALL-SUITES-GREEN"; else echo "BATTERY-FAILED"; fi
exit "$FAIL"
