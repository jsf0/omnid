#!/bin/sh
# Real OpenBSD bgpd -n and an isolated omnid transaction store.
set -eu
T=$(cd "$(dirname "$0")" && pwd)
A=$(cd "$T/.." && pwd)
OUT="$T/out"
if [ "$(uname -s)" != OpenBSD ] || [ "$(id -u)" != 0 ]; then
    echo "FAIL bgpd native transaction: requires root on OpenBSD for private staging"
    exit 1
fi
mkdir -p "$OUT" "$A/bin" "$A/obj"
cd "$OUT"
if ! gnatmake -D "$A/obj" -I"$A/src" -I"$A/../spark-core/src" \
    -o "$A/bin/bgpd-native-txn-test" "$A/bgpd_native_txn_test.adb" \
    > "$OUT/bgpd-native-txn-build.log" 2>&1; then
    echo "FAIL bgpd native transaction test build: $OUT/bgpd-native-txn-build.log"
    exit 1
fi
umask 077
ROOT=$(mktemp -d "${TMPDIR:-/tmp}/on-bgp.XXXXXXXX")
trap 'rm -rf "$ROOT"' EXIT
"$A/bin/bgpd-native-txn-test" "$ROOT"
