#!/bin/sh
# Focused bgpd native-document conformance; no services or live config.
set -eu
T=$(cd "$(dirname "$0")" && pwd)
A=$(cd "$T/.." && pwd)
OUT="$T/out"
mkdir -p "$OUT" "$A/bin" "$A/obj"
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/bgpd-native-test" "$A/bgpd_native_test.adb" \
  > "$OUT/bgpd-native-build.log" 2>&1 || {
    echo "FAIL bgpd native test build"
    cat "$OUT/bgpd-native-build.log"
    exit 1
  }
"$A/bin/bgpd-native-test"
