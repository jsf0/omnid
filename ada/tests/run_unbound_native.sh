#!/bin/sh
# Focused Unbound native-document conformance; no services or live config.
set -eu
T=$(cd "$(dirname "$0")" && pwd)
A=$(cd "$T/.." && pwd)
OUT="$T/out"
mkdir -p "$OUT" "$A/bin" "$A/obj"
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/unbound-native-test" "$A/unbound_native_test.adb" \
  > "$OUT/unbound-native-build.log" 2>&1 || {
    echo "FAIL Unbound native test build"
    cat "$OUT/unbound-native-build.log"
    exit 1
  }
"$A/bin/unbound-native-test"
