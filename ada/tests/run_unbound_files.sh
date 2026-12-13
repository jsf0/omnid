#!/bin/sh
# Focused Unbound external-file conformance; isolated fixtures only.
set -eu
T=$(cd "$(dirname "$0")" && pwd)
A=$(cd "$T/.." && pwd)
OUT="$T/out"
mkdir -p "$OUT" "$A/bin" "$A/obj"
gnatmake -D "$A/obj" \
  -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/unbound-file-test" "$A/unbound_file_test.adb" \
  > "$OUT/unbound-file-build.log" 2>&1 || {
    echo "FAIL Unbound external-file test build"
    cat "$OUT/unbound-file-build.log"
    exit 1
  }
rm -rf "$T/out/unbound-file-fixture"
mkdir -p "$T/out/unbound-file-fixture/published"
"$A/bin/unbound-file-test" "$T/out/unbound-file-fixture"
