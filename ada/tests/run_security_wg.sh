#!/bin/sh
set -eu
T=$(cd "$(dirname "$0")" && pwd)
A=$(cd "$T/.." && pwd)
OUT="$T/out"
mkdir -p "$OUT" "$A/bin" "$A/obj"
cd "$A"
gnatmake -D "$A/obj" -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/security_wg_test" security_wg_test.adb \
  > "$OUT/security-wg-build.log" 2>&1 || {
    cat "$OUT/security-wg-build.log"; exit 1;
  }
rm -rf /tmp/omnid-security-wg
"$A/bin/security_wg_test" /tmp/omnid-security-wg
