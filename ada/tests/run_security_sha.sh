#!/bin/sh
# Tasked SHA-256 resource-boundary regression.  The million-byte input
# must hash correctly without exhausting a worker's stack; over-limit
# input must be rejected before a whole-document copy.
set -u
T=$(cd "$(dirname "$0")" && pwd)
A=$(cd "$T/.." && pwd)
OUT="$T/out"
mkdir -p "$OUT" "$A/bin" "$A/obj"
cd "$A" || exit 1
gnatmake -D "$A/obj" -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/security_sha_test" security_sha_test.adb \
  > "$OUT/security-sha-build.log" 2>&1 || {
    cat "$OUT/security-sha-build.log"
    exit 1
  }
"$A/bin/security_sha_test" > "$OUT/security-sha.out" 2> "$OUT/security-sha.err"
RC=$?
cat "$OUT/security-sha.out" "$OUT/security-sha.err"
printf 'security-sha OVERALL=%s\n' "$RC"
exit "$RC"
