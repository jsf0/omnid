#!/bin/sh
set -u
T=$(cd "$(dirname "$0")" && pwd)
A=$(cd "$T/.." && pwd)
OUT="$T/out"
mkdir -p "$OUT" "$A/bin" "$A/obj"
cd "$A" || exit 1
gnatmake -D "$A/obj" -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/security_b64_test" security_b64_test.adb \
  > "$OUT/security-b64-build.log" 2>&1 || {
    cat "$OUT/security-b64-build.log"; exit 1; }
"$A/bin/security_b64_test" > "$OUT/security-b64.out" 2>&1
RC=$?
cat "$OUT/security-b64.out"
if [ "$RC" -eq 0 ] && grep -q '^SECURITY-B64-GREEN$' "$OUT/security-b64.out" \
  && ! grep -q '^FAIL ' "$OUT/security-b64.out"; then
    echo 'PASS security b64'; exit 0
fi
echo 'FAIL security b64'
exit 1
