#!/bin/sh
set -u
T=$(cd "$(dirname "$0")" && pwd)
A=$(cd "$T/.." && pwd)
OUT="$T/out"
mkdir -p "$OUT" "$A/bin" "$A/obj"
cd "$A" || exit 1
gnatmake -D "$A/obj" -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/security_redact_test" security_redact_test.adb \
  > "$OUT/security-redact-build.log" 2>&1 || {
    cat "$OUT/security-redact-build.log"; exit 1; }
/usr/bin/time -l "$A/bin/security_redact_test" > "$OUT/security-redact.out" 2> "$OUT/security-redact.time"
RC=$?
cat "$OUT/security-redact.out" "$OUT/security-redact.time"
if [ "$RC" -eq 0 ] && grep -q '^SECURITY-REDACT-GREEN$' "$OUT/security-redact.out" \
  && ! grep -q '^FAIL ' "$OUT/security-redact.out"; then
    echo 'PASS security redact'; exit 0
fi
echo 'FAIL security redact'
exit 1
