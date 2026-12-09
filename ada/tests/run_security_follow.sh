#!/bin/sh
set -eu
T=$(cd "$(dirname "$0")" && pwd)
A=$(cd "$T/.." && pwd)
OUT="$T/out"
mkdir -p "$OUT" "$A/bin" "$A/obj"
cd "$A"
gnatmake -D "$A/obj" -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/security_follow_test" security_follow_test.adb \
  > "$OUT/security-follow-build.log" 2>&1 || {
    cat "$OUT/security-follow-build.log"; exit 1;
  }
SOCK=/tmp/omnid-security-follow.sock
rm -f "$SOCK"
python3 "$T/security_follow_fixture.py" "$SOCK" 4097 &
FPID=$!
I=0
while [ ! -S "$SOCK" ] && [ "$I" -lt 100 ]; do
    sleep 0.05
    I=$((I + 1))
done
OMNID_SOCKET="$SOCK" "$A/bin/security_follow_test"
rc=$?
wait "$FPID" || true
rm -f "$SOCK"
exit "$rc"
