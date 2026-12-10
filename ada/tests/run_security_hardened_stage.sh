#!/bin/sh
# The privileged parent must retain its anchored no-follow reads after
# pledge/unveil is frozen.  Run as root on r1; fixture paths are exact
# production-unveiled paths and are removed on exit.
set -u
T=$(cd "$(dirname "$0")" && pwd)
A=$(cd "$T/.." && pwd)
OUT="$T/out"
FIX=/var/omnid/tmp/hardened-stage-input.conf
STAGE=/var/omnid-priv/hardened-stage.conf
cleanup() {
  rm -f "$FIX" "$STAGE"
}
trap cleanup EXIT INT HUP TERM
mkdir -p "$OUT" "$A/bin" "$A/obj"
cd "$A" || exit 1
gnatmake -D "$A/obj" -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/security_hardened_stage_test" security_hardened_stage_test.adb \
  > "$OUT/security-hardened-stage-build.log" 2>&1 || {
    cat "$OUT/security-hardened-stage-build.log"
    exit 1
  }
printf 'stage-content\n' > "$FIX"
chmod 0600 "$FIX"
"$A/bin/security_hardened_stage_test" "$FIX" \
  > "$OUT/security-hardened-stage.out" 2> "$OUT/security-hardened-stage.err"
RC=$?
cat "$OUT/security-hardened-stage.out" "$OUT/security-hardened-stage.err"
printf 'security-hardened-stage OVERALL=%s\n' "$RC"
exit "$RC"
