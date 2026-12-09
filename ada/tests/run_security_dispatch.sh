#!/bin/sh
# Read-only privileged dispatch composition check; never runs pfctl load.
set -eu
T=$(cd "$(dirname "$0")" && pwd)
A=$(cd "$T/.." && pwd)
OUT="$T/out"
mkdir -p "$OUT" "$A/bin" "$A/obj"
cd "$A"
gnatmake -D "$A/obj" -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/security_dispatch_test" security_dispatch_test.adb \
  > "$OUT/security-dispatch-build.log" 2>&1 || {
    cat "$OUT/security-dispatch-build.log"; exit 1;
  }
python3 "$T/security_dispatch_source_check.py"
GOOD=/var/omnid/tmp/security-dispatch-source.conf
LINK=/var/omnid/tmp/security-dispatch-link.conf
rm -f "$GOOD" "$LINK"
printf 'pass this is not valid pf syntax\n' > "$GOOD"
ln -s "$GOOD" "$LINK"
"$A/bin/security_dispatch_test" "$GOOD" "$LINK"
rc=$?
rm -f "$GOOD" "$LINK"
exit "$rc"
