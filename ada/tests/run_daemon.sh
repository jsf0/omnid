#!/bin/sh
#  run_daemon.sh — W4.6.3 production daemon build + isolated dispatch.
T=$(cd "$(dirname "$0")" && pwd)
A=$(cd "$T/.." && pwd)
OUT="$T/out"
mkdir -p "$OUT"

(cd "$A" && gnatmake -D "$A/obj" -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/omnidd-ada" omnidd.adb && \
 gnatmake -D "$A/obj" -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/w4_daemon_test" w4_daemon_test.adb) \
  > "$OUT/ada-daemon-build.log" 2>&1 \
  || { echo "FAIL daemon build"; cat "$OUT/ada-daemon-build.log"; exit 1; }
umask 077
ROOT=$(mktemp -d "${TMPDIR:-/tmp}/omnid-daemon-fixture.XXXXXXXX") || exit 1
trap 'rm -rf "$ROOT"' EXIT
mkdir -p "$ROOT/log"
"$A/bin/w4_daemon_test" "$ROOT" > "$OUT/ada-daemon.txt" 2> "$OUT/ada-daemon.err" \
  || { echo "FAIL daemon harness"; cat "$OUT/ada-daemon.err"; exit 1; }
if python3 "$T/daemon_check.py" "$OUT/ada-daemon.txt"; then
  exit 0
else
  echo "FAIL integration [daemon] (fixture transcript: $OUT/ada-daemon.txt)"
  exit 1
fi
