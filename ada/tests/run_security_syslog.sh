#!/bin/sh
# Interpose syslog/openlog/closelog so no live syslog socket is touched.
set -eu
T=$(cd "$(dirname "$0")" && pwd)
A=$(cd "$T/.." && pwd)
OUT="$T/out"
mkdir -p "$OUT" "$A/bin" "$A/obj"
cd "$A"
gnatmake -D "$A/obj" -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/security_syslog_test" security_syslog_test.adb \
  > "$OUT/security-syslog-build.log" 2>&1 || {
    cat "$OUT/security-syslog-build.log"; exit 1;
  }
cc -shared -fPIC -o "$OUT/security_syslog_interpose.so" \
  "$T/security_syslog_interpose.c"
LD_PRELOAD="$OUT/security_syslog_interpose.so" \
  "$A/bin/security_syslog_test"
