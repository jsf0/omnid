#!/bin/sh
# Sys.Run descriptor lifetime under real fork failure (RLIMIT_NPROC=0).
set -u
T=$(cd "$(dirname "$0")" && pwd)
A=$(cd "$T/.." && pwd)
OUT="$T/out"
TMP=/tmp/omnid-security-sys
mkdir -p "$OUT" "$A/bin" "$A/obj" "$TMP"
cd "$A" || exit 1
gnatmake -D "$A/obj" -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/security_sys_test" security_sys_test.adb \
  > "$OUT/security-sys-build.log" 2>&1 || {
    echo "FAIL security-sys build"
    cat "$OUT/security-sys-build.log"
    exit 1
  }
cp "$A/bin/security_sys_test" "$TMP/security_sys_test"
chmod 0755 "$TMP" "$TMP/security_sys_test"

overall=0
"$A/bin/security_sys_test" control || overall=1
"$A/bin/security_sys_test" run-limits || overall=1
python3 "$T/security_fork_limit.py" "$TMP/security_sys_test" || overall=1
ATOMIC="$TMP/atomic.json"
python3 "$T/security_atomic_source_check.py" || overall=1
python3 "$T/security_deadline_source_check.py" || overall=1
rm -f "$ATOMIC" "$ATOMIC".tmpnew-*
"$A/bin/security_sys_test" atomic "$ATOMIC" || overall=1
python3 "$T/security_atomic_check.py" "$ATOMIC" || overall=1
printf 'security-sys-fork OVERALL=%s\n' "$overall"
exit "$overall"
