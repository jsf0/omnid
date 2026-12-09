#!/bin/sh
# Independent JSON ownership, nesting, and no-recopy regressions.
set -u
T=$(cd "$(dirname "$0")" && pwd)
A=$(cd "$T/.." && pwd)
OUT="$T/out"
mkdir -p "$OUT" "$A/bin" "$A/obj"
cd "$A" || exit 1
gnatmake -D "$A/obj" -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/security_json_test" security_json_test.adb \
  > "$OUT/security-json-build.log" 2>&1 || {
    cat "$OUT/security-json-build.log"; exit 1;
  }
overall=0
for mode in depth duplicates deep wide; do
    "$A/bin/security_json_test" "$mode" || overall=1
done
/usr/bin/time -l "$A/bin/security_json_test" valid-loop 20000 \
  > "$OUT/security-json-valid.out" 2> "$OUT/security-json-valid.time" || overall=1
/usr/bin/time -l "$A/bin/security_json_test" malformed-loop 20000 \
  > "$OUT/security-json-malformed.out" 2> "$OUT/security-json-malformed.time" || overall=1
python3 "$T/security_json_memory_check.py" \
  "$OUT/security-json-valid.time" "$OUT/security-json-malformed.time" || overall=1
/usr/bin/time -l "$A/bin/security_json_test" rpc-ping-loop 20000 \
  > "$OUT/security-rpc-ping.out" 2> "$OUT/security-rpc-ping.time" || overall=1
/usr/bin/time -l "$A/bin/security_json_test" rpc-loop 20000 \
  > "$OUT/security-rpc-array.out" 2> "$OUT/security-rpc-array.time" || overall=1
python3 "$T/security_json_memory_check.py" \
  "$OUT/security-rpc-ping.time" "$OUT/security-rpc-array.time" || overall=1
printf 'security-json OVERALL=%s\n' "$overall"
exit "$overall"
