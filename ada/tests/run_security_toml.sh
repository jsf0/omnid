#!/bin/sh
# TOML nesting, partial-tree ownership, and concurrent diagnostic tests.
set -u
T=$(cd "$(dirname "$0")" && pwd)
A=$(cd "$T/.." && pwd)
OUT="$T/out"
mkdir -p "$OUT" "$A/bin" "$A/obj"
cd "$A" || exit 1
gnatmake -D "$A/obj" -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/security_toml_test" security_toml_test.adb \
  > "$OUT/security-toml-build.log" 2>&1 || {
    cat "$OUT/security-toml-build.log"; exit 1;
  }
overall=0
for mode in depth deep error-race; do
    "$A/bin/security_toml_test" "$mode" || overall=1
done
/usr/bin/time -l "$A/bin/security_toml_test" valid-loop 20000 \
  > "$OUT/security-toml-valid.out" 2> "$OUT/security-toml-valid.time" || overall=1
/usr/bin/time -l "$A/bin/security_toml_test" malformed-loop 20000 \
  > "$OUT/security-toml-malformed.out" 2> "$OUT/security-toml-malformed.time" || overall=1
python3 "$T/security_json_memory_check.py" \
  "$OUT/security-toml-valid.time" "$OUT/security-toml-malformed.time" || overall=1
printf 'security-toml OVERALL=%s\n' "$overall"
exit "$overall"
