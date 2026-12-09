#!/bin/sh
# Independent security regressions for Event.Tail and concurrent JSONL
# append integrity. Runs on r1/OpenBSD with the real Ada units.
set -u
T=$(cd "$(dirname "$0")" && pwd)
A=$(cd "$T/.." && pwd)
OUT="$T/out"
mkdir -p "$OUT" "$A/bin" "$A/obj"
cd "$A" || exit 1
python3 "$T/security_event_lock_check.py" || exit 1

gnatmake -D "$A/obj" -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/security_event_test" security_event_test.adb \
  > "$OUT/security-event-build.log" 2>&1 || {
    echo "FAIL security-event build"
    cat "$OUT/security-event-build.log"
    exit 1
  }

overall=0
TAIL="$OUT/security-event-tail.jsonl"
RACE="$OUT/security-event-race.jsonl"
rm -f "$TAIL" "$RACE" "$RACE".1 "$RACE".2 "$RACE".3 "$RACE".4 "$RACE".5

"$A/bin/security_event_test" tail "$TAIL"
[ "$?" -eq 0 ] || overall=1
"$A/bin/security_event_test" race "$RACE"
[ "$?" -eq 0 ] || overall=1
python3 "$T/security_event_race_check.py" "$RACE" || overall=1

printf 'security-event OVERALL=%s\n' "$overall"
exit "$overall"
