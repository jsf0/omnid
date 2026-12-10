#!/bin/sh
# Focused reliability regressions; real production units, isolated /tmp fixtures.
set -u
T=$(cd "$(dirname "$0")" && pwd)
A=$(cd "$T/.." && pwd)
R=$(cd "$A/.." && pwd)
OUT="$T/out/reliability"
mkdir -p "$OUT" "$A/bin" "$A/obj"
cd "$A" || exit 1
overall=0

gnatmake -D "$A/obj" -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/reliability_txn_probe" reliability_txn_probe.adb \
  > "$OUT/txn-build.log" 2>&1 || {
    echo "FAIL reliability txn build"; cat "$OUT/txn-build.log"; exit 1; }
gnatmake -D "$A/obj" -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/reliability_state_probe" reliability_state_probe.adb \
  > "$OUT/state-build.log" 2>&1 || {
    echo "FAIL reliability state build"; cat "$OUT/state-build.log"; exit 1; }
gnatmake -D "$A/obj" -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/reliability_rpc_probe" reliability_rpc_probe.adb \
  > "$OUT/rpc-build.log" 2>&1 || {
    echo "FAIL reliability rpc build"; cat "$OUT/rpc-build.log"; exit 1; }
python3 "$T/reliability_source_check.py" > "$OUT/source.log" 2>&1 || overall=1
cat "$OUT/source.log"
"$A/bin/reliability_rpc_probe" > "$OUT/rpc.log" 2>&1 || overall=1
python3 "$T/reliability_result_check.py" rpc "$OUT/rpc.log" || overall=1

H=/tmp/omnid-reliability-history
E=/tmp/omnid-reliability-event
X=/tmp/omnid-reliability-txn
rm -rf "$H" "$E" "$X"
mkdir -p "$H" "$E" "$X/log"
"$A/bin/reliability_state_probe" history "$H" > "$OUT/history.log" 2>&1 || overall=1
python3 "$T/reliability_result_check.py" history "$OUT/history.log" || overall=1

printf 123456789012345678901234567890 > "$E/events.jsonl"
for n in 1 2 3 4 5; do
    mkdir "$E/events.jsonl.$n"
    printf sentinel > "$E/events.jsonl.$n/canary"
done
"$A/bin/reliability_state_probe" event "$E/events.jsonl" > "$OUT/event.log" 2>&1 || overall=1
python3 "$T/reliability_result_check.py" event "$OUT/event.log" || overall=1

# Positive rotation control: an empty generation directory moves aside and
# ordinary rotation still creates a fresh active file.
C=/tmp/omnid-reliability-event-control
rm -rf "$C"
mkdir -p "$C/events.jsonl.1"
printf 123456789012345678901234567890 > "$C/events.jsonl"
"$A/bin/reliability_state_probe" event "$C/events.jsonl" > "$OUT/event-control.log" 2>&1 || overall=1
if grep -q 'rotation-raised=FALSE' "$OUT/event-control.log" \
  && grep -q 'active-log-bytes=29' "$OUT/event-control.log" \
  && [ -f "$C/events.jsonl.1" ]; then
    echo 'PASS reliability event normal-rotation control'
else
    echo 'FAIL reliability event normal-rotation control'
    overall=1
fi

TXN_CHECK_CORPUS="$T/txn_corpus.txt" \
TXN_SPARK_TESTS="$R/spark-core/tests" \
OMNID_EVENT_LOG="$X/log/events.jsonl" \
  "$A/bin/reliability_txn_probe" "$X" "$T/txn_corpus.txt" \
    "$R/spark-core/tests" > "$OUT/txn.log" 2> "$OUT/txn.err" || overall=1
python3 "$T/reliability_result_check.py" txn "$OUT/txn.log" || overall=1

printf 'reliability-fixtures OVERALL=%s\n' "$overall"
if [ "$overall" -eq 0 ]; then
    echo 'PASS reliability fixtures and source invariants'
fi
exit "$overall"
