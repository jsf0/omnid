#!/bin/sh
set -u
T=$(cd "$(dirname "$0")" && pwd)
A=$(cd "$T/.." && pwd)
OUT="$T/out/robustness"
mkdir -p "$OUT" "$A/bin" "$A/obj"
FAILURES=0
CURRENT=none
LAST_RC=0

for P in secret history read watcher json; do
  gnatmake -D "$A/obj" -I"$A/src" -I"$A/../spark-core/src" \
    -o "$A/bin/robustness_${P}_probe" "$A/robustness_${P}_probe.adb" \
    > "$OUT/build-$P.log" 2>&1 || {
      cat "$OUT/build-$P.log"; exit 1; }
done
cc -shared -fPIC -o "$OUT/read_fault.so" "$T/robustness_read_fault.c" \
  > "$OUT/build-read-fault.log" 2>&1 || {
    cat "$OUT/build-read-fault.log"; exit 1; }
cc -shared -fPIC -o "$OUT/kevent_fault.so" "$T/robustness_kevent_fault.c" \
  > "$OUT/build-kevent-fault.log" 2>&1 || {
    cat "$OUT/build-kevent-fault.log"; exit 1; }

run_case() {
  CURRENT=$1
  shift
  "$@" > "$OUT/$CURRENT.log" 2>&1
  LAST_RC=$?
  cat "$OUT/$CURRENT.log"
}
verify() {
  WANT_RC=$1
  TEXT=$2
  NAME=$3
  if [ "$LAST_RC" -eq "$WANT_RC" ] && grep -qF "$TEXT" "$OUT/$CURRENT.log"; then
    echo "PASS $NAME"
  else
    echo "FAIL $NAME (rc=$LAST_RC wanted=$WANT_RC text=$TEXT)"
    FAILURES=$((FAILURES + 1))
  fi
}

for N in 16 1048576 3145728; do
  run_case "secret-$N" "$A/bin/robustness_secret_probe" "$N"
  if [ "$N" -eq 16 ]; then WANT=TRUE; else WANT=FALSE; fi
  verify 0 "ok=$WANT" "N1 secret name $N returns without stack crash"
done

for MODE in malformed mismatch max reordered; do
  R="$OUT/store-$MODE"
  rm -rf "$R"
  run_case "history-$MODE" "$A/bin/robustness_history_probe" "$R" "$MODE"
  case $MODE in
    malformed) verify 0 "malformed-history-ok=FALSE" "N6 malformed unknown JSON rejected" ;;
    mismatch) verify 0 "mismatch-history-ok=FALSE" "N6 mismatched unknown JSON rejected" ;;
    max)
      verify 0 "one-conf=ORIGINAL-ROLLBACK-BLOB" "N2 max sequence cannot replace rollback"
      if ! grep -qF "ok=FALSE" "$OUT/$CURRENT.log"; then
        echo "FAIL N2 max sequence append was not refused"
        FAILURES=$((FAILURES + 1))
      fi
      ;;
    reordered)
      verify 0 "two-conf=ORIGINAL-ROLLBACK-BLOB" "N2 reordered history cannot replace rollback"
      if ! grep -qF "ok=FALSE" "$OUT/$CURRENT.log"; then
        echo "FAIL N2 reordered append was not refused"
        FAILURES=$((FAILURES + 1))
      fi
      ;;
  esac
done

# A text fixture matching the shim's marked size.
if [ ! -f "$OUT/input.txt" ]; then
  dd if=/dev/zero of="$OUT/input.bin" bs=1048576 count=1 > /dev/null 2>&1
  tr '\000' a < "$OUT/input.bin" > "$OUT/input.txt"
fi
for API in file regfile priv allutf8; do
  run_case "read-$API-normal" "$A/bin/robustness_read_probe" "$API" "$OUT/input.txt"
  verify 0 "READ_OK bytes= 1048576" "read $API intact-file control"
done
run_case read-file-error env OMNID_READ_FAULT=error LD_PRELOAD="$OUT/read_fault.so" \
  "$A/bin/robustness_read_probe" file "$OUT/input.txt"
verify 0 "READ_IO_ERR bytes= 0" "N3 read error is not a successful prefix"
for API in regfile priv; do
  run_case "read-$API-error" env OMNID_READ_FAULT=error LD_PRELOAD="$OUT/read_fault.so" \
    "$A/bin/robustness_read_probe" "$API" "$OUT/input.txt"
  verify 0 "READ_IO_ERR bytes= 0" "read $API injected error control"
  run_case "read-$API-eof" env OMNID_READ_FAULT=eof LD_PRELOAD="$OUT/read_fault.so" \
    "$A/bin/robustness_read_probe" "$API" "$OUT/input.txt"
  verify 0 "READ_IO_ERR bytes= 0" "N4 $API premature EOF rejected"
done

rm -f "$OUT/input.fifo"
mkfifo "$OUT/input.fifo"
"$A/bin/robustness_read_probe" allutf8 "$OUT/input.fifo" > "$OUT/read-fifo.log" 2>&1 &
PID=$!
sleep 1
if kill -0 "$PID" 2>/dev/null; then
  echo "FAIL N5 resolver FIFO reader blocked"
  FAILURES=$((FAILURES + 1))
  kill -9 "$PID"
  wait "$PID" 2>/dev/null
else
  wait "$PID"
  LAST_RC=$?
  CURRENT=read-fifo
  cat "$OUT/read-fifo.log"
  verify 0 "READ_NOT_REGULAR" "N5 resolver FIFO rejected without blocking"
fi
rm -f "$OUT/input.fifo"

run_case watcher-kevent-error env LD_PRELOAD="$OUT/kevent_fault.so" \
  "$A/bin/robustness_watcher_probe"
verify 0 "watcher-returned" "N7 kevent error returns instead of spinning"

for N in 10000 100000 100001 500000; do
  run_case "json-wide-$N" "$A/bin/robustness_json_probe" wide "$N"
  if [ "$N" -le 100000 ]; then WANT=TRUE; else WANT=FALSE; fi
  verify 0 "ok=$WANT" "N8 JSON node budget $N"
done
run_case json-string "$A/bin/robustness_json_probe" string 1000000
verify 0 "ok=TRUE" "N8 JSON scalar-string control"

if [ "$FAILURES" -eq 0 ]; then
  echo "SECURITY-ROBUSTNESS-GREEN"
  echo "PASS security robustness"
  exit 0
fi
echo "FAIL security robustness: $FAILURES checks"
exit 1
