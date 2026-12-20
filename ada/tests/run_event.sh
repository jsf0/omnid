#!/bin/sh
#  run_event.sh — the W4.6.1 event + diff differential: the Ada
#  Omnid.Event / Omnid.Diff ports vs the VERBATIM src/event.rs
#  and src/diff.rs.  Per-side fixture logs via OMNID_EVENT_LOG;
#  ts values masked IN-MODE (identical both sides); the syslog
#  mirror case greps /var/log/messages (the sys-suite precedent).
#  No root paths appear in the transcripts — no scrub needed.
T=$(cd "$(dirname "$0")" && pwd)
A=$(cd "$T/.." && pwd)
OUT="$T/out"
mkdir -p "$OUT"
. "$T/golden_env.sh"

echo "== building Ada side (GNAT 16, gnatmake)"
sh "$A/build_r1.sh" > "$OUT/ada-build.log" 2>&1 \
  || { echo "Ada build FAILED:"; cat "$OUT/ada-build.log"; exit 1; }

OROOT=/tmp/omnid-event-oracle
AROOT=/tmp/omnid-event-ada
rm -rf "$OROOT" "$AROOT"
mkdir -p "$OROOT/log" "$AROOT/log"

OMNID_EVENT_LOG="$OROOT/log/events.jsonl" \
  python3 "$T/../../tools/golden_oracle.py" sys_oracle event "$OROOT" \
  > "$OUT/oracle-event.txt" 2> "$OUT/oracle-event.err"
OMNID_EVENT_LOG="$AROOT/log/events.jsonl" \
  "$A/bin/w4_event_test" "$AROOT" \
  > "$OUT/ada-event.txt" 2> "$OUT/ada-event.err"

if [ ! -s "$OUT/oracle-event.txt" ] || [ ! -s "$OUT/ada-event.txt" ]; then
  echo "FAIL a side produced no output"
  cat "$OUT/oracle-event.err" "$OUT/ada-event.err"
  exit 1
fi

if diff -u "$OUT/oracle-event.txt" "$OUT/ada-event.txt" \
     > "$OUT/diff-event.txt"; then
  L=$(wc -l < "$OUT/ada-event.txt" | tr -d ' ')
  echo "PASS parity [event] ($L lines)"
  rm -rf "$OROOT" "$AROOT"
  exit 0
else
  if python3 "$T/security_event_parity.py" \
       "$OUT/oracle-event.txt" "$OUT/ada-event.txt"; then
    L=$(wc -l < "$OUT/ada-event.txt" | tr -d ' ')
    echo "PASS parity [event] ($L lines + intentional N=0/non-object-data security divergences)"
    rm -rf "$OROOT" "$AROOT"
    exit 0
  fi
  echo "FAIL parity [event] — see $OUT/diff-event.txt"
  head -60 "$OUT/diff-event.txt"
  exit 1
fi
