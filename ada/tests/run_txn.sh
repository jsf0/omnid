#!/bin/sh
#  run_txn.sh — the W4.6.2 txn differential: the Ada Omnid.Txn +
#  Omnid.Cfg.Check ports vs the VERBATIM src/txn.rs (and model.rs
#  check() through parse_cfg).  The oracle side is a SECOND cargo
#  bin (txn_oracle): the main sys_oracle bin's crate::event is the
#  watcher's recording stub, but txn.rs references the REAL
#  event.rs — so this differential gets its own crate root where
#  every module is the daemon's real file, verbatim, and ops is
#  the txn_ops_stub fork (pf_load simulates the kernel load, else
#  verify() could never pass with time-derived txn ids).
#
#  Determinism: time-derived values are masked IN-MODE (the same
#  algorithm both sides: ts, deadlines, durations, txn ids,
#  quarantine stash names); the per-side fixture roots are
#  sed-scrubbed before the diff.  No root paths outside the
#  fixture roots are touched.
T=$(cd "$(dirname "$0")" && pwd)
A=$(cd "$T/.." && pwd)
R=$(cd "$A/.." && pwd)
OUT="$T/out"
mkdir -p "$OUT"
. "$T/golden_env.sh"

echo "== building Ada side (GNAT 16, gnatmake)"
sh "$A/build_r1.sh" > "$OUT/ada-build.log" 2>&1 \
  || { echo "Ada build FAILED:"; cat "$OUT/ada-build.log"; exit 1; }

OROOT=/tmp/omnid-txn-oracle
AROOT=/tmp/omnid-txn-ada
rm -rf "$OROOT" "$AROOT"
mkdir -p "$OROOT/log" "$AROOT/log"

TXN_CHECK_CORPUS="$T/txn_corpus.txt" \
TXN_SPARK_TESTS="$R/spark-core/tests" \
OMNID_EVENT_LOG="$OROOT/log/events.jsonl" \
  python3 "$T/../../tools/golden_oracle.py" txn_oracle "$OROOT" \
  > "$OUT/oracle-txn.txt" 2> "$OUT/oracle-txn.err"

TXN_CHECK_CORPUS="$T/txn_corpus.txt" \
TXN_SPARK_TESTS="$R/spark-core/tests" \
OMNID_EVENT_LOG="$AROOT/log/events.jsonl" \
  "$A/bin/w4_txn_test" "$AROOT" "$T/txn_corpus.txt" \
     "$R/spark-core/tests" \
  > "$OUT/ada-txn.txt" 2> "$OUT/ada-txn.err"

if [ ! -s "$OUT/oracle-txn.txt" ] || [ ! -s "$OUT/ada-txn.txt" ]; then
  echo "FAIL a side produced no output"
  cat "$OUT/oracle-txn.err" "$OUT/ada-txn.err"
  exit 1
fi

#  scrub the per-side fixture roots (raw paths in recorded
#  calls and error texts), then diff
sed -i "s|$OROOT|<ROOT>|g" "$OUT/oracle-txn.txt"
sed -i "s|$AROOT|<ROOT>|g" "$OUT/ada-txn.txt"

if diff -u "$OUT/oracle-txn.txt" "$OUT/ada-txn.txt" \
     > "$OUT/diff-txn.txt"; then
  L=$(wc -l < "$OUT/ada-txn.txt" | tr -d ' ')
  echo "PASS parity [txn] ($L lines)"
  rm -rf "$OROOT" "$AROOT"
  exit 0
else
  if python3 "$T/security_txn_parity.py" "$OUT/oracle-txn.txt" "$OUT/ada-txn.txt"; then
    L=$(wc -l < "$OUT/ada-txn.txt" | tr -d ' ')
    echo "PASS parity [txn] ($L lines + intentional WAL-listing/prepared-validation/hash-refresh/history-observation divergences)"
    rm -rf "$OROOT" "$AROOT"
    exit 0
  fi
  echo "FAIL parity [txn] — see $OUT/diff-txn.txt"
  head -80 "$OUT/diff-txn.txt"
  exit 1
fi
