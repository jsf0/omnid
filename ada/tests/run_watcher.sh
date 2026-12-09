#!/bin/sh
#  run_watcher.sh — the W4.4 differential: the Ada Omnid.Watcher
#  port vs the VERBATIM Rust watcher.rs, LIVE on r1.
#
#  watcher.rs's txn/event deps are RECORDING STUBS on the Rust
#  side (watcher_txn_stub.rs / watcher_event_stub.rs) and
#  recording CALLBACKS on the Ada side — the seams are recorded
#  liberty (real txn.rs/event.rs are W4.5/W4.6 work); the LOOP
#  itself is what diffs: per-cycle call cadence + kqueue event
#  reaction, bucketed fast (<2s) / slow (>=2s) between calls.
#
#  Cases (identical fixture + touch schedule on both sides):
#   armed        both watched files present; two artifact touches
#                -> first/fast/fast + slow cycle (vnode watch live)
#   fifo         a planted FIFO at the canonical path; one touch
#                -> loop must NOT hang; artifact still watched
#                (the v1.0.2 open_ro refusal)
#   independence canonical MISSING; two artifact touches
#                -> fast gaps prove the artifact stays watched
#                alone (the v0.10.2 independent-arming fix)
#   sweep        quiet run >30s -> repair/quarantine every cycle,
#                audit on the 10th tick exactly once (v0.13.1)
#
#  Fixtures under /tmp/omnid-watch-*; watchers SIGKILLed; nothing
#  outside /tmp is touched; the daemon is not involved.
T=$(cd "$(dirname "$0")" && pwd)
A=$(cd "$T/.." && pwd)
OUT="$T/out"
mkdir -p "$OUT"
. "$T/golden_env.sh"

echo "== building Ada side (GNAT 16, gnatmake)"
sh "$A/build_r1.sh" > "$OUT/ada-build.log" 2>&1 \
  || { echo "Ada build FAILED:"; cat "$OUT/ada-build.log"; exit 1; }

PASS=0
FAIL=0

#  bucket <in> <out>: passthrough emit lines; call lines become
#  first/fast/slow by gap since the previous call (t= unix-ms).
bucket() {
  awk '
    /^w\.call=/ {
      ts = $0
      if (match(ts, /t=[ ]*[0-9]+/)) {
        ts = substr(ts, RSTART, RLENGTH)
        gsub(/[^0-9]/, "", ts)
      } else { ts = "" }
      k = $0
      match(k, /w\.call=[a-z]+/)
      k = substr(k, RSTART + 7, RLENGTH - 7)
      if (prev == "") {
        print "w.call=" k ":first"
      } else {
        g = ts - prev
        if (g < 2000) print "w.call=" k ":fast"
        else print "w.call=" k ":slow"
      }
      prev = ts
      next
    }
    { print }
  ' "$1" > "$2"
}

#  prep <root>: the watched layout (store.rs: conf=etc/omnid.conf,
#  artifacts=var/omnid/artifacts)
prep() {
  rm -rf "$1"
  mkdir -p "$1/var/omnid/artifacts" "$1/etc/omnid"
  printf 'anchor' > "$1/var/omnid/artifacts/pf-boot.conf"
  printf 'canonical' > "$1/etc/omnid/omnid.conf"
}

#  run_side <oracle|ada> <root> <log> <driver-fn>
run_side() {
  side="$1"; root="$2"; log="$3"; driver="$4"
  rm -f "$log"
  if [ "$side" = "oracle" ] && [ "$GOLDEN_MODE" != "record" ]; then
    cp "$T/golden/watcher-${root##*/omnid-watch-}.txt" "$log" \
      || { echo "FAIL missing watcher golden for $root"; return 1; }
    return 0
  fi
  if [ "$side" = "oracle" ]; then
    W4_WATCHER_LOG="$log" \
      "$GOLDEN_REAL_DIR/sys_oracle" watcher "$root" &
  else
    "$A/bin/w4_watcher_test" "$root" "$log" &
  fi
  wpid=$!
  $driver "$root"
  kill -9 $wpid 2>/dev/null
  wait $wpid 2>/dev/null
}

#  case drivers: identical schedules for both sides ------------------

drv_armed() {
  sleep 1.0; printf x >> "$1/var/omnid/artifacts/pf-boot.conf"
  sleep 1.2; printf x >> "$1/var/omnid/artifacts/pf-boot.conf"
  sleep 4.8
}

drv_fifo() {
  sleep 1.0; printf x >> "$1/var/omnid/artifacts/pf-boot.conf"
  sleep 5.5
}

drv_independence() {
  sleep 1.0; printf x >> "$1/var/omnid/artifacts/pf-boot.conf"
  sleep 1.2; printf x >> "$1/var/omnid/artifacts/pf-boot.conf"
  sleep 4.3
}

drv_sweep() {
  sleep 32
}

#  case <name> <driver-fn> <prep-hook>
run_case() {
  name="$1"; driver="$2"; prephook="$3"
  root="/tmp/omnid-watch-$name"
  prep "$root"
  if [ "$prephook" != "-" ]; then $prephook "$root"; fi

  run_side oracle "$root" "$OUT/oracle-$name.txt" "$driver"
  run_side ada    "$root" "$OUT/ada-$name.txt"    "$driver"

  bucket "$OUT/oracle-$name.txt" "$OUT/oracle-$name.b.txt"
  bucket "$OUT/ada-$name.txt"    "$OUT/ada-$name.b.txt"

  if diff -u "$OUT/oracle-$name.b.txt" "$OUT/ada-$name.b.txt" \
       > "$OUT/diff-$name.txt"; then
    echo "PASS parity [$name] ($(wc -l < "$OUT/ada-$name.b.txt" | tr -d ' ') lines)"
    PASS=$((PASS + 1))
  else
    echo "FAIL parity [$name] — see $OUT/diff-$name.txt"
    FAIL=$((FAIL + 1))
  fi
  rm -rf "$root"
}

#  the planted FIFO at the canonical path
hook_fifo() {
  rm -f "$1/etc/omnid/omnid.conf"
  mkfifo "$1/etc/omnid/omnid.conf"
}

#  canonical missing entirely
hook_independence() {
  rm -f "$1/etc/omnid/omnid.conf"
}

run_case armed        drv_armed        -
run_case fifo         drv_fifo         hook_fifo
run_case independence drv_independence hook_independence
run_case sweep        drv_sweep        -

echo "== $PASS pass, $FAIL fail"
[ "$FAIL" = 0 ]
