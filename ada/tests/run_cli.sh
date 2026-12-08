#!/bin/sh
#  run_cli.sh — W4.6.3 offline + fixture-socket CLI differential.
T=$(cd "$(dirname "$0")" && pwd)
A=$(cd "$T/.." && pwd)
R=$(cd "$A/.." && pwd)
OUT="$T/out"
mkdir -p "$OUT"
FAIL=0

echo "== building Rust CLI reference (no-default-features)"
(cd "$R" && cargo build --release --offline --no-default-features --bin omnid) \
  > "$OUT/rust-cli-build.log" 2>&1 \
  || { echo "FAIL Rust CLI build"; tail -50 "$OUT/rust-cli-build.log"; exit 1; }
echo "== building Ada CLI"
(cd "$A" && gnatmake -D "$A/obj" -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/omnid-ada" omnid_main.adb) > "$OUT/ada-cli-build.log" 2>&1 \
  || { echo "FAIL Ada CLI build"; cat "$OUT/ada-cli-build.log"; exit 1; }

RUST="$R/target/release/omnid"
ADA="$A/bin/omnid-ada"

offline_case() {
  N=$1; shift
  "$RUST" "$@" > "$OUT/$N.rust.out" 2> "$OUT/$N.rust.err" < "${STDIN_FILE:-/dev/null}"; RR=$?
  "$ADA" "$@" > "$OUT/$N.ada.out" 2> "$OUT/$N.ada.err" < "${STDIN_FILE:-/dev/null}"; AR=$?
  if [ "$RR" != "$AR" ] \
    || ! diff -u "$OUT/$N.rust.out" "$OUT/$N.ada.out" > "$OUT/$N.diff.out" \
    || ! diff -u "$OUT/$N.rust.err" "$OUT/$N.ada.err" > "$OUT/$N.diff.err"; then
    echo "FAIL offline [$N] rust=$RR ada=$AR"
    cat "$OUT/$N.diff.out" "$OUT/$N.diff.err"
    FAIL=1
  fi
}

run_case() {
  N=$1; shift
  SOCK=/tmp/omnid-cli-fixture.sock
  rm -f "$SOCK" "$SOCK.requests"
  python3 "$T/cli_fixture.py" "$SOCK" &
  FPID=$!
  I=0
  while [ ! -S "$SOCK" ] && [ "$I" -lt 100 ]; do
    sleep 0.05
    I=$((I + 1))
  done
  if [ ! -S "$SOCK" ]; then
    echo "FAIL fixture [$N]: server did not bind"
    kill "$FPID" 2>/dev/null
    FAIL=1
    return
  fi
  OMNID_SOCKET="$SOCK" "$RUST" "$@" > "$OUT/$N.rust.out" 2> "$OUT/$N.rust.err" < "${STDIN_FILE:-/dev/null}"; RR=$?
  OMNID_SOCKET="$SOCK" "$ADA" "$@" > "$OUT/$N.ada.out" 2> "$OUT/$N.ada.err" < "${STDIN_FILE:-/dev/null}"; AR=$?
  wait "$FPID"
  U=$(sort -u "$SOCK.requests" | wc -l | tr -d ' ')
  if [ "$RR" != "$AR" ] || [ "$U" != 1 ] \
    || ! diff -u "$OUT/$N.rust.out" "$OUT/$N.ada.out" > "$OUT/$N.diff.out" \
    || ! diff -u "$OUT/$N.rust.err" "$OUT/$N.ada.err" > "$OUT/$N.diff.err"; then
    echo "FAIL fixture [$N] rust=$RR ada=$AR request_variants=$U"
    cat "$OUT/$N.diff.out" "$OUT/$N.diff.err"
    FAIL=1
  fi
  rm -f "$SOCK" "$SOCK.requests"
}

offline_case cli-usage
offline_case cli-unknown frobnicate
offline_case cli-confirm-bad commit --confirm nope
offline_case cli-rollback-bad rollback nope
offline_case cli-audit-bad audit --bad
offline_case cli-log-bad log --bad
offline_case cli-secret-missing secret rm
python3 -c 'import sys; open(sys.argv[1], "wb").write(b"x" * 4097)' "$OUT/secret-big.in"
STDIN_FILE="$OUT/secret-big.in"
offline_case cli-secret-big secret set alpha
python3 -c 'import sys; open(sys.argv[1], "wb").write(bytes([255]))' "$OUT/secret-utf8.in"
STDIN_FILE="$OUT/secret-utf8.in"
offline_case cli-secret-utf8 secret set alpha
unset STDIN_FILE

run_case cli-status status
run_case cli-history history
run_case cli-audit audit
run_case cli-audit-quiet audit --quiet
run_case cli-audit-fix-quiet audit --fix --quiet
run_case cli-diff diff
run_case cli-log log 2 -j -w
run_case cli-debug-hash debug-hash
run_case cli-confirm confirm
run_case cli-check-failure check
run_case cli-secret-ls secret ls
printf 'abc\n' > "$OUT/secret-valid.in"
STDIN_FILE="$OUT/secret-valid.in"
run_case cli-secret-set secret set alpha
unset STDIN_FILE
run_case cli-commit commit --confirm +10 --comment "hello world"
run_case cli-rollback rollback +2
printf 'private_key = "fixture"\n' > "$OUT/cli-load.conf"
run_case cli-load load "$OUT/cli-load.conf"

if [ "$FAIL" = 0 ]; then
  echo "PASS parity [cli] (9 offline + 15 fixture cases)"
else
  echo "FAIL parity [cli]"
fi
exit "$FAIL"
