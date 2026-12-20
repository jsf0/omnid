#!/bin/sh
# run_controlsrv.sh — W5.2 Unix control listener differential and attacks.
set -u
T=$(cd "$(dirname "$0")" && pwd)
A=$(cd "$T/.." && pwd)
R=$(cd "$A/.." && pwd)
OUT="$T/out/controlsrv"
mkdir -p "$OUT"
FAIL=0
SOCK=${OMNID_TEST_FIXTURE_SOCKET:-/tmp/omnid-cli-fixture.sock}
CSOCK=${OMNID_TEST_CONTROL_SOCKET:-/tmp/omnid-control-fixture.sock}
TOKEN="$OUT/control-token"
WRONG="$OUT/control-wrong"
CPID=""
FPID=""
cleanup() {
  [ -z "$CPID" ] || kill "$CPID" 2>/dev/null || true
  [ -z "$FPID" ] || kill "$FPID" 2>/dev/null || true
  rm -f "$SOCK" "$SOCK.requests" "$CSOCK"
}
trap cleanup EXIT INT HUP TERM
cleanup
printf 'aaaaaaaaaaaaaaaa' > "$TOKEN"
printf 'bbbbbbbbbbbbbbbb' > "$WRONG"
chmod 0600 "$TOKEN" "$WRONG"

echo "== building Ada CLI and control listener"
(cd "$A" && gnatmake -D "$A/obj" -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/omnid-ada" omnid_main.adb && \
  gnatmake -D "$A/obj" -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/omnid-control-ada" omnid_control.adb) > "$OUT/build.log" 2>&1 || {
    echo "FAIL control build"; cat "$OUT/build.log"; exit 1; }

OMNID_CONTROL_SOCKET="$CSOCK" OMNID_CONTROL_TOKEN="$TOKEN" \
  OMNID_SOCKET="$SOCK" "$A/bin/omnid-control-ada" \
  > "$OUT/server.out" 2> "$OUT/server.err" &
CPID=$!
I=0
while [ ! -S "$CSOCK" ] && [ "$I" -lt 100 ]; do
  sleep 0.05; I=$((I + 1))
done
[ -S "$CSOCK" ] || { echo "FAIL control listener readiness"; cat "$OUT/server.err"; exit 1; }

python3 "$T/cli_fixture.py" "$SOCK" &
FPID=$!
I=0
while [ ! -S "$SOCK" ] && [ "$I" -lt 100 ]; do
  sleep 0.05; I=$((I + 1))
done
[ -S "$SOCK" ] || { echo "FAIL daemon fixture readiness"; exit 1; }

OMNID_SOCKET="$SOCK" "$A/bin/omnid-ada" status \
  > "$OUT/status.cli.out" 2> "$OUT/status.cli.err"; CR=$?
python3 "$T/control_client.py" "$CSOCK" "$TOKEN" 0 status \
  > "$OUT/status.ctl.out" 2> "$OUT/status.ctl.err"; AR=$?
kill "$FPID" 2>/dev/null || true
wait "$FPID" 2>/dev/null || true
FPID=""
U=$(sort -u "$SOCK.requests" | wc -l | tr -d ' ')
TOTAL=$(wc -l < "$SOCK.requests" | tr -d ' ')
if [ "$CR" != "$AR" ] || [ "$U" != 1 ] || [ "$TOTAL" != 2 ] || \
   ! cmp -s "$OUT/status.cli.out" "$OUT/status.ctl.out" || \
   ! cmp -s "$OUT/status.cli.err" "$OUT/status.ctl.err"; then
  echo "FAIL status differential cli=$CR control=$AR request_variants=$U"
  diff -u "$OUT/status.cli.out" "$OUT/status.ctl.out" || true
  diff -u "$OUT/status.cli.err" "$OUT/status.ctl.err" || true
  FAIL=1
fi
rm -f "$SOCK" "$SOCK.requests"

setwire() {
  WN=$1; WOP=$2; W1=$3; W2=$4; W3=$5; W4=$6
}
run_case() {
  N=$1; shift
  rm -f "$SOCK" "$SOCK.requests"
  python3 "$T/cli_fixture.py" "$SOCK" &
  FPID=$!
  I=0
  while [ ! -S "$SOCK" ] && [ "$I" -lt 100 ]; do
    sleep 0.05; I=$((I + 1))
  done
  if [ ! -S "$SOCK" ]; then
    echo "FAIL fixture [$N]: server did not bind"
    FAIL=1
    return
  fi
  OMNID_SOCKET="$SOCK" "$A/bin/omnid-ada" "$@" \
    > "$OUT/$N.cli.out" 2> "$OUT/$N.cli.err" < "${STDIN_FILE:-/dev/null}"; CR=$?
  python3 "$T/control_client.py" "$CSOCK" "$TOKEN" \
    "$WN" "$WOP" "$W1" "$W2" "$W3" "$W4" \
    > "$OUT/$N.ctl.out" 2> "$OUT/$N.ctl.err"; AR=$?
  kill "$FPID" 2>/dev/null || true
  wait "$FPID" 2>/dev/null || true
  FPID=""
  U=$(sort -u "$SOCK.requests" | wc -l | tr -d ' ')
  TOTAL=$(wc -l < "$SOCK.requests" | tr -d ' ')
  if [ "$CR" != "$AR" ] || [ "$U" != 1 ] || [ "$TOTAL" != 2 ] || \
     ! cmp -s "$OUT/$N.cli.out" "$OUT/$N.ctl.out" || \
     ! cmp -s "$OUT/$N.cli.err" "$OUT/$N.ctl.err"; then
    echo "FAIL differential [$N] cli=$CR control=$AR request_variants=$U"
    diff -u "$OUT/$N.cli.out" "$OUT/$N.ctl.out" || true
    diff -u "$OUT/$N.cli.err" "$OUT/$N.ctl.err" || true
    FAIL=1
  fi
  rm -f "$SOCK" "$SOCK.requests"
}

setwire 0 history '' '' '' ''; run_case ctl-history history
setwire 0 diff '' '' '' ''; run_case ctl-diff diff
setwire 0 debug_hash '' '' '' ''; run_case ctl-debug-hash debug-hash
setwire 0 confirm '' '' '' ''; run_case ctl-confirm confirm
setwire 0 check '' '' '' ''; run_case ctl-check check
setwire 0 secret_ls '' '' '' ''; run_case ctl-secret-ls secret ls
setwire 2 audit 0 0 '' ''; run_case ctl-audit audit
setwire 2 audit 0 1 '' ''; run_case ctl-audit-quiet audit --quiet
setwire 2 audit 1 1 '' ''; run_case ctl-audit-fix-quiet audit --fix --quiet
setwire 4 log 2 1 warn 0; run_case ctl-log log 2 -j -w
setwire 2 commit 10 'hello world' '' ''; run_case ctl-commit commit --confirm 10 --comment 'hello world'
setwire 1 rollback 2 '' '' ''; run_case ctl-rollback rollback 2
setwire 1 secret_rm alpha '' '' ''; run_case ctl-secret-rm secret rm alpha
printf 'abc\n' > "$OUT/secret-valid.in"
STDIN_FILE="$OUT/secret-valid.in"
setwire 2 secret_set alpha "@$OUT/secret-valid.in" '' ''; run_case ctl-secret-set secret set alpha
unset STDIN_FILE
printf 'private_key = "fixture"\n' > "$OUT/cli-load.conf"
setwire 1 load "@$OUT/cli-load.conf" '' '' ''; run_case ctl-load load "$OUT/cli-load.conf"

if [ "${1:-}" = --finite-only ]; then
  if [ "$FAIL" -eq 0 ]; then echo "PASS all 16 finite CLI/control request, output and exit differentials"; fi
  exit "$FAIL"
fi

python3 "$T/control_client.py" "$CSOCK" "$WRONG" 0 status \
  > "$OUT/deny.out" 2> "$OUT/deny.err"; DR=$?
if [ "$DR" != 1 ] || [ -s "$OUT/deny.out" ] || \
   ! grep -q '^FAILED at stage auth: missing or invalid control token$' "$OUT/deny.err"; then
  echo "FAIL wrong-token denial code=$DR"
  FAIL=1
fi

refusal_case() { # name token-path listen-path required-error-fragment
  N=$1; TP=$2; LP=$3; WANT=$4
  if [ "$N" != bind-conflict ]; then rm -f "$LP"; fi
  OMNID_CONTROL_SOCKET="$LP" OMNID_CONTROL_TOKEN="$TP" \
    OMNID_SOCKET="$SOCK" "$A/bin/omnid-control-ada" \
    > "$OUT/$N.out" 2> "$OUT/$N.err"; RC=$?
  if [ "$RC" = 0 ] || ! grep -q "$WANT" "$OUT/$N.err"; then
    echo "FAIL refusal [$N] code=$RC wanted=$WANT"
    cat "$OUT/$N.err"
    FAIL=1
  fi
  if [ "$N" != bind-conflict ]; then rm -f "$LP"; fi
}

cp "$TOKEN" "$OUT/token-mode"
chmod 0640 "$OUT/token-mode"
refusal_case token-mode "$OUT/token-mode" "$CSOCK.mode" 'root-owned regular 0600'
cp "$TOKEN" "$OUT/token-owner"
chown _omnid "$OUT/token-owner"
chmod 0600 "$OUT/token-owner"
refusal_case token-owner "$OUT/token-owner" "$CSOCK.owner" 'root-owned regular 0600'
rm -f "$OUT/token-link"
ln -s "$TOKEN" "$OUT/token-link"
refusal_case token-symlink "$OUT/token-link" "$CSOCK.link" 'root-owned regular 0600'
refusal_case token-missing "$OUT/does-not-exist" "$CSOCK.missing" 'missing'
refusal_case bind-conflict "$TOKEN" "$CSOCK" 'possible impersonation or stale socket'

raw_case() { # name raw-file expected-op expected-code required-error-fragment
  N=$1; RAW=$2; WANTOP=$3; WANTCODE=$4; WANT=$5
  CONTROL_RAW="$RAW" CONTROL_OP="$WANTOP" \
    python3 "$T/control_client.py" "$CSOCK" "$TOKEN" 0 status \
    > "$OUT/$N.out" 2> "$OUT/$N.err"; RC=$?
  if [ "$RC" != "$WANTCODE" ] || ! grep -q "$WANT" "$OUT/$N.err"; then
    echo "FAIL raw attack [$N] code=$RC wanted=$WANTCODE/$WANT"
    FAIL=1
  fi
}

printf 'OMNID/2\n16:aaaaaaaaaaaaaaaa,6:status,END\n' > "$OUT/bad-version.frame"
raw_case bad-version "$OUT/bad-version.frame" unknown 2 'invalid request'
python3 -c 'import sys; open(sys.argv[1], "wb").write(b"z" * (4 * 1024 * 1024 + 4097))' "$OUT/too-big.frame"
raw_case too-big "$OUT/too-big.frame" unknown 2 'request too large'
python3 -c 'import sys; open(sys.argv[1], "wb").write(bytes([255]))' "$OUT/bad-utf8.in"
python3 "$T/control_client.py" "$CSOCK" "$TOKEN" 1 load "@$OUT/bad-utf8.in" \
  > "$OUT/utf8-load.out" 2> "$OUT/utf8-load.err"; RC=$?
if [ "$RC" != 2 ] || ! grep -q 'load content is not UTF-8' "$OUT/utf8-load.err"; then
  echo "FAIL invalid UTF-8 load code=$RC"; FAIL=1
fi
python3 -c 'import sys; open(sys.argv[1], "wb").write(b"x" * 4097)' "$OUT/secret-big.in"
python3 "$T/control_client.py" "$CSOCK" "$TOKEN" 2 secret_set alpha "@$OUT/secret-big.in" \
  > "$OUT/secret-big.out" 2> "$OUT/secret-big.err"; RC=$?
if [ "$RC" != 2 ] || ! grep -q 'invalid request' "$OUT/secret-big.err"; then
  echo "FAIL oversized secret code=$RC"; FAIL=1
fi
CONTROL_MAX_FRAMES=1 python3 "$T/control_client.py" "$CSOCK" "$WRONG" \
  4 log 2 0 '' 1 > "$OUT/follow.out" 2> "$OUT/follow.err"; RC=$?
if [ "$RC" != 1 ] || [ -s "$OUT/follow.out" ] || \
   ! grep -q '^FAILED at stage auth: missing or invalid control token$' "$OUT/follow.err"; then
  echo "FAIL unauthenticated follow denial code=$RC"; FAIL=1
fi

if grep -a 'aaaaaaaaaaaaaaaa' "$OUT"/*.ctl.out "$OUT"/*.ctl.err \
   "$OUT"/server.out "$OUT"/server.err >/dev/null 2>&1; then
  echo "FAIL control token appeared in output or logs"
  FAIL=1
fi

kill "$CPID" 2>/dev/null || true
wait "$CPID" 2>/dev/null || true
CPID=""
"$T/run_control_follow.sh" || FAIL=1

if [ "$FAIL" = 0 ]; then
  echo "PASS parity [control] (16 differentials + protocol/auth/file attacks + streaming follow)"
else
  echo "FAIL parity [control]"
fi
exit "$FAIL"
