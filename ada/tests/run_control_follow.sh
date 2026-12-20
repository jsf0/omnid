#!/bin/sh
# run_control_follow.sh — W5.4 streaming log-follow tracer/parity test.
set -u
T=$(cd "$(dirname "$0")" && pwd)
A=$(cd "$T/.." && pwd)
OUT="$T/out/control-follow"
mkdir -p "$OUT" "$A/obj" "$A/bin"
SOCK=${OMNID_TEST_FIXTURE_SOCKET:-/tmp/omnid-follow-fixture.$$.sock}
CSOCK=${OMNID_TEST_CONTROL_SOCKET:-/tmp/omnid-control-follow.$$.sock}
TOKEN="$OUT/control-token"
CPID=""
FPID=""
LPID=""
SPID=""
cleanup() {
  [ -z "$SPID" ] || kill "$SPID" 2>/dev/null || true
  [ -z "$LPID" ] || kill "$LPID" 2>/dev/null || true
  [ -z "$FPID" ] || kill "$FPID" 2>/dev/null || true
  [ -z "$CPID" ] || kill "$CPID" 2>/dev/null || true
  rm -f "$SOCK" "$SOCK.requests" "$CSOCK"
}
trap cleanup EXIT INT HUP TERM
cleanup
printf 'aaaaaaaaaaaaaaaa' > "$TOKEN"
chmod 0600 "$TOKEN"

(cd "$A" && gnatmake -D "$A/obj" -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/omnid-ada" omnid_main.adb && \
  gnatmake -D "$A/obj" -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/omnid-control-ada" omnid_control.adb) > "$OUT/build.log" 2>&1 || {
    echo "FAIL control-follow build"; cat "$OUT/build.log"; exit 1; }

OMNID_CONTROL_SOCKET="$CSOCK" OMNID_CONTROL_TOKEN="$TOKEN" \
  OMNID_SOCKET="$SOCK" "$A/bin/omnid-control-ada" \
  > "$OUT/server.out" 2> "$OUT/server.err" &
CPID=$!
I=0
while [ ! -S "$CSOCK" ] && [ "$I" -lt 100 ]; do
  sleep 0.05; I=$((I + 1))
done
[ -S "$CSOCK" ] || { echo "FAIL control-follow listener readiness"; cat "$OUT/server.err"; exit 1; }

start_fixture() {
  rm -f "$SOCK" "$SOCK.requests"
  python3 "$T/follow_fixture.py" "$SOCK" > "$OUT/fixture.out" 2> "$OUT/fixture.err" &
  FPID=$!
  I=0
  while [ ! -S "$SOCK" ] && [ "$I" -lt 100 ]; do
    sleep 0.05; I=$((I + 1))
  done
  [ -S "$SOCK" ] || { echo "FAIL follow fixture readiness"; cat "$OUT/fixture.err"; exit 1; }
}
stop_fixture() {
  [ -z "$FPID" ] || kill "$FPID" 2>/dev/null || true
  [ -z "$FPID" ] || wait "$FPID" 2>/dev/null || true
  FPID=""
}

start_fixture
OMNID_SOCKET="$SOCK" "$A/bin/omnid-ada" log 3 -f -j -w \
  > "$OUT/local.out" 2> "$OUT/local.err" &
LPID=$!
I=0
while ! grep -q '^third event$' "$OUT/local.out" 2>/dev/null && [ "$I" -lt 100 ]; do
  if ! kill -0 "$LPID" 2>/dev/null; then break; fi
  sleep 0.05; I=$((I + 1))
done
if ! grep -q '^third event$' "$OUT/local.out" 2>/dev/null; then
  echo "FAIL local follow did not reach the third poll"
  cat "$OUT/local.err"
  exit 1
fi
kill "$LPID" 2>/dev/null || true
wait "$LPID" 2>/dev/null || true
LPID=""
cp "$SOCK.requests" "$OUT/local.requests"
stop_fixture

start_fixture
CONTROL_MAX_FRAMES=4 python3 "$T/control_client.py" "$CSOCK" "$TOKEN" \
  4 log 3 1 warn 1 > "$OUT/control.out" 2> "$OUT/control.err"; CR=$?
stop_fixture
if [ "$CR" != 0 ]; then
  echo "FAIL streaming follow exit=$CR (expected 0)"
  cat "$OUT/control.err"
  exit 1
fi
if ! cmp -s "$OUT/local.out" "$OUT/control.out" || \
   ! cmp -s "$OUT/local.err" "$OUT/control.err"; then
  echo "FAIL streaming follow local/control output parity"
  diff -u "$OUT/local.out" "$OUT/control.out" || true
  diff -u "$OUT/local.err" "$OUT/control.err" || true
  exit 1
fi
printf 'first event\nsecond "event"\nthird event\n' > "$OUT/expected.out"
if ! cmp -s "$OUT/expected.out" "$OUT/control.out"; then
  echo "FAIL streaming follow golden (empty-poll handling or deduplication)"
  diff -u "$OUT/expected.out" "$OUT/control.out" || true
  exit 1
fi
printf 'omnid: log follow: daemon unreachable; retrying\n' > "$OUT/expected.err"
if ! cmp -s "$OUT/expected.err" "$OUT/control.err"; then
  echo "FAIL streaming follow retry/recovery stderr golden"
  diff -u "$OUT/expected.err" "$OUT/control.err" || true
  exit 1
fi
if [ "$(wc -l < "$SOCK.requests" | tr -d ' ')" != 4 ]; then
  echo "FAIL streaming follow poll count: $(wc -l < "$SOCK.requests" | tr -d ' ')"
  exit 1
fi
if ! cmp -s "$OUT/local.requests" "$SOCK.requests"; then
  echo "FAIL streaming follow local/control daemon-request parity"
  diff -u "$OUT/local.requests" "$SOCK.requests" || true
  exit 1
fi
if [ "$(grep -Fxc '{"json":true,"min_sev":"warn","n":3,"op":"log"}' "$SOCK.requests")" != 4 ]; then
  echo "FAIL streaming follow did not preserve json/min_sev/count on every poll"
  cat "$SOCK.requests"
  exit 1
fi

control_status_bounded() {
  N=$1
  rm -f "$OUT/$N.code"
  (python3 "$T/control_client.py" "$CSOCK" "$TOKEN" 0 status \
    > "$OUT/$N.out" 2> "$OUT/$N.err"; printf '%s\n' "$?" > "$OUT/$N.code") &
  SPID=$!
  I=0
  while [ ! -f "$OUT/$N.code" ] && [ "$I" -lt 100 ]; do
    sleep 0.05; I=$((I + 1))
  done
  if [ ! -f "$OUT/$N.code" ]; then
    echo "FAIL $N: status did not complete within five seconds"
    return 1
  fi
  wait "$SPID" 2>/dev/null || true
  SPID=""
  SR=$(cat "$OUT/$N.code")
  if [ "$SR" != 0 ] || ! grep -q '^live == committed: true$' "$OUT/$N.out"; then
    echo "FAIL $N: status exit=$SR"
    cat "$OUT/$N.err"
    return 1
  fi
  return 0
}

start_fixture
CONTROL_MAX_FRAMES=30 python3 "$T/control_client.py" "$CSOCK" "$TOKEN" \
  4 log 3 0 '' 1 > "$OUT/long-follow.out" 2> "$OUT/long-follow.err" &
LPID=$!
I=0
while ! grep -q '^first event$' "$OUT/long-follow.out" 2>/dev/null && [ "$I" -lt 100 ]; do
  if ! kill -0 "$LPID" 2>/dev/null; then break; fi
  sleep 0.05; I=$((I + 1))
done
if ! grep -q '^first event$' "$OUT/long-follow.out" 2>/dev/null; then
  echo "FAIL long-lived follow did not start"
  cat "$OUT/long-follow.err"
  exit 1
fi
control_status_bounded status-during-follow || exit 1
kill "$LPID" 2>/dev/null || true
wait "$LPID" 2>/dev/null || true
LPID=""
sleep 1.2
if ! kill -0 "$CPID" 2>/dev/null; then
  echo "FAIL listener died after follow-client disconnect"
  cat "$OUT/server.err"
  exit 1
fi
control_status_bounded status-after-disconnect || exit 1
stop_fixture

if [ "${1:-}" = --stream-parity-only ]; then
  echo "PASS streaming CLI/control bytes and requests, idle/retry, concurrent status and disconnect"
  exit 0
fi

# Saturating follow streams must not starve ordinary operations.  The
# pre-gate implementation lets all eight workers park here indefinitely.
start_fixture
python3 - "$CSOCK" "$TOKEN" <<'PYEOF'
import pathlib, socket, subprocess, sys, time
csock, token_path = sys.argv[1:]
token = pathlib.Path(token_path).read_text().strip()
def nf(value):
    value = value.encode()
    return str(len(value)).encode() + b":" + value + b","
payload = b"OMNID/1\n" + nf(token) + nf("log") + nf("3") + nf("0") + nf("") + nf("1") + b"END\n"
holders = []
try:
    for _ in range(8):
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(10)
        s.connect(csock)
        s.sendall(payload)
        s.shutdown(socket.SHUT_WR)
        holders.append(s)
    time.sleep(1.5)
    try:
        r = subprocess.run(
            ["python3", "ada/tests/control_client.py", csock, token_path,
             "0", "status"], capture_output=True, text=True, timeout=6)
    except subprocess.TimeoutExpired:
        print("FAIL control-follow saturation starved status for six seconds")
        raise SystemExit(1)
    if r.returncode != 0 or "live == committed: true" not in r.stdout:
        print("FAIL control-follow saturation status", r.returncode,
              r.stdout, r.stderr)
        raise SystemExit(1)
    print("PASS control-follow saturation preserves ordinary status")
finally:
    for s in holders:
        s.close()
PYEOF
[ $? -eq 0 ] || exit 1
sleep 1.2
control_status_bounded status-after-follow-saturation || exit 1
stop_fixture

echo "PASS parity [control-follow] (4-poll output/request parity + empty frame + retry/recovery + concurrent status + disconnect survival + saturation reservation)"
