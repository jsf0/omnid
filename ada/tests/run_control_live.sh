#!/bin/sh
# run_control_live.sh — W5.3 production control-service verification.
# Run as root AFTER install.sh. Read-only omnid operations only: no candidate,
# commit, secret, managed artifact, or router state is changed.
set -u
T=$(cd "$(dirname "$0")" && pwd)
OUT=$(mktemp -d /tmp/omnid-control-live.XXXXXX) || exit 1
chmod 0700 "$OUT"
SOCK=/var/omnid-control/sock
TOKEN=/var/omnid-control/token
CLIENT="$T/control_client.py"
FAIL=0
N=0
DOWN=0
PLANTED=0
FPID=""
SPID=""

cleanup() {
  [ -z "$SPID" ] || kill "$SPID" 2>/dev/null || true
  [ -z "$FPID" ] || kill "$FPID" 2>/dev/null || true
  if [ "$DOWN" = 1 ]; then
    [ "$PLANTED" = 0 ] || rm -f "$SOCK"
    INRC=1 /etc/rc.d/omnid_control start >/dev/null 2>&1 || true
  fi
  rm -rf "$OUT"
}
trap cleanup EXIT INT HUP TERM

pass() { N=$((N + 1)); echo "PASS live [$N] $1"; }
fail() { N=$((N + 1)); echo "FAIL live [$N] $1"; FAIL=1; }

ready() {
  I=0
  while [ "$I" -lt 100 ]; do
    if rcctl check omnid_control >/dev/null 2>&1 && [ -S "$SOCK" ]; then
      return 0
    fi
    sleep 0.05
    I=$((I + 1))
  done
  return 1
}

start_service() {
  rcctl start omnid_control >/dev/null 2>&1 || true
  if ready; then
    DOWN=0
    PLANTED=0
    return 0
  fi
  return 1
}

stop_service() {
  rcctl stop omnid_control >/dev/null 2>&1 || true
  DOWN=1
  PLANTED=0
  if rcctl check omnid_control >/dev/null 2>&1; then
    DOWN=0
    return 1
  fi
  return 0
}

bounded_status() {
  Label=$1
  rm -f "$OUT/$Label.code"
  (python3 "$CLIENT" "$SOCK" "$TOKEN" 0 status \
    > "$OUT/$Label.out" 2> "$OUT/$Label.err"; printf '%s\n' "$?" > "$OUT/$Label.code") &
  SPID=$!
  I=0
  while [ ! -f "$OUT/$Label.code" ] && [ "$I" -lt 100 ]; do
    sleep 0.05; I=$((I + 1))
  done
  [ -f "$OUT/$Label.code" ] || return 1
  wait "$SPID" 2>/dev/null || true
  SPID=""
  [ "$(cat "$OUT/$Label.code")" = 0 ]
}

[ "$(id -u)" = 0 ] || { echo "FAIL live: must run as root"; exit 1; }
[ -x /usr/local/sbin/omnid_control ] && [ -x /etc/rc.d/omnid_control ] \
  && pass "installed binary and rc script" || fail "installed binary and rc script"
rcctl check omnid_control >/dev/null 2>&1 && ready \
  && pass "service running" || fail "service running"
[ "$(stat -f %u /var/omnid-control)" = 0 ] \
  && [ "$(stat -f %Mp%Lp /var/omnid-control)" = 0700 ] \
  && pass "root 0700 control directory" || fail "root 0700 control directory"
[ ! -L "$TOKEN" ] && [ -f "$TOKEN" ] && [ "$(stat -f %u "$TOKEN")" = 0 ] \
  && [ "$(stat -f %Mp%Lp "$TOKEN")" = 0600 ] \
  && pass "root regular 0600 token" || fail "root regular 0600 token"
[ ! -L "$SOCK" ] && [ -S "$SOCK" ] && [ "$(stat -f %u "$SOCK")" = 0 ] \
  && [ "$(stat -f %Mp%Lp "$SOCK")" = 0600 ] \
  && pass "root 0600 listener socket" || fail "root 0600 listener socket"
su -m _omnid -c 'test ! -w /var && test ! -w /var/omnid-control' >/dev/null 2>&1 \
  && pass "child cannot replace control directory entries" \
  || fail "child cannot replace control directory entries"

HASH_BEFORE=$(sha256 "$TOKEN")
/usr/local/bin/omnid status > "$OUT/status.cli.out" 2> "$OUT/status.cli.err"; CR=$?
python3 "$CLIENT" "$SOCK" "$TOKEN" 0 status \
  > "$OUT/status.ctl.out" 2> "$OUT/status.ctl.err"; AR=$?
[ "$CR" = "$AR" ] && cmp -s "$OUT/status.cli.out" "$OUT/status.ctl.out" \
  && cmp -s "$OUT/status.cli.err" "$OUT/status.ctl.err" \
  && pass "live status stdout/stderr/exit parity" \
  || fail "live status stdout/stderr/exit parity (cli=$CR control=$AR)"

printf 'bbbbbbbbbbbbbbbb' > "$OUT/wrong-token"
chmod 0600 "$OUT/wrong-token"
python3 "$CLIENT" "$SOCK" "$OUT/wrong-token" 0 status \
  > "$OUT/deny.out" 2> "$OUT/deny.err"; RC=$?
[ "$RC" = 1 ] && [ ! -s "$OUT/deny.out" ] \
  && grep -q '^FAILED at stage auth: missing or invalid control token$' "$OUT/deny.err" \
  && pass "wrong token denied without operator output" \
  || fail "wrong token denied without operator output (code=$RC)"

printf 'OMNID/2\n16:aaaaaaaaaaaaaaaa,6:status,END\n' > "$OUT/bad-version.frame"
CONTROL_RAW="$OUT/bad-version.frame" CONTROL_OP=unknown \
  python3 "$CLIENT" "$SOCK" "$TOKEN" 0 status \
  > "$OUT/raw.out" 2> "$OUT/raw.err"; RC=$?
[ "$RC" = 2 ] && grep -q 'invalid request' "$OUT/raw.err" \
  && pass "malformed version rejected" || fail "malformed version rejected (code=$RC)"

CONTROL_MAX_FRAMES=3 python3 "$CLIENT" "$SOCK" "$TOKEN" 4 log 2 1 '' 1 \
  > "$OUT/follow.out" 2> "$OUT/follow.err"; RC=$?
[ "$RC" = 0 ] && [ ! -s "$OUT/follow.err" ] \
  && pass "streaming follow sustains three response frames" \
  || fail "streaming follow sustains three response frames (code=$RC)"

CONTROL_MAX_FRAMES=30 python3 "$CLIENT" "$SOCK" "$TOKEN" 4 log 2 1 '' 1 \
  > "$OUT/long-follow.out" 2> "$OUT/long-follow.err" &
FPID=$!
sleep 0.2
bounded_status status-during-follow \
  && pass "status served during an active follow" \
  || fail "status served during an active follow"
kill "$FPID" 2>/dev/null || true
wait "$FPID" 2>/dev/null || true
FPID=""
sleep 1.2
bounded_status status-after-disconnect \
  && pass "listener survives follow-client disconnect" \
  || fail "listener survives follow-client disconnect"

/usr/local/sbin/omnid_control > "$OUT/conflict.out" 2> "$OUT/conflict.err"; RC=$?
[ "$RC" != 0 ] && grep -q 'possible impersonation or stale socket' "$OUT/conflict.err" \
  && [ -S "$SOCK" ] && ready \
  && pass "second listener preserves live socket and refuses bind" \
  || fail "second listener preserves live socket and refuses bind (code=$RC)"

python3 -c 'import pathlib, sys
root=pathlib.Path(sys.argv[1])
token=pathlib.Path(sys.argv[2]).read_bytes().strip()
leaks=[str(p) for p in root.iterdir() if p.is_file() and token and token in p.read_bytes()]
print("token leak: " + ", ".join(leaks) if leaks else "no token in captured output")
sys.exit(bool(leaks))' "$OUT" "$TOKEN" > "$OUT/leak-check.txt" 2>&1; RC=$?
[ "$RC" = 0 ] && pass "token never appears in captured output" \
  || { fail "token never appears in captured output"; cat "$OUT/leak-check.txt"; }

HASH_RESTART=$(sha256 "$TOKEN")
[ "$HASH_BEFORE" = "$HASH_RESTART" ] && pass "token preserved across attacks" \
  || fail "token preserved across attacks"
if rcctl restart omnid_control >/dev/null 2>&1 && ready; then
  pass "service restart"
else
  if rcctl check omnid_control >/dev/null 2>&1; then DOWN=0; else DOWN=1; fi
  fail "service restart"
  exit 1
fi
[ "$HASH_BEFORE" = "$(sha256 "$TOKEN")" ] && pass "token preserved across restart" \
  || fail "token preserved across restart"

stop_service || { fail "confirmed service stop"; exit 1; }
[ ! -e "$SOCK" ] && pass "confirmed stop removes socket" \
  || fail "confirmed stop removes socket"
start_service && pass "clean start after stop" || fail "clean start after stop"

# A manual start with a stale socket must preserve the evidence.  The boot
# path (INRC=1) alone may reap this root-owned socket after an unclean stop.
stop_service || { fail "confirmed service stop"; exit 1; }
python3 -c 'import socket, sys
s=socket.socket(socket.AF_UNIX); s.bind(sys.argv[1]); s.close()' "$SOCK"
PLANTED=1
rcctl start omnid_control >/dev/null 2>&1 || true
sleep 0.2
! ready && [ -S "$SOCK" ] && pass "manual start preserves stale-socket evidence" \
  || fail "manual start preserves stale-socket evidence"
INRC=1 /etc/rc.d/omnid_control start >/dev/null 2>&1 && ready
if ready; then DOWN=0; PLANTED=0; pass "boot cleanup recovers stale socket"; else fail "boot cleanup recovers stale socket"; fi

stop_service || { fail "confirmed service stop"; exit 1; }
printf 'planted\n' > "$SOCK"
PLANTED=1
rcctl start omnid_control >/dev/null 2>&1 || true
sleep 0.2
! ready && [ -f "$SOCK" ] && [ ! -L "$SOCK" ] \
  && grep -q '^planted$' "$SOCK" && pass "planted regular file is preserved" \
  || fail "planted regular file is preserved"
rm -f "$SOCK"; PLANTED=0
start_service && pass "recovery after regular-file refusal" \
  || fail "recovery after regular-file refusal"

stop_service || { fail "confirmed service stop"; exit 1; }
ln -s /var/omnid-control/token "$SOCK"
PLANTED=1
rcctl start omnid_control >/dev/null 2>&1 || true
sleep 0.2
! ready && [ -L "$SOCK" ] && pass "planted symlink is preserved" \
  || fail "planted symlink is preserved"
rm -f "$SOCK"; PLANTED=0
start_service && pass "recovery after symlink refusal" \
  || fail "recovery after symlink refusal"

python3 "$CLIENT" "$SOCK" "$TOKEN" 0 status \
  > "$OUT/final.out" 2> "$OUT/final.err"; RC=$?
[ "$RC" = 0 ] && [ "$HASH_BEFORE" = "$(sha256 "$TOKEN")" ] \
  && pass "final authenticated status and token integrity" \
  || fail "final authenticated status and token integrity (code=$RC)"

if [ "$FAIL" = 0 ]; then
  echo "PASS live [control] ($N checks)"
else
  echo "FAIL live [control] ($N checks)"
fi
exit "$FAIL"
