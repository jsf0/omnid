#!/bin/ksh
# installer-nonregular.sh — W7 installer seed safety regression (OpenBSD).
# Runs the real installer twice and restarts omnid + omnid_control each time.
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUT=$(mktemp -d /tmp/omnid-install-nonregular.XXXXXX) || exit 1
chmod 0700 "$OUT"
ART=/var/omnid/artifacts/iked.conf
SENTINEL=/root/omnid-w7-install-sentinel
FAIL=0
N=0

cleanup() {
  [ ! -L "$ART" ] || rm -f "$ART"
  [ ! -p "$ART" ] || rm -f "$ART"
  rm -f "$SENTINEL"
  /usr/local/bin/omnid audit --fix >/dev/null 2>&1 || true
  rm -rf "$OUT"
}
trap cleanup EXIT INT HUP TERM

pass() { N=$((N + 1)); echo "PASS installer [$N] $1"; }
fail() { N=$((N + 1)); echo "FAIL installer [$N] $1"; FAIL=1; }
run_install() {
  Label=$1
  timeout 180 sh -x "$ROOT/install.sh" > "$OUT/$Label.log" 2>&1
  RC=$?
  if [ "$RC" != 0 ]; then
    echo "FAIL installer: $Label exited $RC"
    python3 -c 'from pathlib import Path; import sys
lines = Path(sys.argv[1]).read_text().splitlines()
print("\n".join(lines[-60:]))' "$OUT/$Label.log"
    exit 1
  fi
}
assert_regular_artifact() {
  [ -f "$ART" ] && [ ! -L "$ART" ] && [ ! -p "$ART" ] \
    && [ "$(stat -f %Su "$ART")" = root ]
}

[ "$(id -u)" = 0 ] || { echo "FAIL installer: must run as root"; exit 1; }
[ -f /var/omnid/committed.conf ] || {
  echo "FAIL installer: missing committed config"; exit 1; }
printf 'sentinel-content-must-survive\n' > "$SENTINEL"
chmod 0600 "$SENTINEL"
SENTINEL_HASH=$(sha256 "$SENTINEL")
CONFIG_HASH=$(sha256 /var/omnid/committed.conf)
TOKEN_HASH=$(sha256 /var/omnid-control/token)

rm -f "$ART"
mkfifo "$ART"
chmod 0600 "$ART"
run_install fifo
if assert_regular_artifact; then
  pass "FIFO seed path becomes a root-owned regular artifact"
else
  fail "FIFO seed path was not replaced safely"
fi

rm -f "$ART"
ln -s "$SENTINEL" "$ART"
run_install symlink
if assert_regular_artifact && [ "$(sha256 "$SENTINEL")" = "$SENTINEL_HASH" ]; then
  pass "symlink seed path is replaced without touching its target"
else
  fail "symlink seed path or sentinel preservation failed"
fi

if [ "$(sha256 /var/omnid/committed.conf)" = "$CONFIG_HASH" ] \
   && [ "$(sha256 /var/omnid-control/token)" = "$TOKEN_HASH" ] \
   && rcctl check omnid >/dev/null 2>&1 \
   && rcctl check omnid_control >/dev/null 2>&1 \
   && /usr/local/bin/omnid status >/dev/null 2>&1; then
  pass "config, token, and both services remain healthy"
else
  fail "post-install health or hash preservation"
fi

if [ "$FAIL" = 0 ]; then
  echo "PASS installer [nonregular] ($N checks)"
else
  echo "FAIL installer [nonregular] ($N checks)"
fi
exit "$FAIL"
