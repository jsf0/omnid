#!/bin/sh
# Destructive-but-reversible command-side syntax test; dedicated r1 lab only.
set -eu
T=$(cd "$(dirname "$0")" && pwd)
A=$(cd "$T/.." && pwd)
OUT="$T/out"
mkdir -p "$OUT"
LOG="$OUT/command-syntax-live.log"

for name in syntax-live-wg-private syntax-live-wg-psk syntax-live-wlan; do
  if [ -e "/var/omnid/secrets/$name" ]; then
    echo "FAIL command syntax: pre-existing secret $name"
    exit 1
  fi
done
SNAP=$(mktemp /var/omnid/tmp/command-syntax-committed.XXXXXX)
cp /var/omnid/committed.conf "$SNAP"
chmod 0600 "$SNAP"
BASE=$(sha256 "$SNAP" | awk '{print $NF}')
RESTORED=0
cleanup() {
  if [ "$RESTORED" -ne 1 ]; then
    /usr/local/bin/omnid load "$SNAP" >/dev/null 2>&1 || true
    /usr/local/bin/omnid commit --comment "command syntax wrapper restore" \
      >/dev/null 2>&1 || true
    /usr/local/bin/omnid audit --fix >/dev/null 2>&1 || true
  fi
  for name in syntax-live-wg-private syntax-live-wg-psk syntax-live-wlan; do
    /usr/local/bin/omnid secret rm "$name" >/dev/null 2>&1 || true
  done
  rm -f "$SNAP"
}
trap cleanup EXIT HUP INT TERM

sh "$A/build_release_r1.sh" > "$OUT/command-syntax-build.log" 2>&1 || {
  echo "FAIL command syntax: production build failed"
  cat "$OUT/command-syntax-build.log"
  exit 1
}
for pair in "omnidd-ada:/usr/local/sbin/omnidd" \
            "omnid-ada:/usr/local/bin/omnid"; do
  built=${pair%%:*}
  installed=${pair#*:}
  B=$(sha256 "$A/bin/$built" | awk '{print $NF}')
  I=$(sha256 "$installed" | awk '{print $NF}')
  if [ "$B" != "$I" ]; then
    echo "FAIL command syntax: $installed is stale; run ./install.sh first"
    exit 1
  fi
done

RC=0
python3 "$T/command_syntax_live.py" > "$LOG" 2>&1 || RC=$?
cat "$LOG"
if [ "$RC" -ne 0 ] || ! grep -q '^restore: clean$' "$LOG"; then
  echo "FAIL command syntax live — see $LOG"
  exit 1
fi
RESTORED=1
READY=0
I=0
while [ "$I" -lt 40 ]; do
  if /usr/local/bin/omnid audit --quiet > "$OUT/command-syntax-post-audit.log" 2>&1; then
    READY=1
    break
  fi
  sleep 0.25
  I=$((I + 1))
done
if [ "$READY" -ne 1 ]; then
  echo "FAIL command syntax: post-restore audit did not converge"
  cat "$OUT/command-syntax-post-audit.log"
  exit 1
fi
FINAL=$(sha256 /var/omnid/committed.conf | awk '{print $NF}')
[ "$FINAL" = "$BASE" ] || {
  echo "FAIL command syntax: committed hash changed"
  exit 1
}
N=$(grep -c '^PASS ' "$LOG")
echo "PASS command syntax live ($N assertions; exact restore)"
