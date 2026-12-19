#!/bin/sh
# Native OpenBSD parser/model coverage; no candidate is ever committed.
# Run as root on the dedicated target after installing the audited build.
set -eu
T=$(cd "$(dirname "$0")" && pwd)
A=$(cd "$T/.." && pwd)
OUT="$T/out"
mkdir -p "$OUT"
LOG="$OUT/native-syntax.log"

# Refuse before arming cleanup: the cleanup itself loads a candidate.
if ! STATUS=$(/usr/local/bin/omnid status) \
  || ! printf '%s\n' "$STATUS" | grep -qx 'candidate differs: false' \
  || ! printf '%s\n' "$STATUS" | grep -qx 'live == committed: true' \
  || [ -e /var/omnid/pending.json ]; then
  echo "FAIL native syntax: baseline not clean; no candidate was loaded"
  exit 1
fi

# Refuse collisions before installing the cleanup trap.
for name in syntax-wlan syntax-bgp-key syntax-bgp-password \
            syntax-iked-psk syntax-iked-psk-max \
            syntax-wg-private syntax-wg-psk; do
  if [ -e "/var/omnid/secrets/$name" ] || [ -L "/var/omnid/secrets/$name" ]; then
    echo "FAIL native syntax: pre-existing secret $name"
    exit 1
  fi
done

SNAP=$(mktemp /var/omnid/tmp/native-syntax-committed.XXXXXX)
cp /var/omnid/committed.conf "$SNAP"
chmod 0600 "$SNAP"
BASE=$(sha256 "$SNAP" | awk '{print $NF}')
cleanup() {
  /usr/local/bin/omnid load "$SNAP" >/dev/null 2>&1 || true
  for name in syntax-wlan syntax-bgp-key syntax-bgp-password \
              syntax-iked-psk syntax-iked-psk-max \
              syntax-wg-private syntax-wg-psk; do
    /usr/local/bin/omnid secret rm "$name" >/dev/null 2>&1 || true
  done
  rm -f "$SNAP"
}
trap cleanup EXIT HUP INT TERM

# Prove that the installed daemon and CLI are the audited source build.
sh "$A/build_release_r1.sh" > "$OUT/native-syntax-build.log" 2>&1 || {
  echo "FAIL native syntax: production build failed"
  cat "$OUT/native-syntax-build.log"
  exit 1
}
for pair in "omnidd-ada:/usr/local/sbin/omnidd" \
            "omnid-ada:/usr/local/bin/omnid"; do
  built=${pair%%:*}
  installed=${pair#*:}
  B=$(sha256 "$A/bin/$built" | awk '{print $NF}')
  I=$(sha256 "$installed" | awk '{print $NF}')
  if [ "$B" != "$I" ]; then
    echo "FAIL native syntax: $installed is stale; run ./install.sh first"
    exit 1
  fi
done

if ! python3 "$T/native_syntax_matrix.py" > "$LOG" 2>&1; then
  echo "FAIL native syntax matrix — see $LOG"
  cat "$LOG"
  exit 1
fi
if ! grep -q '^cleanup: clean$' "$LOG"; then
  echo "FAIL native syntax: missing clean restoration marker"
  cat "$LOG"
  exit 1
fi
/usr/local/bin/omnid load "$SNAP" >/dev/null
/usr/local/bin/omnid audit --quiet >/dev/null
FINAL=$(sha256 /var/omnid/committed.conf | awk '{print $NF}')
[ "$FINAL" = "$BASE" ] || {
  echo "FAIL native syntax: committed hash changed"
  exit 1
}
SUMMARY=$(grep '^native syntax:' "$LOG")
FIELDS=$(grep '^coverage:' "$LOG")
echo "PASS native syntax [$FIELDS; $SUMMARY]"
