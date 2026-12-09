#!/bin/sh
# Pending durability and oversized-config identity regressions.
set -u
T=$(cd "$(dirname "$0")" && pwd)
A=$(cd "$T/.." && pwd)
OUT="$T/out"
FIX=/tmp/omnid-security-state
mkdir -p "$OUT" "$A/bin" "$A/obj" "$FIX"
cd "$A" || exit 1
gnatmake -D "$A/obj" -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/security_state_test" security_state_test.adb \
  > "$OUT/security-state-build.log" 2>&1 || {
    cat "$OUT/security-state-build.log"; exit 1;
  }
cp "$A/bin/security_state_test" "$FIX/security_state_test"
chmod 0711 "$FIX"
chmod 0755 "$FIX/security_state_test"
overall=0
P="$FIX/pending"
rm -rf "$P"
mkdir -p "$P/var/omnid"
"$FIX/security_state_test" pending-setup "$P" || overall=1
chown _omnid:_omnid "$P/var/omnid/pending.json"
chmod 0600 "$P/var/omnid/pending.json"
chmod 0555 "$P/var/omnid"
python3 "$T/security_drop_omnid.py" "$FIX/security_state_test" pending-denied "$P" || overall=1
chown _omnid:_omnid "$P/var/omnid"
chmod 0700 "$P/var/omnid"
python3 "$T/security_drop_omnid.py" "$FIX/security_state_test" pending-control "$P" || overall=1
H="$FIX/hash"
rm -rf "$H"
mkdir -p "$H/var/omnid"
"$FIX/security_state_test" hash-load "$H" || overall=1
printf 'security-state OVERALL=%s\n' "$overall"
exit "$overall"
