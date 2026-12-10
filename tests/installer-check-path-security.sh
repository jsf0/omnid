#!/bin/ksh
# End-to-end installer regression for the historical fixed-/tmp check symlink.
# Runs the real installer once on the dedicated r1 lab router.
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=/var/tmp/omnid-install-check-e2e
CHECK1=/tmp/omnid-install-var.check
CHECK2=/tmp/omnid-install-etc.check
TARGET="$WORK/root-only-canary"
PASS=0
FAIL=0
pass() { PASS=$((PASS + 1)); echo "PASS installer-e2e [$PASS] $1"; }
fail() { FAIL=$((FAIL + 1)); echo "FAIL installer-e2e: $1"; }
hash_of() { sha256 "$1" | awk '{print $NF}'; }
cleanup() {
  rm -f -- "$CHECK1" "$CHECK2"
  rm -rf -- "$WORK"
}
trap cleanup EXIT INT HUP TERM
[ "$(id -u)" = 0 ] || { echo "FAIL installer-e2e: must run as root"; exit 1; }
for P in "$CHECK1" "$CHECK2" "$WORK"; do
  [ ! -e "$P" ] && [ ! -L "$P" ] || { echo "FAIL installer-e2e: refusing existing $P"; exit 1; }
done
mkdir -m 0755 "$WORK"
printf 'ROOT-CANARY-MUST-SURVIVE-REAL-INSTALL\n' > "$TARGET"
chmod 0600 "$TARGET"
TARGET_HASH=$(hash_of "$TARGET")
CONFIG_HASH=$(hash_of /var/omnid/committed.conf)
TOKEN_HASH=$(hash_of /var/omnid-control/token)
ANCHOR_HASH=$(hash_of /var/unbound/db/root.key)
perl -e 'my($u,$g)=(getpwnam("_omnid"))[2,3]; $(=$)=$g+0; $<=$>=$u; exec @ARGV;' \
  ln -s "$TARGET" "$CHECK1"
perl -e 'my($u,$g)=(getpwnam("_omnid"))[2,3]; $(=$)=$g+0; $<=$>=$u; exec @ARGV;' \
  ln -s "$TARGET" "$CHECK2"
timeout 300 ksh "$ROOT/install.sh" > "$WORK/install.log" 2>&1
RC=$?
if [ "$RC" -ne 0 ]; then
  echo "FAIL installer-e2e: installer rc=$RC"
  tail -80 "$WORK/install.log"
  exit 1
fi
if [ "$(hash_of "$TARGET")" = "$TARGET_HASH" ] \
   && [ "$(stat -f %Su "$TARGET")" = root ]; then
  pass "real installer ignores both attacker-planted historical check symlinks"
else
  fail "real installer changed the external canary"
fi
if [ "$(hash_of /var/omnid/committed.conf)" = "$CONFIG_HASH" ] \
   && [ "$(hash_of /var/omnid-control/token)" = "$TOKEN_HASH" ] \
   && [ "$(hash_of /var/unbound/db/root.key)" = "$ANCHOR_HASH" ]; then
  pass "committed config, control token, and DNSSEC anchor content are preserved"
else
  fail "configuration/token/anchor hash preservation"
fi
if [ "$(hash_of /usr/local/sbin/omnidd)" = "$(hash_of "$ROOT/ada/bin/omnidd-ada")" ] \
   && [ "$(hash_of /usr/local/bin/omnid)" = "$(hash_of "$ROOT/ada/bin/omnid-ada")" ] \
   && [ "$(hash_of /usr/local/sbin/omnid_control)" = "$(hash_of "$ROOT/ada/bin/omnid-control-ada")" ]; then
  pass "all three installed binaries exactly match the final rebuilt artifacts"
else
  fail "installed binary identity"
fi
if rcctl check omnid >/dev/null 2>&1 \
   && rcctl check omnid_control >/dev/null 2>&1 \
   && omnid audit --quiet >/dev/null 2>&1 \
   && omnid status 2>&1 | grep -q 'live == committed: true' \
   && python3 "$ROOT/ada/tests/control_client.py" \
        /var/omnid-control/sock /var/omnid-control/token 0 status >/dev/null 2>&1; then
  pass "both services, audit, convergence, and authenticated control are healthy"
else
  fail "post-install health"
fi
printf 'installer-e2e PASS=%d FAIL=%d\n' "$PASS" "$FAIL"
exit "$FAIL"
