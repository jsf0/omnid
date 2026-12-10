#!/bin/sh
# F27: failed MD5 resets restore the old artifact and remain retryable.
set -eu
T=$(cd "$(dirname "$0")" && pwd)
A=$(cd "$T/.." && pwd)
OUT="$T/out"
mkdir -p "$OUT" "$A/bin" "$A/obj"
cd "$A"
gnatmake -D "$A/obj" -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/security_bgpd_retry_test" security_bgpd_retry_test.adb \
  > "$OUT/security-bgpd-retry-build.log" 2>&1 || {
    cat "$OUT/security-bgpd-retry-build.log"; exit 1;
  }
SEC=/var/omnid/secrets
ROOT=/tmp/omnid-security-bgpd-retry
cleanup() {
  rm -f "$SEC/omnid-bgpd-retry-a" "$SEC/omnid-bgpd-retry-b"
  rm -rf "$ROOT"
}
trap cleanup EXIT INT HUP TERM
mkdir -p "$SEC"
printf 'deadbeefcafe0102\n' > "$SEC/omnid-bgpd-retry-a"
printf 'deadbeefcafe9911\n' > "$SEC/omnid-bgpd-retry-b"
chmod 0600 "$SEC/omnid-bgpd-retry-a" "$SEC/omnid-bgpd-retry-b"
rm -rf "$ROOT"
"$A/bin/security_bgpd_retry_test" "$ROOT" > "$OUT/security-bgpd-retry.txt" 2> "$OUT/security-bgpd-retry.err"
cat "$OUT/security-bgpd-retry.txt"
FAIL=0
for LINE in \
  seed_ok=true \
  first_error=true \
  first_old_artifact=true \
  first_old_reload=true \
  first_old_reset=true \
  second_error=true \
  second_old_artifact=true \
  second_old_reload=true \
  second_old_reset=true \
  recovery_ok=true \
  recovery_new_artifact=true \
  recovery_new_reload=true \
  recovery_new_reset=true
do
  grep -q "^$LINE$" "$OUT/security-bgpd-retry.txt" || {
    echo "FAIL missing $LINE"; FAIL=1;
  }
done
[ "$FAIL" -eq 0 ] && echo "PASS security [bgpd retry] (failed reset restores and retries)"
exit "$FAIL"
