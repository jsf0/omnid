#!/bin/sh
# MD5 reset failures must fail Apply; successful rotation is the control.
set -eu
T=$(cd "$(dirname "$0")" && pwd)
A=$(cd "$T/.." && pwd)
OUT="$T/out"
mkdir -p "$OUT" "$A/bin" "$A/obj"
cd "$A"
gnatmake -D "$A/obj" -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/w4_bgpd_test" w4_bgpd_test.adb \
  > "$OUT/security-bgpd-build.log" 2>&1 || {
    cat "$OUT/security-bgpd-build.log"; exit 1;
  }
SEC=/var/omnid/secrets
mkdir -p "$SEC"
printf 'deadbeefcafe0102\n' > "$SEC/omnid-bgpd-key"
printf 'deadbeefcafe9911\n' > "$SEC/omnid-bgpd-key2"
printf 'mekmitasdigoat\n' > "$SEC/omnid-bgpd-pass"
printf 'ABCDE\n' > "$SEC/omnid-bgpd-odd"
printf 'deadbeffzz\n' > "$SEC/omnid-bgpd-nonhex"
awk 'BEGIN{s="";for(i=0;i<130;i++)s=s "ab";print s}' > "$SEC/omnid-bgpd-keylong"
printf 'ab"cd\n' > "$SEC/omnid-bgpd-pwbad"
awk 'BEGIN{s="";for(i=0;i<81;i++)s=s "a";print s}' > "$SEC/omnid-bgpd-pwlong"
printf '\n' > "$SEC/omnid-bgpd-keyempty"
rm -f "$SEC/omnid-bgpd-keymiss"
rm -rf /tmp/omnid-security-bgpd
"$A/bin/w4_bgpd_test" /tmp/omnid-security-bgpd > "$OUT/security-bgpd.txt" 2> "$OUT/security-bgpd.err" || true
rm -f "$SEC"/omnid-bgpd-*
python3 "$T/security_bgpd_check.py" "$OUT/security-bgpd.txt" && \
  ksh "$T/run_security_bgpd_retry.sh"
