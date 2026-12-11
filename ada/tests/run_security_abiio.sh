#!/bin/sh
# Typed ABI I/O wrapper: invalid requests never reach C, valid I/O is preserved,
# file caps fail without unbounded reads, and kqueue counts stay in capacity.
set -u
T=$(cd "$(dirname "$0")" && pwd)
A=$(cd "$T/.." && pwd)
OUT="$T/out"
F=/tmp/omnid-security-abiio.fixture
L=/tmp/omnid-security-abiio-large.fixture
mkdir -p "$OUT" "$A/bin" "$A/obj"
rm -f "$F" "$L"
cd "$A" || exit 1
gnatmake -D "$A/obj" -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/security_abiio_test" security_abiio_test.adb \
  > "$OUT/security-abiio-build.log" 2>&1 || {
    cat "$OUT/security-abiio-build.log"
    exit 1
  }
dd if=/dev/zero of="$L" bs=1048576 count=17 >/dev/null 2>&1 || exit 1
"$A/bin/security_abiio_test" "$F" "$L" > "$OUT/security-abiio.out" 2>&1
RC=$?
cat "$OUT/security-abiio.out"
rm -f "$F" "$L"
if [ "$RC" -eq 0 ] && grep -q '^SECURITY-ABIIO-GREEN$' "$OUT/security-abiio.out" \
  && ! grep -q '^FAIL ' "$OUT/security-abiio.out"; then
    echo 'PASS security abiio'
    exit 0
fi
echo 'FAIL security abiio'
exit 1
