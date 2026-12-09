#!/bin/sh
# Privileged no-follow/capped reads and root-island staging fixtures.
set -eu
T=$(cd "$(dirname "$0")" && pwd)
A=$(cd "$T/.." && pwd)
OUT="$T/out"
FIX=/tmp/omnid-security-privfile
mkdir -p "$OUT" "$A/bin" "$A/obj"
cd "$A"
gnatmake -D "$A/obj" -I"$A/src" -I"$A/../spark-core/src" \
  -o "$A/bin/security_privfile_test" security_privfile_test.adb \
  > "$OUT/security-privfile-build.log" 2>&1 || {
    cat "$OUT/security-privfile-build.log"; exit 1;
  }
rm -rf "$FIX"
mkdir -p "$FIX/src" "$FIX/stage"
printf 'good-content\n' > "$FIX/src/good"
mkdir -p "$FIX/outside"
printf 'outside-content\n' > "$FIX/outside/good"
ln -s "$FIX/outside" "$FIX/src/linkdir"
printf 'other-content\n' > "$FIX/src/other"
cp "$FIX/src/good" "$FIX/src/secret-good"
cp "$FIX/src/good" "$FIX/src/secret-mode"
cp "$FIX/src/good" "$FIX/src/secret-child"
chmod 0600 "$FIX/src/good" "$FIX/src/secret-good" "$FIX/src/secret-child"
chmod 0644 "$FIX/src/secret-mode"
chown _omnid:_omnid "$FIX/src/secret-child"
dd if=/dev/zero of="$FIX/src/overcap" bs=128 count=1 2>/dev/null
mkfifo "$FIX/src/fifo"
ln -s "$FIX/src/good" "$FIX/src/symlink"
ln "$FIX/src/other" "$FIX/src/hardlink"
chmod 0700 "$FIX/stage"
"$A/bin/security_privfile_test" "$FIX/src" "$FIX/stage"
