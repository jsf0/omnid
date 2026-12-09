#!/bin/ksh
# Isolated installer tree-boundary regression; never invokes install.sh.
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
. "$ROOT/install-tree.sh"
FIX=/tmp/omnid-tree-security
SENT="$FIX/sentinel"
FAIL=0
N=0
pass() { N=$((N + 1)); echo "PASS installer-tree [$N] $1"; }
fail() { N=$((N + 1)); echo "FAIL installer-tree [$N] $1"; FAIL=1; }
[ "$(id -u)" = 0 ] || { echo "must run as root"; exit 1; }
rm -rf "$FIX"
mkdir -m 0700 "$FIX"
printf 'sentinel-content\n' > "$SENT"
chmod 0644 "$SENT"
HASH=$(sha256 "$SENT")
CHECK="$FIX/check"

mkdir -p "$FIX/good/sub"
printf 'preserved-content\n' > "$FIX/good/sub/file"
if rebuild_child_tree "$FIX/good" _omnid:_omnid "$CHECK" \
   && [ "$(cat "$FIX/good/sub/file")" = preserved-content ] \
   && [ -d "$FIX/good.install-backup.$$" ]; then
    pass "valid tree rebuild preserves content and backup"
else
    fail "valid tree rebuild"
fi

mkdir -p "$FIX/hard"
ln "$SENT" "$FIX/hard/external-link"
if rebuild_child_tree "$FIX/hard" _omnid:_omnid "$CHECK"; then
    fail "hardlink was accepted"
elif [ "$(sha256 "$SENT")" = "$HASH" ] && [ "$(stat -f %Su "$SENT")" = root ] \
     && [ -d "$FIX/hard" ]; then
    pass "hardlink rejected before move with sentinel owner/content intact"
else
    fail "hardlink sentinel preservation"
fi

mkdir -p "$FIX/link"
ln -s "$SENT" "$FIX/link/resolv.conf"
if rebuild_child_tree "$FIX/link" _omnid:_omnid "$CHECK" \
   && [ ! -e "$FIX/link/resolv.conf" ] \
   && [ "$(sha256 "$SENT")" = "$HASH" ]; then
    pass "resolv.conf symlink removed without touching target"
else
    fail "resolv.conf symlink preservation"
fi

mkdir -p "$FIX/fifo"
mkfifo "$FIX/fifo/pipe"
if rebuild_child_tree "$FIX/fifo" _omnid:_omnid "$CHECK" \
   && [ ! -e "$FIX/fifo/pipe" ]; then
    pass "FIFO removed without opening it"
else
    fail "FIFO preservation"
fi

ln -s "$SENT" "$FIX/top-link"
if rebuild_child_tree "$FIX/top-link" _omnid:_omnid "$CHECK"; then
    fail "top-level symlink was accepted"
else
    pass "top-level symlink rejected"
fi

rm -rf "$FIX"
exit "$FAIL"
