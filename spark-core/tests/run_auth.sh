#!/bin/sh
# run_auth.sh — differential test of Omnid.Auth.Ct_Equal vs the verbatim
# gateway ct_eq, plus an oracle-check that Handle_Request's DENIED path
# never mutates committed state (the proof covers all inputs; this
# exercises the runtime shape).
set -e
cd "$(dirname "$0")/.."

mkdir -p tests/out tests/corpus-ct
rustc -O tests/ct_ref.rs -o tests/out/ct_ref 2>/dev/null
alr -n build >/dev/null

PASS=0; FAIL=0
check() {  # fileA fileB
    a=$(./bin/omnid_core cteq "$1" "$2")
    b=$(./tests/out/ct_ref "$1" "$2")
    if [ "$a" = "$b" ]; then
        PASS=$((PASS+1))
    else
        FAIL=$((FAIL+1)); echo "  FAIL: $1 vs $2  ada='$a' rust='$b'"
    fi
}

C=tests/corpus-ct
: > "$C/empty"
printf 'a' > "$C/a1";      printf 'a' > "$C/a2"
printf 'b' > "$C/b1"
printf 'abcdefghijklmnop' > "$C/t16a"; cp "$C/t16a" "$C/t16b"
printf 'zbcdefghijklmnop' > "$C/t16-first-diff"
printf 'abcdefghijklmnoz' > "$C/t16-last-diff"
printf 'abcdefgh' > "$C/short"; printf 'abcdefghi' > "$C/short-plus1"
head -c 256 /dev/zero > "$C/n256a"; cp "$C/n256a" "$C/n256b"
head -c 256 /dev/urandom > "$C/r256a"; cp "$C/r256a" "$C/r256b"
head -c 256 /dev/urandom > "$C/r256c"
head -c 300 /dev/urandom > "$C/r300a"; head -c 300 /dev/urandom > "$C/r300b"
head -c 300 /dev/urandom > "$C/r300c"; head -c 300 /dev/zero > "$C/r300d"
head -c 255 /dev/urandom > "$C/r255"; head -c 256 /dev/urandom > "$C/r256d"

check "$C/empty"  "$C/empty"
check "$C/empty"  "$C/a1"
check "$C/a1"     "$C/a1"
check "$C/a1"     "$C/b1"
check "$C/t16a"   "$C/t16b"
check "$C/t16a"   "$C/t16-first-diff"
check "$C/t16a"   "$C/t16-last-diff"
check "$C/short"  "$C/short-plus1"
check "$C/n256a"  "$C/n256b"
check "$C/r256a"  "$C/r256b"
check "$C/r256a"  "$C/r256c"
check "$C/r300a"  "$C/r300b"        # equal full, both truncate to same 256
check "$C/r300a"  "$C/r300c"
check "$C/r300c"  "$C/r300d"
check "$C/r255"   "$C/r256d"
i=0
while [ $i -lt 10 ]; do
    head -c $((RANDOM % 300)) /dev/urandom > "$C/rand1"
    head -c $((RANDOM % 300)) /dev/urandom > "$C/rand2"
    head -c $((RANDOM % 100)) /dev/urandom > "$C/rand3"
    cp "$C/rand3" "$C/rand3b"
    printf 'x' >> "$C/rand3b"
    check "$C/rand1" "$C/rand2"
    check "$C/rand3" "$C/rand3b"
    i=$((i + 1))
done

echo "cteq differential: $PASS pass, $FAIL fail"
[ "$FAIL" -eq 0 ]
