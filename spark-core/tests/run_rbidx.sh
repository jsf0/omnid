#!/bin/sh
# run_rbidx.sh — differential test of Omnid.History.Rollback_Index vs the
# verbatim fixed Rust bounds logic (txn.rs:457-460) over the full u64
# range, including the v1.0.1 attack values (2^63-1, 2^63, u64::MAX).
set -e
cd "$(dirname "$0")/.."

mkdir -p tests/out
rustc -O tests/rollback_ref.rs -o tests/out/rollback_ref 2>/dev/null
alr -n build >/dev/null

PASS=0; FAIL=0
check() {  # len n
    len=$1; n=$2
    ada_out=$(./bin/omnid_core rbidx "$len" "$n")
    rs_out=$(./tests/out/rollback_ref "$len" "$n")
    if [ "$ada_out" = "$rs_out" ]; then
        PASS=$((PASS+1))
    else
        FAIL=$((FAIL+1))
        echo "  FAIL: len=$len n=$n  ada='$ada_out'  rust='$rs_out'"
    fi
}

MAX=18446744073709551615        # u64::MAX
B63M=9223372036854775807        # 2^63 - 1
B63=9223372036854775808         # 2^63     (the v1.0.1 wrap trigger)

for len in 0 1 2 3 5 1000 134217727; do
    check $len 0
    check $len 1
    check $len 2
    [ "$len" -ge 1 ] && check $len $((len - 1))
    check $len "$len"
    check $len $((len + 1))
    check $len $B63M
    check $len $B63
    check $len $MAX
done
# random pairs
i=0
while [ $i -lt 25 ]; do
    check $((RANDOM * 100 + RANDOM)) $((RANDOM * 1000))
    i=$((i + 1))
done
echo "rbidx differential: $PASS pass, $FAIL fail"
[ "$FAIL" -eq 0 ]
