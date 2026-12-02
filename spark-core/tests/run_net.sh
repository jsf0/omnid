#!/bin/sh
# run_net.sh — differential test of Omnid.Net (parse_ipv4,
# parse_addr_prefix, ip_in_prefix) vs the verbatim model.rs originals.
# The corpus pins the fidelity edges: '+' signs accepted by Rust
# integer parse, "+05" passing the zero check, "/024" accepted,
# "/300" rejected at the u8 parse, split_once semantics.
set -e
cd "$(dirname "$0")/.."

mkdir -p tests/out
rustc -O tests/net_ref.rs -o tests/out/net_ref 2>/dev/null
alr -n build >/dev/null

PASS=0; FAIL=0
check_mode() {  # mode then the args
    mode=$1; shift
    a=$(./bin/omnid_core "$mode" "$@")
    b=$(./tests/out/net_ref "$mode" "$@")
    if [ "$a" = "$b" ]; then
        PASS=$((PASS+1))
    else
        FAIL=$((FAIL+1)); echo "  FAIL: $mode $*  ada='$a' rust='$b'"
    fi
}

# --- ipv4: accept/reject language ---
for s in 1.2.3.4 0.0.0.0 255.255.255.255 256.0.0.0 01.2.3.4 0.0.0.00 \
         +1.2.3.4 +05.2.3.4 1..2.3 1.2.3 1.2.3.4.5 .1.2.3 ... 1.2.3.4. \
         " 1.2.3.4" "1.2.3.4 " 1.2.3.a 300.300.300.300 4294967295.0.0.0 \
         999999999999999.0.0.0 1.2.3.-4 1.2.3.+4 -1.2.3.4 00.0.0.0 \
         1.2.3.04 +.2.3.4 ++1.2.3.4 "1.2.3.4x"; do
    check_mode ipv4 "$s"
done

# --- addrpfx: split/plen semantics ---
for s in 10.0.0.0/8 10.0.0.0/0 10.0.0.0/32 10.0.0.0/33 10.0.0.0/ \
         /8 10.0.0.0/+24 10.0.0.0/024 10.0.0.0/300 10.0.0.0/24/5 \
         10.0.0.0/+300 10.0.0.0/-1 10.0.0.0/+ 10.0.0.0/00 \
         192.168.1.0/24 01.2.3.4/8 +1.2.3.4/8; do
    check_mode addrpfx "$s"
done

# --- inpfx: the kernel-verified mask match ---
check_mode inpfx 10.0.0.1 10.0.0.0 8
check_mode inpfx 10.1.0.1 10.0.0.0 8
check_mode inpfx 10.0.0.1 10.0.0.1 32
check_mode inpfx 10.0.0.1 10.0.0.0 0
check_mode inpfx 255.255.255.255 0.0.0.0 0
check_mode inpfx 0.0.0.1 0.0.0.0 31
check_mode inpfx 0.0.0.1 0.0.0.0 32
check_mode inpfx 1.2.3.4 1.2.3.4 24
check_mode inpfx 1.2.4.4 1.2.3.4 24
check_mode inpfx 1.2.3.254 1.2.3.255 31
i=0
while [ $i -lt 15 ]; do
    a="$((RANDOM%256)).$((RANDOM%256)).$((RANDOM%256)).$((RANDOM%256))"
    n="$((RANDOM%256)).$((RANDOM%256)).$((RANDOM%256)).$((RANDOM%256))"
    p=$((RANDOM % 33))
    check_mode inpfx "$a" "$n" "$p"
    i=$((i + 1))
done
# BADARGS paths through both parsers
check_mode inpfx 1.2.3 10.0.0.0 8
check_mode inpfx 10.0.0.0 300.1.1.1 8
check_mode inpfx 10.0.0.0 10.0.0.0 33

echo "net differential: $PASS pass, $FAIL fail"
[ "$FAIL" -eq 0 ]
