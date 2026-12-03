#!/bin/sh
# run_model.sh — differential test of the Omnid.Model port
# (Image_Ipv4 / Image_Prefix / Normalize_Ipv4 / Normalize_Prefix)
# against the verbatim model.rs parsers + the std-canonical
# dotted-quad rendering.
#
# Agreement cases must match byte-for-byte.  L1 divergences (v2.0
# strict grammar rejects what v1.x accepted) are asserted against
# the REJECT expectation and must DIFFER from the oracle.
# Fixed-point cases pin the round trip: normalize (image (V))
# == image (V), and image (V) == the std rendering.
set -e
cd "$(dirname "$0")/.."

mkdir -p tests/out
rustc -O tests/model_ref.rs -o tests/out/model_ref 2>/dev/null
alr -n build >/dev/null

PASS=0; FAIL=0
check_mode() {  # mode then the args — must MATCH the oracle
    mode=$1; shift
    a=$(./bin/omnid_core "$mode" "$@")
    b=$(./tests/out/model_ref "$mode" "$@")
    if [ "$a" = "$b" ]; then
        PASS=$((PASS+1))
    else
        FAIL=$((FAIL+1)); echo "  FAIL: $mode $*  ada='$a' rust='$b'"
    fi
}
check_diverge() {  # mode expected args... — L1 divergence
    mode=$1; expected=$2; shift 2
    a=$(./bin/omnid_core "$mode" "$@")
    b=$(./tests/out/model_ref "$mode" "$@")
    if [ "$a" = "$expected" ] && [ "$a" != "$b" ]; then
        PASS=$((PASS+1))
    else
        FAIL=$((FAIL+1)); echo "  FAIL(diverge): $mode $* ada='$a' rust='$b' expected='$expected'"
    fi
}
check_fixed() {  # imgpfx <u32> <plen> — output must ALSO be a
    # fixed point: normalizing it again is the identity
    u32=$1; plen=$2
    a=$(./bin/omnid_core imgpfx "$u32" "$plen")
    b=$(./tests/out/model_ref imgpfx "$u32" "$plen")
    key=${a#OK }
    n=$(./bin/omnid_core normpfx "$key")
    if [ "$a" = "$b" ] && [ "$n" = "$a" ]; then
        PASS=$((PASS+1))
    else
        FAIL=$((FAIL+1)); echo "  FAIL(fixed): $u32/$plen ada='$a' rust='$b' renorm='$n'"
    fi
}

# --- imgip: canonical rendering over edge + random values ---
for v in 0 1 255 256 65535 65536 16777215 16777216 4294967295 \
         16909060 2886729733 1094795585 1844194137 2130706433; do
    check_mode imgip $v
done
i=0
while [ $i -lt 40 ]; do
    v=$(python3 -c 'import random,sys; print(random.getrandbits(32))')
    check_mode imgip $v
    i=$((i + 1))
done

# --- normip: the strict-grammar corpus ---
for s in 1.2.3.4 0.0.0.0 255.255.255.255 256.0.0.0 01.2.3.4 0.0.0.00 \
         1..2.3 1.2.3 1.2.3.4.5 .1.2.3 ... 1.2.3.4. \
         " 1.2.3.4" "1.2.3.4 " 1.2.3.a 300.300.300.300 4294967295.0.0.0 \
         999999999999999.0.0.0 1.2.3.-4 -1.2.3.4 00.0.0.0 \
         1.2.3.04 +.2.3.4 ++1.2.3.4 "1.2.3.4x" 9.99.109.254; do
    check_mode normip "$s"
done
#  L1: v1.x Rust ACCEPTED these; v2.0 REJECTS them
check_diverge normip REJECT +1.2.3.4
check_diverge normip REJECT +05.2.3.4
check_diverge normip REJECT 1.2.3.+4

# --- imgpfx + fixed-point over edge + random values ---
for v in 0 1 255 4294967295 16909060 2886729733 1094795585; do
    for p in 0 1 8 24 31 32; do
        check_fixed $v $p
    done
done
i=0
while [ $i -lt 25 ]; do
    v=$(python3 -c 'import random; print(random.getrandbits(32))')
    p=$(python3 -c 'import random; print(random.randint(0,32))')
    check_fixed $v $p
    i=$((i + 1))
done

# --- normpfx: the split/plen grammar corpus ---
for s in 10.0.0.0/8 10.0.0.0/0 10.0.0.0/32 10.0.0.0/33 10.0.0.0/ \
         /8 10.0.0.0/300 10.0.0.0/24/5 10.0.0.0/-1 10.0.0.0/+ \
         10.0.0.0/+300 192.168.1.0/24 01.2.3.4/8; do
    check_mode normpfx "$s"
done
#  L1: v1.x accepted '+plen', '/024' (and "+1.2.3.4/8"); v2.0 rejects
check_diverge normpfx REJECT 10.0.0.0/+24
check_diverge normpfx REJECT 10.0.0.0/024
check_diverge normpfx REJECT 10.0.0.0/00
check_diverge normpfx REJECT +1.2.3.4/8

# --- normpfx over random VALID keys (agreement + implicit
#     fixed-point through the oracle rendering) ---
i=0
while [ $i -lt 25 ]; do
    a=$(python3 -c 'import random; print("{}.{}.{}.{}".format(*[random.randint(0,255) for _ in range(4)]))')
    p=$(python3 -c 'import random; print(random.randint(0,32))')
    check_mode normpfx "$a/$p"
    i=$((i + 1))
done

# --- MAC leaf type: the typed value's image (imgmac, bytes->text),
#     the normalized key (normmac) and the verbatim Rust valid_mac
#     must agree byte-for-byte; normalization is a fixed point.
rustc -O tests/valid_ref.rs -o tests/out/valid_ref 2>/dev/null
check_mac() {
    s=$1
    a=$(./bin/omnid_core imgmac "$s")
    b=$(./tests/out/valid_ref vmac "$s")
    c=$(./bin/omnid_core normmac "$s")
    fp=OK
    case "$a" in
        "OK "*)
            r=$(./bin/omnid_core normmac "${a#OK }")
            [ "$r" = "$a" ] || fp=BAD;;
    esac
    if [ "$a" = "$b" ] && [ "$c" = "$b" ] && [ "$fp" = "OK" ]; then
        PASS=$((PASS+1))
    else
        FAIL=$((FAIL+1))
        echo "  FAIL(mac): $s img='$a' norm='$c' rust='$b' fp=$fp"
    fi
}
for s in AA:BB:CC:DD:EE:FF 01:02:03:04:05:06 aa:bb:cc:dd:ee:ff \
         Aa:Bb:Cc:Dd:Ee:Ff 01:02:03:04:05 01:02:03:04:05:06:07 \
         1:2:3:4:5:6 011:02:03:04:05:06 01-02-03-04-05-06 \
         01:02:03:04:05:0g " 01:02:03:04:05:06" 01:02:03:04:05:06 \
         ff:ff:ff:ff:ff:ff FF:0F:fF:0f:A9:9a "0:0:0:0:0:0" ""; do
    check_mac "$s"
done
i=0
while [ $i -lt 15 ]; do
    m=$(python3 -c 'import random; print(":".join("{:02x}".format(random.randint(0,255)) for _ in range(6)))')
    check_mac "$m"
    i=$((i + 1))
done

# --- endpoint leaf type: the canonical key (normendp) against the
#     verbatim parse_endpoint.  On the strict accept language the
#     key IS the input text (v1 keeps hostnames verbatim; the
#     strict IPv4/port grammar is already canonical); on reject
#     both reject.  Normalization is a fixed point on accepts.
check_endp() {
    s=$1
    a=$(./bin/omnid_core normendp "$s")
    b=$(./tests/out/valid_ref vendpoint "$s")
    fp=OK
    case "$a" in
        "OK "*)
            r=$(./bin/omnid_core normendp "${a#OK }")
            [ "$r" = "$a" ] || fp=BAD;;
    esac
    if [ "$b" = "REJECT" ]; then
        if [ "$a" = "REJECT" ] && [ "$fp" = "OK" ]; then
            PASS=$((PASS+1))
        else
            FAIL=$((FAIL+1))
            echo "  FAIL(endp): $s ada='$a' rust='$b' fp=$fp"
        fi
    else
        if [ "$a" = "OK $s" ] && [ "$fp" = "OK" ]; then
            PASS=$((PASS+1))
        else
            FAIL=$((FAIL+1))
            echo "  FAIL(endp): $s ada='$a' rust='$b' want='OK $s' fp=$fp"
        fi
    fi
}
for s in 10.0.0.1:51820 edge.lan:53 a:1 1.2.3.4:65535 1.2.3.4:1 \
         1.2.3.4:65536 1.2.3.4:0 1.2.3.4: edge.lan: \
         1.2.3.4:53:54 edge.lan:53:54 no-colon 1.2.3.4:99999 \
         "-x.lan:53" "1.2.3.4: 53" EDGE.LAN:53 edge-1.LAN:443 \
         9.99.109.254:8080 "edge-1.lan:53" "a-b.c-d.e:1"; do
    check_endp "$s"
done
#  L1 divergences (the strict grammar, now through the TYPED path):
#  the oracle ACCEPTS, the proved core REJECTS.
for s in 1.2.3.4:+5 1.2.3.4:05 edge.lan:+53 edge.lan:053 \
         +1.2.3.4:51820; do
    a=$(./bin/omnid_core normendp "$s")
    b=$(./tests/out/valid_ref vendpoint "$s")
    if [ "$a" = "REJECT" ] && [ "$b" != "REJECT" ]; then
        PASS=$((PASS+1))
    else
        FAIL=$((FAIL+1))
        echo "  FAIL(endp diverge): $s ada='$a' rust='$b'"
    fi
done
#  random valid endpoints (agreement + fixed point)
i=0
while [ $i -lt 20 ]; do
    h=$(python3 -c 'import random,string
labels=["".join(random.choices(string.ascii_lowercase+string.digits+"-",k=random.randint(1,8))) for _ in range(random.randint(1,3))]
print(".".join(l.strip("-") or "x" for l in labels))')
    p=$(python3 -c 'import random; print(random.randint(1,65535))')
    check_endp "$h:$p"
    i=$((i + 1))
done

echo "model differential (+L1 divergences + fixed points): $PASS pass, $FAIL fail"
[ "$FAIL" -eq 0 ]
