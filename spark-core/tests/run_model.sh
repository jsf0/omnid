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
. tests/golden_env.sh

mkdir -p tests/out
alr -n build >/dev/null

PASS=0; FAIL=0
check_mode() {  # mode then the args — must MATCH the oracle
    mode=$1; shift
    a=$(./bin/omnid_core "$mode" "$@")
    b=$(python3 ../tools/golden_oracle.py model_ref "$mode" "$@")
    if [ "$a" = "$b" ]; then
        PASS=$((PASS+1))
    else
        FAIL=$((FAIL+1)); echo "  FAIL: $mode $*  ada='$a' rust='$b'"
    fi
}
check_diverge() {  # mode expected args... — L1 divergence
    mode=$1; expected=$2; shift 2
    a=$(./bin/omnid_core "$mode" "$@")
    b=$(python3 ../tools/golden_oracle.py model_ref "$mode" "$@")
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
    b=$(python3 ../tools/golden_oracle.py model_ref imgpfx "$u32" "$plen")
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
check_mac() {
    s=$1
    a=$(./bin/omnid_core imgmac "$s")
    b=$(python3 ../tools/golden_oracle.py valid_ref vmac "$s")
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
    b=$(python3 ../tools/golden_oracle.py valid_ref vendpoint "$s")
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
    b=$(python3 ../tools/golden_oracle.py valid_ref vendpoint "$s")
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

# ---------------------------------------------------------------
# The WireGuard peer composite slice (per-peer TOML semantics):
# Omnid.Model Peer_Ok / Valid_Wg_Key / Valid_Peer_Desc vs the
# verbatim peer_ref oracle.  "-" marks an absent optional field.
check_peer() {  # key aips ep psk pskfile ka desc — must MATCH
    a=$(./bin/omnid_core wgpeer "$@")
    b=$(python3 ../tools/golden_oracle.py peer_ref wgpeer "$@")
    if [ "$a" = "$b" ]; then
        PASS=$((PASS+1))
    else
        FAIL=$((FAIL+1)); echo "  FAIL(peer): $* ada='$a' rust='$b'"
    fi
}
check_peer_diverge() {  # expected key aips ... — bound/L1 divergence
    expected=$1; shift
    a=$(./bin/omnid_core wgpeer "$@")
    b=$(python3 ../tools/golden_oracle.py peer_ref wgpeer "$@")
    if [ "$a" = "$expected" ] && [ "$a" != "$b" ]; then
        PASS=$((PASS+1))
    else
        FAIL=$((FAIL+1)); echo "  FAIL(peer diverge): $* ada='$a' rust='$b' expected='$expected'"
    fi
}

GKEY=$(python3 -c 'import base64; print(base64.b64encode(bytes(range(32))).decode())')
GKEY2=$(python3 -c 'import base64; print(base64.b64encode(bytes(range(32,64))).decode())')

# the accept form, then one reject per field class
check_peer "$GKEY" 10.0.0.0/24 - - - - -
check_peer "$GKEY" 10.0.0.0/24,192.168.1.0/24 edge.lan:53 - - 25 "backup link"
check_peer "$GKEY" 0.0.0.0/0 - "$GKEY2" - - "all traffic"
check_peer "$GKEY" 10.0.0.7/32 - - /var/omnid/secrets/site-a - -
# key form
check_peer BADKEY - - - - - -
check_peer 43chars-not-a-real-key-at-all-aaaaaaaaaaaaa= - - - - - -
check_peer "$GKEY=" - - - - - -            # 45 chars
check_peer "$(printf 'A%.0s' $(seq 43))" - - - - - -   # no '='
check_peer "$(printf 'A%.0s' $(seq 42))==" - - - - - - # two pads
# aips
check_peer "$GKEY" - - - - - -             # at least one required
check_peer "$GKEY" 10.0.0.0/33 - - - - -  # plen over 32
check_peer "$GKEY" 10.0.0.0 - - - - -     # missing plen
check_peer "$GKEY" 10.0.0.0/24, - - - - - # trailing empty entry
# endpoint
check_peer "$GKEY" 10.0.0.0/24 1.2.3.4 - - - -     # no port
check_peer "$GKEY" 10.0.0.0/24 1.2.3.4:0 - - - -
check_peer "$GKEY" 10.0.0.0/24 1.2.3.4:99999 - - - -
# psk
check_peer "$GKEY" 10.0.0.0/24 - not-base64-psk-here-ok - - -
check_peer "$GKEY" 10.0.0.0/24 - "$GKEY2" /var/omnid/secrets/x - -  # both set
check_peer "$GKEY" 10.0.0.0/24 - - /var/omnid/secrets/../etc - -   # dot-dot
# keepalive
check_peer "$GKEY" 10.0.0.0/24 - - - 0 -
check_peer "$GKEY" 10.0.0.0/24 - - - 3601 -
check_peer "$GKEY" 10.0.0.0/24 - - - 3600 -  # boundary: exactly 3600 OK
check_peer "$GKEY" 10.0.0.0/24 - - - 1 -    # boundary: exactly 1 OK
# description
check_peer "$GKEY" 10.0.0.0/24 - - - - ""
check_peer "$GKEY" 10.0.0.0/24 - - - - "-leading dash"
check_peer "$GKEY" 10.0.0.0/24 - - - - "tab	inside"
check_peer "$GKEY" 10.0.0.0/24 - - - - "$(python3 -c "print('x'*129)")"
check_peer "$GKEY" 10.0.0.0/24 - - - - "$(python3 -c "print('x'*128)")"  # boundary OK

# the BOUND divergence: 33 valid aips — the unbounded Rust Vec
# accepts, the typed model's Max_Peer_Aps = 32 rejects
APS33=$(python3 -c "print(','.join('10.%d.0.0/24' % (i%256) for i in range(33)))")
check_peer_diverge REJECT "$GKEY" "$APS33" - - - - -
# the L1 divergence: the '+plen' aip form (u8::from_str accepts it)
check_peer_diverge REJECT "$GKEY" 10.0.0.0/+24 - - - - -

# randomized agreement: valid keys, mixed valid aip sets
i=0
while [ $i -lt 25 ]; do
    k=$(python3 -c 'import base64,random; print(base64.b64encode(random.randbytes(32)).decode())')
    n=$(python3 -c 'import random; print(random.randint(1,4))')
    aps=$(python3 -c "import random; print(','.join('10.%d.%d.0/24' % (random.randint(0,255), random.randint(0,255)) for _ in range($n)))")
    ep=$(python3 -c 'import random; print("%d.%d.%d.%d:%d" % (random.randint(1,255),random.randint(0,255),random.randint(0,255),random.randint(0,255),random.randint(1,65535)) if random.random()<0.5 else "-")')
    ka=$(python3 -c 'import random; print(random.choice(["-","-","1","25","1800","3600"]))')
    check_peer "$k" "$aps" "$ep" - - "$ka" -
    i=$((i+1))
done


# ---------------------------------------------------------------
# The WireGuard SECTION composite (TOML-semantics slice):
# Omnid.Model Wg_Section_Ok / No_Dup_Peer_Keys vs the verbatim
# peer_ref wgsect oracle (with the real X25519 derivation).
# Protocol: wgsect <name> <ifaces|-> <priv|-> <privfile|-> <lp|->
#           <ownpub|-> <peerkeys|->; "-" marks absence.
check_sect() {  # name ifaces priv privfile lp ownpub keys — MATCH
    a=$(./bin/omnid_core wgsect "$@")
    b=$(python3 ../tools/golden_oracle.py peer_ref wgsect "$@")
    if [ "$a" = "$b" ]; then
        PASS=$((PASS+1))
    else
        FAIL=$((FAIL+1)); echo "  FAIL(sect): $* ada='$a' rust='$b'"
    fi
}
check_sect_diverge() {  # expected then the args — bound divergence
    expected=$1; shift
    a=$(./bin/omnid_core wgsect "$@")
    b=$(python3 ../tools/golden_oracle.py peer_ref wgsect "$@")
    if [ "$a" = "$expected" ] && [ "$a" != "$b" ]; then
        PASS=$((PASS+1))
    else
        FAIL=$((FAIL+1)); echo "  FAIL(sect diverge): $* ada='$a' rust='$b' expected='$expected'"
    fi
}

SKEY1=$(python3 -c 'import base64; print(base64.b64encode(bytes([1]*32)).decode())')
SKEY2=$(python3 -c 'import base64; print(base64.b64encode(bytes([2]*32)).decode())')
SKEY3=$(python3 -c 'import base64; print(base64.b64encode(bytes([3]*32)).decode())')
SPRIV=dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=   # RFC 7748 vector
SPUB=$(python3 ../tools/golden_oracle.py peer_ref derive "$SPRIV")

# the accept form, then one reject per section class
check_sect wg0 wg0,wg1 - /var/omnid/secrets/k 51820 - "$SKEY1,$SKEY2"
check_sect wg0 wg0 "$SPRIV" - - "$SPUB" "$SKEY1,$SKEY2"
check_sect wg13 wg0,wg13 - - - - -
check_sect wg0 wg0 - - 1 - "$SKEY1"
check_sect wg0 wg0 - - 65535 - "$SKEY1"
# section name grammar
check_sect lan0 lan0 - /var/omnid/secrets/k 51820 - "$SKEY1"
check_sect wg wg - /var/omnid/secrets/k 51820 - "$SKEY1"
check_sect wg1234567890123 wg1234567890123 - /var/omnid/secrets/k 51820 - "$SKEY1"  # 13 digits OK
check_sect wg12345678901234 wg12345678901234 - /var/omnid/secrets/k 51820 - "$SKEY1" # 14 digits
# matching interfaces section
check_sect wg9 wg0,wg1 - /var/omnid/secrets/k 51820 - "$SKEY1"
# private key / file forms
check_sect wg0 wg0 not-a-valid-key - 51820 - "$SKEY1"
check_sect wg0 wg0 - /var/omnid/secrets/../x 51820 - "$SKEY1"
check_sect wg0 wg0 "$SPRIV" /var/omnid/secrets/k 51820 - "$SKEY1"    # both set
check_sect wg0 wg0 - - 51820 - "$SKEY1"                              # neither
# listen port
check_sect wg0 wg0 - /var/omnid/secrets/k 0 - "$SKEY1"
check_sect wg0 wg0 - /var/omnid/secrets/k 65536 - "$SKEY1"
# self-peer (the real derived public key)
check_sect wg0 wg0 "$SPRIV" - - "$SPUB" "$SKEY1,$SPUB,$SKEY2"
# peer key form + duplicates
check_sect wg0 wg0 - /var/omnid/secrets/k 51820 - "shortkey"
check_sect wg0 wg0 - /var/omnid/secrets/k 51820 - "$SKEY1,$SKEY1"
check_sect wg0 wg0 - /var/omnid/secrets/k 51820 - "$SKEY1,$SKEY2,$SKEY1"

# the BOUND divergence: 129 valid peer keys — the unbounded Rust
# Vec accepts, the typed model's Max_Section_Peers = 128 rejects
K129=$(python3 -c "import base64; print(','.join(base64.b64encode(bytes([i%256]*32)).decode() for i in range(129)))")
check_sect_diverge REJECT wg0 wg0 - /var/omnid/secrets/k 51820 - "$K129"
# and exactly 128 stays an accept on both sides
K128=$(python3 -c "import base64; print(','.join(base64.b64encode(bytes([i%256]*32)).decode() for i in range(128)))")
check_sect wg0 wg0 - /var/omnid/secrets/k 51820 - "$K128"

# randomized section agreement
i=0
while [ $i -lt 20 ]; do
    n=$(python3 -c 'import random; print(random.choice([0,1,2,3]))')
    name=$(python3 -c 'import random; print("wg%d" % random.randint(0,40))')
    ifaces=$(python3 -c "import random; names=['$name']+[('wg%d'%random.randint(0,40)) for _ in range(random.randint(0,3))]; random.shuffle(names); print(','.join(names)) if names else print('-')")
    if python3 -c 'import random; exit(0 if random.random()<0.5 else 1)'; then
        priv="-"; pf="/var/omnid/secrets/k$((i%9))"; pub="-"
    else
        priv=$(python3 -c 'import base64,random; print(base64.b64encode(random.randbytes(32)).decode())')
        pf="-"; pub=$(python3 ../tools/golden_oracle.py peer_ref derive "$priv")
    fi
    lp=$(python3 -c 'import random; print(random.choice(["-","-","1","12345","65535"]))')
    keys=$(python3 -c "import base64,random
ks=[base64.b64encode(bytes([random.randint(0,255)]*32)).decode() for _ in range($n)]
if '$pub' != '-' and random.random()<0.3: ks.append('$pub')
if $n>1 and random.random()<0.3: ks.append(ks[0])
print(','.join(ks) if ks else '-')")
    check_sect "$name" "$ifaces" "$priv" "$pf" "$lp" "$pub" "$keys"
    i=$((i+1))
done


# ---------------------------------------------------------------
# The DHCP host-reservation composite (TOML-semantics slice):
# Omnid.Model Host_Ok / No_Dup_Host_Macs / No_Dup_Host_Addrs vs
# the verbatim host_ref oracle.  Protocol: dhcphosts <subnets|->
# <hosts|->; hosts are name|mac|addr triples, comma-separated.
check_hosts() {  # subnets hosts — MATCH
    a=$(./bin/omnid_core dhcphosts "$@")
    b=$(python3 ../tools/golden_oracle.py host_ref dhcphosts "$@")
    if [ "$a" = "$b" ]; then
        PASS=$((PASS+1))
    else
        FAIL=$((FAIL+1)); echo "  FAIL(hosts): $* ada='$a' rust='$b'"
    fi
}
check_hosts_diverge() {  # expected then the args — bound divergence
    expected=$1; shift
    a=$(./bin/omnid_core dhcphosts "$@")
    b=$(python3 ../tools/golden_oracle.py host_ref dhcphosts "$@")
    if [ "$a" = "$expected" ] && [ "$a" != "$b" ]; then
        PASS=$((PASS+1))
    else
        FAIL=$((FAIL+1)); echo "  FAIL(hosts diverge): $* ada='$a' rust='$b' expected='$expected'"
    fi
}

SM1=aa:bb:cc:dd:ee:01
SM2=AA:BB:CC:DD:EE:02
SM3=aa:bb:cc:dd:ee:0F

# accepts, then one reject per class
check_hosts 10.10.0.0/24 "printer|$SM1|10.10.0.5,nas|$SM2|10.10.0.6"
check_hosts 10.10.0.0/24,192.168.1.0/24 "printer|$SM1|192.168.1.50,laptop|$SM3|10.10.0.99"
check_hosts 10.10.0.0/24 "-dash-name|$SM1|10.10.0.5"
check_hosts 10.10.0.0/24 "a.b_c-1|$SM1|10.10.0.5"
check_hosts 10.10.0.0/0 "any|$SM1|203.0.113.9"          # /0 catches everything
check_hosts 10.10.0.0/24 "printer|$SM1|10.10.0.255"      # last address inside
# name grammar
check_hosts 10.10.0.0/24 " nas|$SM1|10.10.0.5"           # space
check_hosts 10.10.0.0/24 "$(python3 -c "print('x'*65)")|$SM1|10.10.0.5"  # 65 bytes
check_hosts 10.10.0.0/24 "na me|$SM1|10.10.0.5"
check_hosts 10.10.0.0/24 "name!|$SM1|10.10.0.5"
# mac
check_hosts 10.10.0.0/24 "printer|zz:bb:cc:dd:ee:01|10.10.0.5"
check_hosts 10.10.0.0/24 "printer|aa:bb:cc:dd:ee|10.10.0.5"
check_hosts 10.10.0.0/24 "printer|aabbccddeeff|10.10.0.5"
# duplicate MAC (mixed-case spelling of the SAME value)
check_hosts 10.10.0.0/24 "printer|$SM1|10.10.0.5,p2|AA:BB:CC:DD:EE:01|10.10.0.9"
# duplicate address
check_hosts 10.10.0.0/24 "printer|$SM1|10.10.0.5,p2|$SM2|10.10.0.5"
# outside every subnet / bad address / triple form
check_hosts 192.168.1.0/24 "printer|$SM1|10.10.0.5"
check_hosts 10.10.0.0/24 "printer|$SM1|10.10.0.999"
check_hosts 10.10.0.0/24 "printer|$SM1"
check_hosts 10.10.0.0/24 "printer|$SM1|10.10.0.5|extra"
# subnet form
check_hosts 10.10.0.0/33 "printer|$SM1|10.10.0.5"
check_hosts - "printer|$SM1|10.10.0.5"
check_hosts 10.10.0.0 "printer|$SM1|10.10.0.5"

# the BOUND divergences: 129 reservations (Max_Hosts = 128) and
# 17 subnets (Max_Subnets = 16) — the unbounded Rust accepts both,
# the typed model rejects
H129=$(python3 -c "print(','.join('h%d|aa:bb:cc:dd:ee:%02x|10.10.0.%d' % (i,i%256,i+1) for i in range(129)))")
check_hosts_diverge REJECT 10.10.0.0/24 "$H129"
S17=$(python3 -c "print(','.join('10.%d.0.0/24' % i for i in range(17)))")
check_hosts_diverge REJECT "$S17" "printer|$SM1|10.10.0.5"
# and the exact boundaries stay accepts
H128=$(python3 -c "print(','.join('h%d|aa:bb:cc:dd:ee:%02x|10.10.0.%d' % (i,i%256,i+1) for i in range(128)))")
check_hosts 10.10.0.0/24 "$H128"
S16=$(python3 -c "print(','.join('10.%d.0.0/24' % i for i in range(16)))")
check_hosts "$S16" "printer|$SM1|10.0.0.5"

# randomized agreement
i=0
while [ $i -lt 20 ]; do
    nsub=$(python3 -c 'import random; print(random.randint(1,3))')
    nh=$(python3 -c 'import random; print(random.randint(0,4))')
    subs=$(python3 -c "import random; print(','.join('10.%d.0.0/24' % random.randint(0,255) for _ in range($nsub)))")
    hs=$(python3 -c "import random
def mac():
    return ':'.join('%02x' % random.randint(0,255) for _ in range(6))
hs=['h%d|%s|10.%d.0.%d' % (i, mac(), random.randint(0,255), random.randint(1,254)) for i in range($nh)]
if $nh>1 and random.random()<0.3: hs[1] = hs[1].split('|')[0] + '|' + hs[0].split('|')[1].upper() + '|10.99.0.1'
print(','.join(hs) if hs else '-')")
    check_hosts "$subs" "$hs"
    i=$((i+1))
done


# ---------------------------------------------------------------------
# The DHCP subnet composite slice ([dhcpd.subnets]): the record
# semantics vs the verbatim subnet_ref oracle (the Config::check
# block @ 1593-1631).  "-" marks an absent optional; lo/hi are "-"
# when rangecount is not 2.
check_subnet() {  # key sn router rangecount lo hi dnscount [dns...]
    a=$(./bin/omnid_core vsubnet "$@")
    b=$(python3 ../tools/golden_oracle.py subnet_ref vsubnet "$@")
    if [ "$a" = "$b" ]; then
        PASS=$((PASS+1))
    else
        FAIL=$((FAIL+1)); echo "  FAIL(subnet): $* ada='$a' rust='$b'"
    fi
}
check_subnet_diverge() {  # expected key sn ... — L1/bound divergence
    expected=$1; shift
    a=$(./bin/omnid_core vsubnet "$@")
    b=$(python3 ../tools/golden_oracle.py subnet_ref vsubnet "$@")
    if [ "$a" = "$expected" ] && [ "$a" != "$b" ]; then
        PASS=$((PASS+1))
    else
        FAIL=$((FAIL+1)); echo "  FAIL(subnet-diverge): $* ada='$a' rust='$b' expected='$expected'"
    fi
}

# --- the key grammar ---
for k in 10.0.0.0/8 10.0.0.0/24 10.0.0.0/32 10.0.0.0/0 192.168.1.0/24 \
         10.0.0.0/33 10.0.0.0/ 10.0.0.0 noip/8 10.0.0.1/8; do
    check_subnet "$k" - - 0 - - 0
done

# --- shared_network names ---
check_subnet 10.0.0.0/8 floor1 - 0 - - 0
check_subnet 10.0.0.0/8 fl-1 - 0 - - 0
check_subnet 10.0.0.8 "$(python3 -c "print('x'*24)")" - 0 - - 0
check_subnet 10.0.0.0/8 Floor1 - 0 - - 0
check_subnet 10.0.0.0/8 -floor - 0 - - 0
check_subnet 10.0.0.0/8 floor- - 0 - - 0
check_subnet 10.0.0.0/8 fl_1 - 0 - - 0
check_subnet 10.0.0.0/8 "$(python3 -c "print('x'*25)")" - 0 - - 0
check_subnet 10.0.0.0/8 "" - 0 - - 0

# --- router inside / outside / unparseable ---
check_subnet 10.0.0.0/8 - 10.0.0.1 0 - - 0
check_subnet 10.0.0.0/8 - 10.255.255.255 0 - - 0
check_subnet 10.0.0.0/8 - 11.0.0.1 0 - - 0
check_subnet 10.0.0.0/8 - 10.0.0.256 0 - - 0
check_subnet 10.0.0.0/32 - 10.0.0.1 0 - - 0
check_subnet 10.0.0.1/32 - 10.0.0.1 0 - - 0
check_subnet 10.0.0.0/0 - 9.9.9.9 0 - - 0

# --- dns entries ---
check_subnet 10.0.0.0/8 - - 0 - - 1 10.0.0.5
check_subnet 10.0.0.0/8 - - 0 - - 3 10.0.0.5 10.0.0.6 10.1.2.3
check_subnet 10.0.0.0/8 - - 0 - - 1 300.1.1.1
check_subnet 10.0.0.0/8 - - 0 - - 1 10.0.0.05
check_subnet 10.0.0.0/8 - - 0 - - 8 10.0.0.1 10.0.0.2 10.0.0.3 10.0.0.4 10.0.0.5 10.0.0.6 10.0.0.7 10.0.0.8
#  the Max_Sub_Dns = 8 recorded bound: 9 entries is the typed
#  layer's reject, the v1 oracle accepts — DIVERGENCE
check_subnet_diverge REJECT 10.0.0.0/8 - - 0 - - 9 10.0.0.1 10.0.0.2 10.0.0.3 10.0.0.4 10.0.0.5 10.0.0.6 10.0.0.7 10.0.0.8 10.0.0.9

# --- the range pool ---
check_subnet 10.0.0.0/24 - - 2 10.0.0.10 10.0.0.20 0
check_subnet 10.0.0.0/24 - - 2 10.0.0.10 10.0.0.10 0
check_subnet 10.0.0.0/24 - - 2 10.0.0.20 10.0.0.10 0
check_subnet 10.0.0.0/24 - - 2 10.0.0.10 10.1.0.20 0
check_subnet 10.0.0.0/24 - - 2 10.1.0.10 10.0.0.20 0
check_subnet 10.0.0.0/24 - - 2 10.0.0.999 10.0.0.20 0
check_subnet 10.0.0.0/24 - - 1 10.0.0.10 10.0.0.20 0
check_subnet 10.0.0.0/24 - - 3 10.0.0.10 10.0.0.20 0

# --- full records ---
check_subnet 192.168.1.0/24 lan 192.168.1.1 2 192.168.1.100 192.168.1.200 2 192.168.1.1 8.8.8.8
check_subnet 192.168.1.0/24 lan 192.168.1.1 0 - - 0

# --- L1: alias keys the v1.x oracle accepts, v2.0 rejects ---
check_subnet_diverge REJECT +1.2.3.4/8 - - 0 - - 0
check_subnet_diverge REJECT 10.0.0.0/024 - - 0 - - 0
check_subnet_diverge REJECT 10.0.0.0/+24 - - 0 - - 0
check_subnet_diverge REJECT +10.0.0.0/8 - 10.0.0.1 0 - - 0

echo "model differential (+L1 divergences + fixed points): $PASS pass, $FAIL fail"
[ "$FAIL" -eq 0 ]
