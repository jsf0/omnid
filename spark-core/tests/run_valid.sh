#!/bin/sh
# run_valid.sh — differential test of the Omnid.Valid port (the
# model.rs validation remainder) vs the verbatim originals.
#
# Agreement cases must match byte-for-byte.  L1 divergences (v2.0
# strict integer grammar vs v1.x u32::from_str) are asserted against
# the REJECT expectation and must DIFFER from the oracle.
set -e
cd "$(dirname "$0")/.."

# BIN: the binary under test — the omnid_core CLI by default; the C-ABI
# chain test (run_cabi.sh) points this at the Rust-through-C-ABI demo
# (tests/rust_cabi_demo) so the SAME corpus drives both front doors.
BIN=${BIN:-./bin/omnid_core}

mkdir -p tests/out
rustc -O tests/valid_ref.rs -o tests/out/valid_ref 2>/dev/null
alr -n build >/dev/null

PASS=0; FAIL=0
check_mode() {  # mode then the arg — must MATCH the oracle
    mode=$1; shift
    a=$("$BIN" "$mode" "$@")
    b=$(./tests/out/valid_ref "$mode" "$@")
    if [ "$a" = "$b" ]; then
        PASS=$((PASS+1))
    else
        FAIL=$((FAIL+1)); echo "  FAIL: $mode $*  ada='$a' rust='$b'"
    fi
}
check_diverge() {  # mode expected arg — L1 divergence
    mode=$1; expected=$2; shift 2
    a=$("$BIN" "$mode" "$@")
    b=$(./tests/out/valid_ref "$mode" "$@")
    if [ "$a" = "$expected" ] && [ "$a" != "$b" ]; then
        PASS=$((PASS+1))
    else
        FAIL=$((FAIL+1)); echo "  FAIL(diverge): $mode $* ada='$a' rust='$b' expected='$expected'"
    fi
}

# --- vmac: pairs/normalization grammar ---
for s in AA:BB:CC:DD:EE:FF 01:02:03:04:05:06 aa:bb:cc:dd:ee:ff \
         Aa:Bb:Cc:Dd:Ee:Ff 01:02:03:04:05 01:02:03:04:05:06:07 \
         1:2:3:4:5:6 011:02:03:04:05:06 01-02-03-04-05-06 \
         01:02:03:04:05:0g " 01:02:03:04:05:06" 01:02:03:04:05:06 \
         ff:ff:ff:ff:ff:ff FF:0F:fF:0f:A9:9a; do
    check_mode vmac "$s"
done

# --- vhost: RFC 1123 grammar + the 63-byte label bound ---
for s in edge-1.lan edge.lan a a-b a-b-c.lan x9.y8 9x \
         -x.lan x-.lan "-a" "a-" .ab ab. a..b a.-b a-.b .. \
         "-bad-.lan" "edge-1-.lan" "e dge.lan" "edge .lan"; do
    check_mode vhost "$s"
done
check_mode vhost "$(python3 -c "print('a'*63+'.lan')")"
check_mode vhost "$(python3 -c "print('a'*64+'.lan')")"
check_mode vhost "$(python3 -c "print('a'*63)")"
check_mode vhost "$(python3 -c "print('a'*64)")"
check_mode vhost "$(python3 -c "print('.'.join(['a'*63]*4))")"
check_mode vhost "$(python3 -c "print('.'.join(['a'*63]*4+['x']))")"
check_mode vhost "$(python3 -c "print('a'*253)")"
check_mode vhost "$(python3 -c "print('a'*254)")"

# --- vendpoint: host/port split + port bounds ---
for s in 10.0.0.1:51820 edge.lan:53 a:1 1.2.3.4:65535 1.2.3.4:1 \
         1.2.3.4:65536 1.2.3.4:0 1.2.3.4: edge.lan: \
         1.2.3.4:53:54 edge.lan:53:54 no-colon 1.2.3.4:99999 \
         "-x.lan:53" "1.2.3.4: 53"; do
    check_mode vendpoint "$s"
done
#  L1: v1.x u32::from_str took '+5'/'05' ports and '+1.2.3.4' hosts
check_diverge vendpoint REJECT 1.2.3.4:+5
check_diverge vendpoint REJECT 1.2.3.4:05
check_diverge vendpoint REJECT edge.lan:+53
check_diverge vendpoint REJECT edge.lan:053
check_diverge vendpoint REJECT +1.2.3.4:51820

# --- vmd5: printable-ASCII password bound ---
for s in "a" "pass word" 'p@ss"skip' 'p\ss' "pa$$w0rd!" \
         "$(python3 -c "print('a'*80)")" "$(python3 -c "print('a'*81)")" \
         " tab-in?here"; do
    check_mode vmd5 "$s"
done

# --- vsecname ---
for s in wg-peer wg.peer wg-peer_1 "9lead" "-lead" ".lead" \
         "a..b" "a/b" "a b" "$(python3 -c "print('a'*48)")" \
         "$(python3 -c "print('a'*49)")" "a." "a_" "a-"; do
    check_mode vsecname "$s"
done

# --- vsecpath ---
for s in /var/omnid/secrets/wg-peer /var/omnid/secrets/a \
         /var/omnid/secrets/ /var/omnid/secrets /etc/wg \
         /var/omnid/secrets/../etc /var/omnid/secretsx/a \
         /var/omnid/secrets/a..b /var/omnid/secrets/-x; do
    check_mode vsecpath "$s"
done

# --- vwg ---
for s in wg0 wg1 wg12 wg1234567890123 wg12345678901234 wg \
         wg0a wg_x wgx0 eth0 WG0 wg007; do
    check_mode vwg "$s"
done

# --- vpftab / vpnet: the audit-M7 charset discipline ---
for s in 10.0.0.1 10.0.0.0/8 2001:db8::/32 host.example.com \
         "-x" "a_b" "a:b/c" "$(python3 -c "print('a'*255)")" \
         "$(python3 -c "print('a'*256)")" "a b" "a{b}" 'a"b' \
         "a
b"; do
    check_mode vpftab "$s"
done
for s in 10.0.0.0/8 2001:db8::/32 "::/0" "0.0.0.0/0" \
         "$(python3 -c "print('a'*64)")" "$(python3 -c "print('a'*65)")" \
         "-x" "a_b" "a b"; do
    check_mode vpnet "$s"
done

# --- random hostname/mud: agreement over generated shapes ---
i=0
while [ $i -lt 30 ]; do
    h=$(python3 - <<'EOF'
import random, string
n = random.randint(1, 4)
labels = []
for _ in range(n):
    L = random.randint(1, 8)
    lab = random.choice(string.ascii_lowercase) + \
          ''.join(random.choices(string.ascii_lowercase + '-', k=L))[:L]
    if random.random() < 0.15:
        lab = lab + random.choice('-. ')  # sometimes invalid
    labels.append(lab.strip() or 'x')
print('.'.join(labels))
EOF
)
    check_mode vhost "$h"
    i=$((i + 1))
done

echo "valid differential (+L1 divergences): $PASS pass, $FAIL fail"
[ "$FAIL" -eq 0 ]
