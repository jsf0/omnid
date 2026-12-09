#!/bin/sh
# run_bgpd.sh — differential test of the [bgpd] composite
# (Omnid.Model Bgpd_Ok / Valid_Raw_Line / First_Token_Is /
# Valid_Bgpd_Define / Valid_Bgpd_Rule / Neighbor_Ok /
# No_Dup_Remotes, and the Omnid.Net std-Ipv6Addr leaf) against
# the verbatim bgpd_ref oracle (model.rs @ 1410-1498, now the
# COMPLETE block: router_id, local_as, neighbors, networks, the
# raw_line_lexeme discipline with the md5sig ban, allow|deny|match
# rule heads, owned-token defines/neighbor-extras).
#
# Agreement cases must match byte-for-byte.  Deliberate
# divergences are asserted against goldens (the core REJECTS what
# the oracle accepts):
#   * L1 strict grammar (plan SS1.5): v1.x parse_ipv4 /
#     parse_addr_prefix / valid_ip46 accepted '+1.2.3.4',
#     '+10.0.0.0/8', '10.0.0.0/024' — the v2.0 core rejects.
#   * Recorded bounds: Max_Bgpd_Neighbors = 32 /
#     Max_Bgpd_Nbr_Extra = 32 / Max_Bgpd_Networks = 64 /
#     Max_Bgpd_Defines = 32 / Max_Bgpd_Rules = 64.
#
# The vip6 suite pins the std-Ipv6Addr accept language against
# the REAL std parser (s.parse::<Ipv6Addr>()) — the completeness
# half of the leaf's Gold (soundness is proved; see
# src/omnid-net.ads).
set -e
cd "$(dirname "$0")/.."
. tests/golden_env.sh

mkdir -p tests/out
alr -n build >/dev/null

PASS=0; FAIL=0
# old-protocol shorthand: neighbors empty (ncount = 0 inserted
# after the networks arg); the landed corpus lines stay verbatim
check() {
    ri=$1; la=$2; nw=$3; shift 3
    a=$(./bin/omnid_core vbgpd "$ri" "$la" "$nw" 0 "$@")
    b=$(python3 ../tools/golden_oracle.py bgpd_ref vbgpd "$ri" "$la" "$nw" 0 "$@")
    if [ "$a" = "$b" ]; then
        PASS=$((PASS+1))
    else
        FAIL=$((FAIL+1)); echo "  FAIL: vbgpd $*  ada='$a' rust='$b'"
    fi
}
check_diverge() {
    ri=$1; la=$2; nw=$3; shift 3
    a=$(./bin/omnid_core vbgpd "$ri" "$la" "$nw" 0 "$@")
    b=$(python3 ../tools/golden_oracle.py bgpd_ref vbgpd "$ri" "$la" "$nw" 0 "$@")
    if [ "$a" = "REJECT" ] && [ "$b" = "OK" ]; then
        PASS=$((PASS+1))
    else
        FAIL=$((FAIL+1)); echo "  FAIL(diverge): vbgpd $*  ada='$a' rust='$b' (want ada=REJECT rust=OK)"
    fi
}
# neighbor-aware: checkv <ri> <la> <nw> <ncount> [nblock...] -- <defcount> ...
checkv() {
    ri=$1; la=$2; nw=$3; nc=$4; shift 4
    a=$(./bin/omnid_core vbgpd "$ri" "$la" "$nw" "$nc" "$@")
    b=$(python3 ../tools/golden_oracle.py bgpd_ref vbgpd "$ri" "$la" "$nw" "$nc" "$@")
    if [ "$a" = "$b" ]; then
        PASS=$((PASS+1))
    else
        FAIL=$((FAIL+1)); echo "  FAIL: vbgpd $ri $la $nw $nc $*  ada='$a' rust='$b'"
    fi
}
checkv_diverge() {
    ri=$1; la=$2; nw=$3; nc=$4; shift 4
    a=$(./bin/omnid_core vbgpd "$ri" "$la" "$nw" "$nc" "$@")
    b=$(python3 ../tools/golden_oracle.py bgpd_ref vbgpd "$ri" "$la" "$nw" "$nc" "$@")
    if [ "$a" = "REJECT" ] && [ "$b" = "OK" ]; then
        PASS=$((PASS+1))
    else
        FAIL=$((FAIL+1)); echo "  FAIL(diverge): vbgpd $ri $la $nw $nc $*  ada='$a' rust='$b' (want ada=REJECT rust=OK)"
    fi
}
# single-arg modes: vip6 / vip46
checkm() {
    m=$1; s=$2
    a=$(./bin/omnid_core "$m" "$s")
    b=$(python3 ../tools/golden_oracle.py bgpd_ref "$m" "$s")
    if [ "$a" = "$b" ]; then
        PASS=$((PASS+1))
    else
        FAIL=$((FAIL+1)); echo "  FAIL: $m '$s'  ada='$a' rust='$b'"
    fi
}
checkm_diverge() {
    m=$1; s=$2
    a=$(./bin/omnid_core "$m" "$s")
    b=$(python3 ../tools/golden_oracle.py bgpd_ref "$m" "$s")
    if [ "$a" = "REJECT" ] && [ "$b" = "OK" ]; then
        PASS=$((PASS+1))
    else
        FAIL=$((FAIL+1)); echo "  FAIL(diverge): $m '$s'  ada='$a' rust='$b' (want ada=REJECT rust=OK)"
    fi
}

# --- the header: router_id + local_as --------------------------------
check 10.0.0.1 65001 - 0 0                       # base valid
check 10.0.0.1 0 - 0 0                           # local_as 0
check 10.0.0.1 1 - 0 0                           # local_as 1 is FINE
check 999.0.0.1 65001 - 0 0                       # bad router_id
check 10.0.0 65001 - 0 0                          # 3 octets
check 10.0.0.1 65001 - 0 0
check 01.2.3.4 65001 - 0 0                       # leading zero: both reject
check 10.0.0.1 junk - 0 0                        # junk local_as -> 0
check 10.0.0.1 4294967295 - 0 0                  # u32 max
check 10.0.0.1 4294967296 - 0 0                  # u32 overflow -> 0 -> reject
check 10.0.0.1 -65001 - 0 0                       # negative: junk parse -> 0

# --- networks (STRICT prefixes; alias keys are L1 below) -------------
check 10.0.0.1 65001 10.10.0.0/24 0 0
check 10.0.0.1 65001 0.0.0.0/0 0 0
check 10.0.0.1 65001 10.10.0.0/33 0 0
check 10.0.0.1 65001 10.10.0.0 0 0                # no plen
check 10.0.0.1 65001 10.10.0.0/24,192.168.0.0/16 0 0
check 10.0.0.1 65001 10.10.0.0/24, 0 0           # trailing comma -> empty entry

# --- the raw-line lexeme -----------------------------------------------
check 10.0.0.1 65001 - 1 'allow from any' 0       # base rule
check 10.0.0.1 65001 - 1 'deny from 10.0.0.0/8' 0
check 10.0.0.1 65001 - 1 'match from any' 0
check 10.0.0.1 65001 - 0 1 'set-as 65000'         # a fine define
check 10.0.0.1 65001 - 1 '#allow from any' 0      # '#' leading
check 10.0.0.1 65001 - 1 '-allow from any' 0      # '-' leading
check 10.0.0.1 65001 - 1 'allow' 0                # the whole line is the token
check 10.0.0.1 65001 - 1 'allowX from any' 0      # allowX is NOT a rule head
check 10.0.0.1 65001 - 1 'allows from any' 0      # likewise
check 10.0.0.1 65001 - 1 '  allow from any' 0     # leading spaces: token still allow
check 10.0.0.1 65001 - 1 'allow  from any' 0      # double space inside
check 10.0.0.1 65001 - 1 'allow from md5sig' 0   # md5sig ANYWHERE is banned
check 10.0.0.1 65001 - 1 'allow from xmd5sigy' 0  # substring too
check 10.0.0.1 65001 - 1 'allow from MD5SIG' 0    # case: NOT banned
check 10.0.0.1 65001 - 1 '' 0                     # empty line: 1..=512 rejects
check 10.0.0.1 65001 - 1 '   ' 0                  # spaces-only DEFINE: lexeme passes, no owned token -> OK
check 10.0.0.1 65001 - 0 1 '   '                  # spaces-only RULE: no head -> reject
# a 513-byte rule: oversize, unparseable in BOTH -> agreement reject
R513=$(head -c 513 /dev/zero | tr '\0' 'a')
check 10.0.0.1 65001 - 1 "$R513" 0
# a 512-byte define at the exact limit
D512="allow$(head -c 507 /dev/zero | tr '\0' 'a')"
check 10.0.0.1 65001 - 1 "$D512" 0

# --- owned first-tokens on DEFINES --------------------------------------
for t in neighbor AS router-id network fib-update; do
    check 10.0.0.1 65001 - 1 "$t 1.2.3.4 remote-as 65002" 0
done
check 10.0.0.1 65001 - 1 'as 65002' 0             # lowercase: NOT owned
check 10.0.0.1 65001 - 1 'neighboring fine' 0      # longer token: fine
check 10.0.0.1 65001 - 1 'networks fine' 0         # likewise
check 10.0.0.1 65001 - 1 'router-id2 fine' 0
# owned tokens as RULES: they fail the allow|deny|match head anyway
check 10.0.0.1 65001 - 0 1 'neighbor 1.2.3.4'

# --- random raw-line sweeps (seeded; the charset excludes nothing the
#     shell can't carry) ---------------------------------------------------
R=$(mktemp)
awk 'BEGIN{
  srand(31); cs="allowednymtchform sAS-#5.0/x";
  for(i=0;i<40;i++){s=""; n=int(rand()*12)+1;
    for(j=0;j<n;j++){s=s substr(cs,int(rand()*length(cs))+1,1)}
    print s}}' > "$R"
while read -r line; do
    check 10.0.0.1 65001 - 1 "$line" 0
    check 10.0.0.1 65001 - 0 1 "$line"
done < "$R"
rm -f "$R"

# --- random prefix sweeps (seeded) ----------------------------------------
awk 'BEGIN{
  srand(37);
  for(i=0;i<30;i++)
    printf "%d.%d.%d.%d/%d\n", int(rand()*300), int(rand()*300), \
      int(rand()*300), int(rand()*300), int(rand()*40)}' > "$R"
while read -r pfx; do
    check 10.0.0.1 65001 "$pfx" 0 0
done < "$R"
rm -f "$R"

# --- the recorded bounds (DIVERGENCES) -------------------------------------
N65=$(awk 'BEGIN{for(i=1;i<=65;i++)printf "%s10.0.%d.0/24",(i>1?",":""),i}')
check_diverge 10.0.0.1 65001 "$N65" 0 0        # 65 networks
D33=$(awk 'BEGIN{for(i=1;i<=33;i++)printf "d%d\n",i}')
check_diverge 10.0.0.1 65001 - 33 $D33 0         # 33 defines
R65=$(awk 'BEGIN{for(i=1;i<=65;i++)printf "allow from n%d\n",i}')
eval check_diverge 10.0.0.1 65001 - 0 65 $(printf '%s\n' "$R65" | sed 's/.*/"&"/' | tr '\n' ' ')   # 65 rules
# just-at-bound agreement
N64=$(awk 'BEGIN{for(i=1;i<=64;i++)printf "%s10.0.%d.0/24",(i>1?",":""),i}')
D32=$(awk 'BEGIN{for(i=1;i<=32;i++)printf "d%d\n",i}')
R64=$(awk 'BEGIN{for(i=1;i<=64;i++)printf "allow from n%d\n",i}')
eval check 10.0.0.1 65001 "$N64" 32 $D32 64 $(printf '%s\n' "$R64" | sed 's/.*/"&"/' | tr '\n' ' ')   # all three at bound: OK

# --- the L1 strict grammar (DIVERGENCES) -----------------------------------
check_diverge '+10.0.0.1' 65001 - 0 0     # router_id '+'
check_diverge 10.0.0.1 65001 +10.10.0.0/8 0 0   # network alias key
check_diverge 10.0.0.1 65001 10.10.0.0/024 0 0  # network plen leading zero

# ===========================================================================
# vip6: the std-Ipv6Addr accept language (agreement with the REAL std
# parser; every case below is hand-traced against std's
# read_ipv6_addr — see the module comments in src/omnid-net.ads)
# ===========================================================================
for s in \
    '::' '::1' '::0' '1::' '1:2:3:4:5:6:7:8' \
    '::1:2:3:4:5:6:7' '::1:2:3:4:5:6:7:8' \
    '1:2:3:4:5:6:7::' '1:2:3:4:5:6:7:8::' \
    '1::2' '1:2::3:4' '1:2:3:4:5::6:7' \
    '::ffff:1.2.3.4' '::1.2.3.4' '::0.0.0.0' '::2.3.4.5' \
    '1:2:3:4:5:6:1.2.3.4' '1:2:3:4:5:6:7:1.2.3.4' \
    '1:2:3:4:5:6:7:8' \
    'a::b' 'ABCD::EF01' 'abcd::ef01' '0:0:0:0:0:0:0:0' '0::0' \
    '00::' '000::1' '0001::2' '0000::0000' \
    '12::' '123::' '1234::' '12345::' \
    '::1:2:3:4:1.2.3.4' '1:2:3:4:5::6:1.2.3.4' '1:2:3:4::6:1.2.3.4' \
    '1:2::1.2.3.4' '1:2:3:4:5:6::1.2.3.4' \
    '::ffff:255.255.255.255' '1:2:3:4:5:6:7:8:9' \
    '1:2:3:4:5:6:7' ':::' ':::1' '1:::2' '1::2::3' \
    ':1:2:3:4:5:6:7' '1:2:3:4:5:6:7:' '1::2:' ':1::2' \
    '1.2.3.4' '1.2.3.4::' '::1.2.3.4:5' '1:2.3.4.5' \
    '::1%eth0' '1:2:3:4:5:6:1.2.3.4:8' \
    '::ffff:01.2.3.4' '::ffff:1.2.3' '::ff ff::1' '1::2 3' \
    '1:2:3:4:5:6:7:8 extra' ' ' '' \
    '::ffff:1.2.3.4.' '1:2:3:4:5:6:1.2.3.256' \
    '1:2:3:4:5:6:256.7.8.9' '::256.0.0.1' \
    '1:2:3:4:5:6:1.2.3' \
    ; do
    checkm vip6 "$s"
done

# --- vip6 seeded random sweeps (the v6 alphabet incl. the
#     v4-tail separators; lengths 1..39) --------------------------------
R=$(mktemp)
awk 'BEGIN{
  srand(71); cs="0123456789abcdefABCDEF:.";
  for(i=0;i<150;i++){s=""; n=int(rand()*38)+1;
    for(j=0;j<n;j++){s=s substr(cs,int(rand()*length(cs))+1,1)}
    print s}}' > "$R"
while IFS= read -r line; do
    checkm vip6 "$line"
done < "$R"
rm -f "$R"

# --- vip6 structured mutations of valid forms ---------------------------
for base in '1:2:3:4:5:6:7:8' '::1' '::ffff:1.2.3.4' '1:2:3:4:5:6:1.2.3.4'; do
    checkm vip6 "${base}:"
    checkm vip6 ":${base}"
    checkm vip6 "${base}x"
    checkm vip6 "x${base}"
    checkm vip6 "${base}::"
    checkm vip6 "::${base}"
    checkm vip6 "$(printf '%s' "$base" | sed 's/1/g/')"
    checkm vip6 "$(printf '%s' "$base" | sed 's/:/::/;t')"
done

# ===========================================================================
# vip46: the valid_ip46 disjunction (parse_ipv4 OR the std v6 parser)
# ===========================================================================
for s in \
    '1.2.3.4' '255.255.255.255' '0.0.0.0' '1.2.3' '1.2.3.4.5' \
    '01.2.3.4' '1.2.3.04' '256.1.1.1' '1.2.3.-4' \
    '2001:db8::1' '::' '::1.2.3.4' 'bogus' '' \
    '1.2.3.4 ' ' 1.2.3.4' '12.34.56.78' \
    ; do
    checkm vip46 "$s"
done
# the L1 divergence: v1.x parse_ipv4 takes the u32::from_str '+'
checkm_diverge vip46 '+1.2.3.4'
checkm_diverge vip46 '+0.0.0.0'

# ===========================================================================
# the neighbors composite (model.rs @ 1418-1482)
# ===========================================================================
# remote / remote_as
checkv 10.0.0.1 65001 - 1 '2001:db8::10|65010|0|||||||' 0 0
checkv 10.0.0.1 65001 - 1 '1.2.3.4|65010|0|||||||' 0 0
checkv 10.0.0.1 65001 - 1 '2001:db8::10|0|0|||||||' 0 0
checkv 10.0.0.1 65001 - 1 '2001:db8::10|junk|0|||||||' 0 0
checkv 10.0.0.1 65001 - 1 '2001:db8::10|4294967295|0|||||||' 0 0
checkv 10.0.0.1 65001 - 1 '2001:db8::10|4294967296|0|||||||' 0 0
checkv 10.0.0.1 65001 - 1 'bogus|65010|0|||||||' 0 0
checkv 10.0.0.1 65001 - 1 '1.2.3|65010|0|||||||' 0 0
checkv 10.0.0.1 65001 - 1 '01.2.3.4|65010|0|||||||' 0 0
checkv 10.0.0.1 65001 - 1 '1:2:3:4:5:6:7:8:9|65010|0|||||||' 0 0
checkv 10.0.0.1 65001 - 1 '1:2:3:4:5:6:7::|65010|0|||||||' 0 0
checkv 10.0.0.1 65001 - 1 '::ffff:1.2.3.4|65010|0|||||||' 0 0
checkv 10.0.0.1 65001 - 1 '|65010|0|||||||' 0 0
checkv_diverge 10.0.0.1 65001 - 1 '+1.2.3.4|65010|0|||||||' 0 0
# duplicates
checkv 10.0.0.1 65001 - 2 '1.2.3.4|65010|0|||||||' '1.2.3.4|65011|0|||||||' 0 0
checkv 10.0.0.1 65001 - 2 '1.2.3.4|65010|0|||||||' '1.2.3.5|65011|0|||||||' 0 0
checkv 10.0.0.1 65001 - 2 '2001:db8::1|65010|0|||||||' '2001:db8::1|65010|0|||||||' 0 0
checkv 10.0.0.1 65001 - 3 '1.2.3.4|65010|0|||||||' '::1|65010|0|||||||' '::ffff:1.2.3.4|65010|0|||||||' 0 0
# description
checkv 10.0.0.1 65001 - 1 '1.2.3.4|65010|0|edge router A||||||' 0 0
checkv 10.0.0.1 65001 - 1 '1.2.3.4|65010|0| leading+trailing ||||||' 0 0
checkv 10.0.0.1 65001 - 1 '1.2.3.4|65010|0|-||||||' 0 0
D64=$(head -c 64 /dev/zero | tr '\0' 'd')
D65=$(head -c 65 /dev/zero | tr '\0' 'd')
checkv 10.0.0.1 65001 - 1 "1.2.3.4|65010|0|$D64||||||" 0 0
checkv 10.0.0.1 65001 - 1 "1.2.3.4|65010|0|$D65||||||" 0 0
checkv 10.0.0.1 65001 - 1 '1.2.3.4|65010|0|bad "quoted" desc||||||' 0 0
checkv 10.0.0.1 65001 - 1 '1.2.3.4|65010|0|back\slash||||||' 0 0
checkv 10.0.0.1 65001 - 1 '1.2.3.4|65010|0|tabs	fin||||||' 0 0
# TCP-MD5: exactly one of key/password, secret paths
checkv 10.0.0.1 65001 - 1 '1.2.3.4|65010|0||/var/omnid/secrets/k|||||' 0 0
checkv 10.0.0.1 65001 - 1 '1.2.3.4|65010|0||||/var/omnid/secrets/p|||' 0 0
checkv 10.0.0.1 65001 - 1 '1.2.3.4|65010|0||/var/omnid/secrets/k|/var/omnid/secrets/p|||' 0 0
checkv 10.0.0.1 65001 - 1 '1.2.3.4|65010|0||/etc/keys/k|||||' 0 0
checkv 10.0.0.1 65001 - 1 '1.2.3.4|65010|0||/var/omnid/secrets/../k|||||' 0 0
checkv 10.0.0.1 65001 - 1 '1.2.3.4|65010|0||/var/omnid/secrets/has space|||||' 0 0
checkv 10.0.0.1 65001 - 1 '1.2.3.4|65010|0||/var/omnid/secrets/|||||' 0 0
# multihop
checkv 10.0.0.1 65001 - 1 '1.2.3.4|65010|0||||1|||' 0 0
checkv 10.0.0.1 65001 - 1 '1.2.3.4|65010|0||||255|||' 0 0
checkv 10.0.0.1 65001 - 1 '1.2.3.4|65010|0||||0|||' 0 0
checkv 10.0.0.1 65001 - 1 '1.2.3.4|65010|0||||256|||' 0 0
checkv 10.0.0.1 65001 - 1 '1.2.3.4|65010|0||||junk|||' 0 0
# local_address
checkv 10.0.0.1 65001 - 1 '1.2.3.4|65010|0|||||2001:db8::1|' 0 0
checkv 10.0.0.1 65001 - 1 '1.2.3.4|65010|0|||||10.9.8.7|' 0 0
checkv 10.0.0.1 65001 - 1 '1.2.3.4|65010|0|||||999.9.9.9|' 0 0
checkv 10.0.0.1 65001 - 1 '1.2.3.4|65010|0|||||nope|' 0 0
checkv_diverge 10.0.0.1 65001 - 1 '1.2.3.4|65010|0|||||+1.2.3.4|' 0 0
# cluster_id / route_reflector
checkv 10.0.0.1 65001 - 1 '1.2.3.4|65010|1||||||192.0.2.99' 0 0
checkv 10.0.0.1 65001 - 1 '1.2.3.4|65010|0||||||192.0.2.99' 0 0
checkv 10.0.0.1 65001 - 1 '1.2.3.4|65010|1||||||not-an-ip' 0 0
checkv 10.0.0.1 65001 - 1 '1.2.3.4|65010|1||||||255.255.255.255' 0 0
checkv 10.0.0.1 65001 - 1 '1.2.3.4|65010|junk||||||192.0.2.99' 0 0
# extras (raw neighbor clauses)
checkv 10.0.0.1 65001 - 1 '1.2.3.4|65010|0|||||||max-prefix 1000 restart 5' 0 0
checkv 10.0.0.1 65001 - 1 '1.2.3.4|65010|0|||||||announce IPv4 unicast,ttl-security' 0 0
checkv 10.0.0.1 65001 - 1 '1.2.3.4|65010|0|||||||remote-as 65010' 0 0
checkv 10.0.0.1 65001 - 1 '1.2.3.4|65010|0|||||||descr something' 0 0
checkv 10.0.0.1 65001 - 1 '1.2.3.4|65010|0|||||||local-address 10.0.0.1' 0 0
checkv 10.0.0.1 65001 - 1 '1.2.3.4|65010|0|||||||multihop 2' 0 0
checkv 10.0.0.1 65001 - 1 '1.2.3.4|65010|0|||||||route-reflector' 0 0
checkv 10.0.0.1 65001 - 1 '1.2.3.4|65010|0|||||||tcp md5sig key deadbeef' 0 0
checkv 10.0.0.1 65001 - 1 '1.2.3.4|65010|0|||||||#comment' 0 0
checkv 10.0.0.1 65001 - 1 '1.2.3.4|65010|0|||||||,' 0 0
checkv 10.0.0.1 65001 - 1 '1.2.3.4|65010|0|||||||max-prefix 100' 0 0
# everything at once + the full composite
checkv 10.0.0.1 65001 10.10.0.0/24 2 \
    '2001:db8::10|65010|1|edge A||/var/omnid/secrets/k|3|2001:db8::1||announce IPv4 unicast' \
    '1.2.3.4|65020|1|edge B||/var/omnid/secrets/p|1|||max-prefix 1000' \
    1 'set-as 65000' 1 'allow from any'
# bounds: 32 neighbors OK (agreement), 33 REJECTS in the core only
NB32=$(awk 'BEGIN{for(i=1;i<=32;i++)printf "%s10.0.0.%d|65010|0|||||||",(i>1?"\n":""),i}')
NB33=$(awk 'BEGIN{for(i=1;i<=33;i++)printf "%s10.0.0.%d|65010|0|||||||",(i>1?"\n":""),i}')
eval checkv 10.0.0.1 65001 - 32 $(printf '%s\n' "$NB32" | sed 's/.*/"&"/' | tr '\n' ' ') 0 0
eval checkv_diverge 10.0.0.1 65001 - 33 $(printf '%s\n' "$NB33" | sed 's/.*/"&"/' | tr '\n' ' ') 0 0
# bounds: 32 extras OK, 33 diverge
X32=$(awk 'BEGIN{for(i=1;i<=32;i++)printf "%sx%d",(i>1?",":""),i}')
X33=$(awk 'BEGIN{for(i=1;i<=33;i++)printf "%sx%d",(i>1?",":""),i}')
checkv 10.0.0.1 65001 - 1 "1.2.3.4|65010|0|||||||$X32" 0 0
checkv_diverge 10.0.0.1 65001 - 1 "1.2.3.4|65010|0|||||||$X33" 0 0

echo "bgpd differential: PASS=$PASS FAIL=$FAIL"
[ "$FAIL" -eq 0 ]
