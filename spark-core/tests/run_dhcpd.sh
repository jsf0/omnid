#!/bin/sh
# run_dhcpd.sh — differential test of the [dhcpd] header composite
# (Omnid.Model Dhcpd_Ok / Valid_Listen_Iface / Valid_Domain) against
# the verbatim dhcpd_ref oracle (model.rs @ 1562-1592: enabled gate,
# listen grammar, domain grammar, global dns, lease-time rule).
#
# Agreement cases must match byte-for-byte.  Deliberate divergences
# are asserted against goldens (the core REJECTS what the oracle
# accepts, and they MUST differ):
#   * L1 strict-IPv4 grammar (plan SS1.5): v1.x parse_ipv4 accepts
#     a leading '+' in dns entries — the v2.0 core rejects.
#   * Max_Dhcpd_Listen = 16 / Max_Dhcpd_Dns = 8: the typed model
#     rejects the 17th listen interface / 9th dns entry (the Rust
#     Vecs are unbounded).
set -e
cd "$(dirname "$0")/.."
. tests/golden_env.sh

mkdir -p tests/out
alr -n build >/dev/null

PASS=0; FAIL=0
check() {  # agreement: the two binaries must MATCH
    a=$(./bin/omnid_core vdhcpd "$@")
    b=$(python3 ../tools/golden_oracle.py dhcpd_ref vdhcpd "$@")
    if [ "$a" = "$b" ]; then
        PASS=$((PASS+1))
    else
        FAIL=$((FAIL+1)); echo "  FAIL: vdhcpd $*  ada='$a' rust='$b'"
    fi
}
check_diverge() {  # L1/bound divergence: core REJECT, oracle OK
    a=$(./bin/omnid_core vdhcpd "$@")
    b=$(python3 ../tools/golden_oracle.py dhcpd_ref vdhcpd "$@")
    if [ "$a" = "REJECT" ] && [ "$b" = "OK" ]; then
        PASS=$((PASS+1))
    else
        FAIL=$((FAIL+1)); echo "  FAIL(diverge): vdhcpd $*  ada='$a' rust='$b' (want ada=REJECT rust=OK)"
    fi
}

# --- the enabled gate ---------------------------------------------
# (1) enabled + listen + subnets: the base valid config
check 1 vether0 edge.lan 10.10.0.1 600 3600 10.10.0.0/24
# (2) enabled but no listen interfaces
check 1 - edge.lan 10.10.0.1 600 3600 10.10.0.0/24
# (3) enabled but no subnets
check 1 vether0 - - - - -
# (4) disabled: the gate skips (empty everything is fine)
check 0 - - - - - -
# (5) disabled with listen+subnets present: fine too
check 0 vether0 - - - - 10.10.0.0/24
# (6..7) the field grammars apply EVEN WHEN DISABLED
check 0 BAD_IF - - - - -
check 0 - 'a"b' - - - -

# --- listen interface grammar: [a-z0-9]{1,15} ---------------------
check 1 eth0 - - - - 10.10.0.0/24
check 1 eth0,wlan0,vether0 - - - - 10.10.0.0/24
check 1 x - - - - 10.10.0.0/24
check 1 12345 - - - - 10.10.0.0/24
L15=$(head -c 15 /dev/zero | tr '\0' 'a')
L16=$(head -c 16 /dev/zero | tr '\0' 'a')
check 1 "$L15" - - - - 10.10.0.0/24      # just at the 15-byte limit: OK
check 1 "$L16" - - - - 10.10.0.0/24      # 16 bytes: rejected by BOTH
check 1 Eth0 - - - - 10.10.0.0/24        # uppercase
check 1 eth-0 - - - - 10.10.0.0/24       # hyphen
check 1 eth0.0 - - - - 10.10.0.0/24      # dot
check 1 eth_0 - - - - 10.10.0.0/24        # underscore
check 1 eth0, - - - - 10.10.0.0/24       # trailing comma -> empty entry
check 1 ,eth0 - - - - 10.10.0.0/24       # leading comma
check 1 "" - - - - 10.10.0.0/24          # the empty arg is ONE empty entry

# --- domain grammar: 1..128, graphic ASCII minus " ' \ ------------
D128=$(head -c 128 /dev/zero | tr '\0' 'a')
D129=$(head -c 129 /dev/zero | tr '\0' 'a')
check 1 vether0 edge.lan - - - 10.10.0.0/24
check 1 vether0 "$D128" - - - 10.10.0.0/24
check 1 vether0 "$D129" - - - 10.10.0.0/24   # both reject: > 128
check 1 vether0 'a"b' - - - 10.10.0.0/24     # the three quote chars
check 1 vether0 "a'b" - - - 10.10.0.0/24
check 1 vether0 'a\b' - - - 10.10.0.0/24
check 1 vether0 'a b' - - - 10.10.0.0/24     # space (is_ascii_graphic)
check 1 vether0 "$(printf 'a\tb')" - - - 10.10.0.0/24   # tab
check 1 vether0 "$(printf 'a\177b')" - - - 10.10.0.0/24 # DEL: control
check 1 vether0 'a~!@#$%^&*()_+=-b' - - - 10.10.0.0/24   # full graphic set
check 1 vether0 'a|{}[]<>?,.;:/b' - - - 10.10.0.0/24
check 1 vether0 'a`b' - - - 10.10.0.0/24
check 1 vether0 'éedge' - - - 10.10.0.0/24   # non-ASCII bytes
check 1 vether0 "" - - - 10.10.0.0/24        # empty domain present

# --- global dns: the strict parse_ipv4 accept language ------------
check 1 vether0 - 10.10.0.1 - - 10.10.0.0/24
check 1 vether0 - 10.10.0.1,1.1.1.1,8.8.8.8 - - 10.10.0.0/24
check 1 vether0 - 255.255.255.255 - - 10.10.0.0/24
check 1 vether0 - 0.0.0.0 - - 10.10.0.0/24
check 1 vether0 - 999 - - 10.10.0.0/24
check 1 vether0 - 1.2.3.4.5 - - 10.10.0.0/24
check 1 vether0 - 01.2.3.4 - - 10.10.0.0/24   # leading zero: both reject
check 1 vether0 - 1.2.3.256 - - 10.10.0.0/24
check 1 vether0 - 1.2.3 - - 10.10.0.0/24
check 1 vether0 - 1.2.3.4, - - 10.10.0.0/24   # trailing comma
check 1 vether0 - 10.10.0.1,1.1.1.1,8.8.8.8,9.9.9.9,10.0.0.1,11.0.0.1,12.0.0.1,13.0.0.1 - - 10.10.0.0/24  # 8: at bound, both OK
check 1 vether0 - "" - - 10.10.0.0/24        # the empty arg is ONE bad entry

# --- lease times: the rule fires only when BOTH are set -----------
check 1 vether0 - - 600 3600 10.10.0.0/24
check 1 vether0 - - 10 10 10.10.0.0/24
check 1 vether0 - - 3600 3600 10.10.0.0/24
check 1 vether0 - - 9 100 10.10.0.0/24       # default < 10
check 1 vether0 - - 100 9 10.10.0.0/24       # max < 10
check 1 vether0 - - 600 300 10.10.0.0/24     # default > max
check 1 vether0 - - 0 0 10.10.0.0/24         # both < 10
check 1 vether0 - - 5 - 10.10.0.0/24          # only default: check skipped
check 1 vether0 - - - 5 10.10.0.0/24          # only max: check skipped
check 1 vether0 - - 9 - 10.10.0.0/24          # single bad value: skipped
check 1 vether0 - - - - 10.10.0.0/24          # neither: skipped
check 1 vether0 - - 18446744073709551615 18446744073709551615 10.10.0.0/24  # u64::MAX

# --- subnet count: only presence matters --------------------------
check 1 vether0 - - - - 10.10.0.0/24,10.10.1.0/24
check 1 vether0 - - - - 10.10.0.0/24,10.10.1.0/24,192.168.0.0/24
check 1 vether0 - - - - ""                   # one empty prefix counts

# --- random lease pairs (deterministic; hits <10 and ordering) ---
# (written to a file and read with redirection: a piped `while` runs
# in a subshell and its PASS/FAIL increments would be lost)
R=$(mktemp)
awk 'BEGIN{srand(42);for(i=0;i<25;i++)printf "%d %d\n", int(rand()*40), int(rand()*40)}' > "$R"
while read -r d m; do
    check 1 vether0 - - "$d" "$m" 10.10.0.0/24
done < "$R"

# --- random listen names (alnum mix, seeded) ----------------------
awk 'BEGIN{
  srand(7); cs="ethrwnx0123456789-_A.";
  for(i=0;i<25;i++){s="";
    n=int(rand()*17)+1;
    for(j=0;j<n;j++){s=s substr(cs,int(rand()*length(cs))+1,1)}
    print s}}' > "$R"
while read -r ifn; do
    check 1 "$ifn" - - - - 10.10.0.0/24
done < "$R"

# --- random domains (printable mix incl. the banned three) --------
awk 'BEGIN{
  srand(11); cs="abz._-~!:~ ~\"~\\~\047";
  for(i=0;i<25;i++){s="";
    n=int(rand()*12)+1;
    for(j=0;j<n;j++){s=s substr(cs,int(rand()*length(cs))+1,1)}
    print s}}' > "$R"
while read -r dom; do
    check 1 vether0 "$dom" - - - 10.10.0.0/24
done < "$R"

# --- random dns octet quads (seeded; leading zeros included) ------
awk 'BEGIN{
  srand(23);
  for(i=0;i<25;i++)
    printf "%d%s%d.%d.%d.%d\n", (rand()<0.15), \
      ((rand()<0.15)?"":""), int(rand()*300), int(rand()*300), \
      int(rand()*300), int(rand()*300)}' > "$R"
while read -r ns; do
    check 1 vether0 - "$ns" - - 10.10.0.0/24
done < "$R"
rm -f "$R"

# --- the recorded bounds (DIVERGENCES: core rejects, oracle OK) ---
L17=$(awk 'BEGIN{for(i=1;i<=17;i++)printf "%sif%d",(i>1?",":""),i}')
L16=$(awk 'BEGIN{for(i=1;i<=16;i++)printf "%sif%d",(i>1?",":""),i}')
D9=$(awk 'BEGIN{for(i=1;i<=9;i++)printf "%s10.0.0.%d",(i>1?",":""),i}')
D8=$(awk 'BEGIN{for(i=1;i<=8;i++)printf "%s10.0.0.%d",(i>1?",":""),i}')
check 1 "$L16" - "$D8" - - 10.10.0.0/24   # just at BOTH bounds: agreement OK
check_diverge 1 "$L17" - - - - 10.10.0.0/24   # 17 listen: core bound rejects
check_diverge 1 vether0 - "$D9" - - 10.10.0.0/24  # 9 dns: core bound rejects

# --- the L1 strict-IPv4 grammar (DIVERGENCE) ----------------------
check_diverge 1 vether0 - +1.2.3.4 - - 10.10.0.0/24
check_diverge 1 vether0 - 1.2.3.4,+5.6.7.8 - - 10.10.0.0/24

echo "dhcpd header differential: PASS=$PASS FAIL=$FAIL"
[ "$FAIL" -eq 0 ]
