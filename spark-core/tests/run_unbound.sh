#!/bin/sh
# run_unbound.sh — differential test of the [unbound] composite
# (Omnid.Model Unbound_Ok / Valid_Fqdn / Valid_Forwarder) against
# the verbatim unbound_ref oracle (model.rs @ 1680-1743: enabled
# gate, listen grammar + 'lo', access nets, forwarders ip#tls with
# the tls_upstream fence, static A records with the FQDN grammar).
#
# Agreement cases must match byte-for-byte.  Deliberate divergences
# are asserted against goldens (the core REJECTS what the oracle
# accepts):
#   * L1 strict grammar (plan SS1.5): v1.x parse_addr_prefix /
#     parse_ipv4 accept '+' forms ('+1.2.3.4', '+10.0.0.0/8',
#     '/024') — the v2.0 core rejects.
#   * Recorded bounds: Max_Ub_Listen = 16 / Max_Ub_Access = 16 /
#     Max_Ub_Fw = 8 / Max_Ub_Records = 128.
set -e
cd "$(dirname "$0")/.."

mkdir -p tests/out
rustc -O tests/unbound_ref.rs -o tests/out/unbound_ref 2>/dev/null
alr -n build >/dev/null

PASS=0; FAIL=0
check() {  # agreement: args must MATCH
    a=$(./bin/omnid_core vunbound "$@")
    b=$(./tests/out/unbound_ref vunbound "$@")
    if [ "$a" = "$b" ]; then
        PASS=$((PASS+1))
    else
        FAIL=$((FAIL+1)); echo "  FAIL: vunbound $*  ada='$a' rust='$b'"
    fi
}
check_diverge() {  # L1/bound: core REJECT, oracle OK
    a=$(./bin/omnid_core vunbound "$@")
    b=$(./tests/out/unbound_ref vunbound "$@")
    if [ "$a" = "REJECT" ] && [ "$b" = "OK" ]; then
        PASS=$((PASS+1))
    else
        FAIL=$((FAIL+1)); echo "  FAIL(diverge): vunbound $*  ada='$a' rust='$b' (want ada=REJECT rust=OK)"
    fi
}

# --- the enabled gate ---------------------------------------------
check 1 0 vether0 - 1 1.1.1.1 0                 # base valid
check 1 0 - - 0 0                               # enabled, no forwarders
check 0 0 - - 0 0                               # disabled: gate skips
check 0 1 lo - 0 0                              # disabled: field grammars STILL apply
check 1 1 - - 1 1.1.1.1 0                      # tls_upstream needs #name
check 1 1 - - 1 1.1.1.1#dns.example.com 0       # fence satisfied

# --- listen grammar + the 'lo' special case ------------------------
check 1 0 eth0,wlan0 - 1 1.1.1.1 0
check 1 0 lo0 - 1 1.1.1.1 0                    # lo0 is FINE (only 'lo' is banned)
check 1 0 lo - 0 0
check 1 0 lo,eth0 - 1 1.1.1.1 0                # 'lo' anywhere rejects
check 1 0 Eth0 - 1 1.1.1.1 0
check 1 0 eth-0 - 1 1.1.1.1 0
check 1 0 eth0.0 - 1 1.1.1.1 0
L16=$(head -c 16 /dev/zero | tr '\0' 'a')
L17=$(head -c 17 /dev/zero | tr '\0' 'a')
check 1 0 "$L16" - 1 1.1.1.1 0
check 1 0 "$L17" - 1 1.1.1.1 0
check 1 0 lo, - 1 1.1.1.1 0

# --- access nets (STRICT prefix grammar; alias keys are L1 below) --
check 1 0 - 10.0.0.0/8,192.168.0.0/16 1 1.1.1.1 0
check 1 0 - 0.0.0.0/0 1 1.1.1.1 0
check 1 0 - 10.0.0.0/33 1 1.1.1.1 0
check 1 0 - 10.0.0.0 1 1.1.1.1 0                # no plen: both reject
check 1 0 - 10.0.0.0/ 1 1.1.1.1 0
check 1 0 - 999.0.0.0/8 1 1.1.1.1 0

# --- forwarders: ip, ip#tls, the fence, edge splits ----------------
check 1 0 - - 1 1.1.1.1 0
check 1 0 - - 1 1.1.1.1#dns.example.com 0
check 1 0 - - 1 255.255.255.255 0
check 1 0 - - 1 1.1.1 0                        # 3 octets: both reject
check 1 0 - - 1 1.1.1.1# 0                     # empty tls name
check 1 0 - - 1 1.1.1.1#-bad 0                  # hostname grammar
check 1 0 - - 1 1.1.1.1#x_y 0                   # underscore
check 1 0 - - 1 1.1.1.1#x#y 0                  # SECOND '#': hostname rejects
check 1 0 - - 1 '#name' 0                      # empty ip
check 1 0 - - 1 '#' 0
check 1 0 - - 3 1.1.1.1 8.8.8.8 9.9.9.9 0       # multiple forwarders
check 1 0 - - 1 1.1.1.1#a.b 1 printer.edge.lan 10.10.0.50
# 253-char hostname at the limit
H253=$(awk 'BEGIN{for(i=1;i<=4;i++)printf "%s%s",(i>1?".":""),substr("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",1,62)}' | head -c 253)
check 1 0 - - 1 1.1.1.1#$H253 0
H254="${H253}a"
check 1 0 - - 1 1.1.1.1#$H254 0                 # over the hostname limit

# --- records: the FQDN grammar + strict addresses ------------------
check 1 0 - - 1 1.1.1.1 1 printer.edge.lan 10.10.0.50
check 1 0 - - 1 1.1.1.1 2 a.b 1.2.3.4 c.d 5.6.7.8
check 1 0 - - 1 1.1.1.1 1 '' 1.2.3.4           # EMPTY record name: reject
check 1 0 - - 1 1.1.1.1 1 a.b ''               # EMPTY address: reject
check 1 0 - - 1 1.1.1.1 1 A.B 1.2.3.4           # UPPERCASE legal here
check 1 0 - - 1 1.1.1.1 1 a-b.c-d 1.2.3.4      # hyphens legal
check 1 0 - - 1 1.1.1.1 1 abc 1.2.3.4           # single label
check 1 0 - - 1 1.1.1.1 1 .bad 1.2.3.4          # leading dot
check 1 0 - - 1 1.1.1.1 1 bad. 1.2.3.4          # trailing dot
check 1 0 - - 1 1.1.1.1 1 a..b 1.2.3.4         # empty label
check 1 0 - - 1 1.1.1.1 1 a_b.c 1.2.3.4        # underscore
check 1 0 - - 1 1.1.1.1 1 -x.y 1.2.3.4          # leading hyphen: LEGAL
check 1 0 - - 1 1.1.1.1 1 x.y 01.2.3.4         # leading-zero octet
check 1 0 - - 1 1.1.1.1 1 x.y 1.2.3.256        # octet range
N256=$(head -c 256 /dev/zero | tr '\0' 'a' | sed 's/./&./2' )
N255=$(awk 'BEGIN{printf "%s", "aaaa.aaaa"; for(i=0;i<247;i++)printf "a"}')
check 1 0 - - 1 1.1.1.1 1 $N255 1.2.3.4          # 255 bytes: at limit
N256=$(awk 'BEGIN{printf "%s", "aaaa.aaaa"; for(i=0;i<248;i++)printf "a"}')
check 1 0 - - 1 1.1.1.1 1 $N256 1.2.3.4          # 256: both reject

# --- random listen-name sweeps (seeded) ----------------------------
R=$(mktemp)
awk 'BEGIN{
  srand(13); cs="ethrwnx0123456789-_A.";
  for(i=0;i<30;i++){s=""; n=int(rand()*17)+1;
    for(j=0;j<n;j++){s=s substr(cs,int(rand()*length(cs))+1,1)}
    print s}}' > "$R"
while read -r ifn; do
    check 1 0 "$ifn" - 1 1.1.1.1 0
done < "$R"

# --- random FQDN sweeps (seeded) ------------------------------------
awk 'BEGIN{
  srand(17); cs="abz.-A_9~";
  for(i=0;i<30;i++){s=""; n=int(rand()*10)+1;
    for(j=0;j<n;j++){s=s substr(cs,int(rand()*length(cs))+1,1)}
    print s}}' > "$R"
while read -r fq; do
    check 1 0 - - 1 1.1.1.1 1 "$fq" 1.2.3.4
done < "$R"

# --- random forwarder sweeps (seeded) --------------------------------
awk 'BEGIN{
  srand(23); cs="123.#-abx";
  for(i=0;i<30;i++){s=""; n=int(rand()*14)+1;
    for(j=0;j<n;j++){s=s substr(cs,int(rand()*length(cs))+1,1)}
    print s}}' > "$R"
while read -r fw; do
    check 1 0 - - 1 "$fw" 0
    check 1 1 - - 1 "$fw" 0
done < "$R"
rm -f "$R"

# --- random access-net sweeps (seeded) --------------------------------
awk 'BEGIN{
  srand(29); cs="0123456789./+";
  for(i=0;i<30;i++)
    printf "%d.%d.%d.%d/%d\n", int(rand()*300), int(rand()*300), \
      int(rand()*300), int(rand()*300), int(rand()*40)}' > "$R"
while read -r net; do
    check 1 0 - "$net" 1 1.1.1.1 0
done < "$R"
rm -f "$R"

# --- the recorded bounds (DIVERGENCES: core rejects, oracle OK) ------
L17L=$(awk 'BEGIN{for(i=1;i<=17;i++)printf "%sif%d",(i>1?",":""),i}')
A17=$(awk 'BEGIN{for(i=1;i<=17;i++)printf "%s10.0.%d.0/24",(i>1?",":""),i}')
F9=$(awk 'BEGIN{for(i=1;i<=9;i++)printf "1.1.1.%d ",i}')
check_diverge 1 0 "$L17L" - 1 1.1.1.1 0        # 17 listen
check_diverge 1 0 - "$A17" 1 1.1.1.1 0        # 17 access
check_diverge 1 0 - - 9 $F9 0          # 9 forwarders
R129=$(awk 'BEGIN{for(i=1;i<=129;i++)printf "h%d.x %d.0.0.%d ",i,i%250+1,i%250+1}')
check_diverge 1 0 - - 1 1.1.1.1 129 $R129   # 129 records
# just-at-bound agreement
L16L=$(awk 'BEGIN{for(i=1;i<=16;i++)printf "%sif%d",(i>1?",":""),i}')
A16=$(awk 'BEGIN{for(i=1;i<=16;i++)printf "%s10.0.%d.0/24",(i>1?",":""),i}')
F8=$(awk 'BEGIN{for(i=1;i<=8;i++)printf "1.1.1.%d ",i}')
R128=$(awk 'BEGIN{for(i=1;i<=128;i++)printf "h%d.x %d.0.0.%d ",i,i%250+1,i%250+1}')
check 1 0 "$L16L" "$A16" 8 $F8 128 $R128   # all four at bound: OK

# --- the L1 strict grammar (DIVERGENCES) -----------------------------
check_diverge 1 0 - - 1 +8.8.8.8 0                # forwarder ip '+'
check_diverge 1 0 - +10.0.0.0/8 1 1.1.1.1 0      # access alias key
check_diverge 1 0 - 10.0.0.0/024 1 1.1.1.1 0     # access plen leading zero
check_diverge 1 0 - 10.0.0.0/08 1 1.1.1.1 0      # access plen leading zero
check_diverge 1 0 - - 1 1.1.1.1 1 x.y +1.2.3.4   # record address '+'

echo "unbound differential: PASS=$PASS FAIL=$FAIL"
[ "$FAIL" -eq 0 ]
