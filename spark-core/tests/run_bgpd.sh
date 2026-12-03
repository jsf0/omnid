#!/bin/sh
# run_bgpd.sh — differential test of the [bgpd] header +
# networks + raw-policy slice (Omnid.Model Bgpd_Ok /
# Valid_Raw_Line / First_Token_Is / Valid_Bgpd_Define /
# Valid_Bgpd_Rule) against the verbatim bgpd_ref oracle
# (model.rs @ 1410-1498 minus neighbors: router_id, local_as,
# networks, the raw_line_lexeme discipline with the md5sig ban,
# allow|deny|match rule heads, owned-token defines).
#
# Agreement cases must match byte-for-byte.  Deliberate
# divergences are asserted against goldens (the core REJECTS what
# the oracle accepts):
#   * L1 strict grammar (plan SS1.5): v1.x parse_ipv4 /
#     parse_addr_prefix accepted '+1.2.3.4', '+10.0.0.0/8',
#     '10.0.0.0/024' — the v2.0 core rejects.
#   * Recorded bounds: Max_Bgpd_Networks = 64 /
#     Max_Bgpd_Defines = 32 / Max_Bgpd_Rules = 64.
set -e
cd "$(dirname "$0")/.."

mkdir -p tests/out
rustc -O tests/bgpd_ref.rs -o tests/out/bgpd_ref 2>/dev/null
alr -n build >/dev/null

PASS=0; FAIL=0
check() {
    a=$(./bin/omnid_core vbgpd "$@")
    b=$(./tests/out/bgpd_ref vbgpd "$@")
    if [ "$a" = "$b" ]; then
        PASS=$((PASS+1))
    else
        FAIL=$((FAIL+1)); echo "  FAIL: vbgpd $*  ada='$a' rust='$b'"
    fi
}
check_diverge() {
    a=$(./bin/omnid_core vbgpd "$@")
    b=$(./tests/out/bgpd_ref vbgpd "$@")
    if [ "$a" = "REJECT" ] && [ "$b" = "OK" ]; then
        PASS=$((PASS+1))
    else
        FAIL=$((FAIL+1)); echo "  FAIL(diverge): vbgpd $*  ada='$a' rust='$b' (want ada=REJECT rust=OK)"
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

echo "bgpd differential: PASS=$PASS FAIL=$FAIL"
[ "$FAIL" -eq 0 ]
