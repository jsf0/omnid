#!/bin/sh
# run_sha256.sh — differential test of the Omnid.Sha256 port
# (the state-hash slice: SHA-256 + the pf.rs marker filter)
# against the sha256_ref oracle (verbatim filter chain + the
# system sha256sum).
#
# Agreement cases must match byte-for-byte.  The NIST KAT goldens
# are checked THREE ways (SPARK == golden AND sha256sum == golden)
# — they pin FIPS 180-4 conformance of both implementations.  The
# recorded Max_Hash_Input = 1 MiB bound is asserted as a
# divergence (the Ada side prints TOOBIG; the Rust side is
# unbounded and hashes fine).
set -e
cd "$(dirname "$0")/.."
. tests/golden_env.sh

mkdir -p tests/out
alr -n build >/dev/null

A=./bin/omnid_core
B() { python3 ../tools/golden_oracle.py sha256_ref "$@"; }
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT

PASS=0; FAIL=0

check_hash() {  # agreement: sha256file vs hashfile
    a=$($A sha256file "$1")
    b=$(B hashfile "$1")
    if [ "$a" = "$b" ] && [ -n "$a" ]; then
        PASS=$((PASS+1))
    else
        FAIL=$((FAIL+1)); echo "  FAIL(hash): $1  ada='$a' rust='$b'"
    fi
}
check_state() {  # agreement: statehash both sides
    a=$($A statehash "$1")
    b=$(B statehash "$1")
    if [ "$a" = "$b" ] && [ -n "$a" ]; then
        PASS=$((PASS+1))
    else
        FAIL=$((FAIL+1)); echo "  FAIL(state): $1  ada='$a' rust='$b'"
    fi
}
check_diverge() {  # the recorded bound: Ada TOOBIG, oracle OK
    a=$($A "$2" "$1")
    b=$(B "$3" "$1")
    if [ "$a" = "TOOBIG" ] && [ -n "$b" ] && [ "$b" != "TOOBIG" ]; then
        PASS=$((PASS+1))
    else
        FAIL=$((FAIL+1)); echo "  FAIL(diverge): $1  ada='$a' rust='$b'"
    fi
}
kat() {  # three-way FIPS golden: file, golden digest
    a=$($A sha256file "$1")
    b=$(B hashfile "$1")
    if [ "$a" = "$2" ] && [ "$b" = "$2" ]; then
        PASS=$((PASS+1))
    else
        FAIL=$((FAIL+1)); echo "  FAIL(kat): $1  ada='$a' rust='$b' want='$2'"
    fi
}

# --- NIST/FIPS KAT goldens (three-way) ----------------------------
: > "$T/empty"
printf 'abc' > "$T/abc"
printf 'abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq' > "$T/kat56"
head -c 1000000 /dev/zero | tr '\0' 'a' > "$T/million_a"
kat "$T/empty"    e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
kat "$T/abc"      ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
kat "$T/kat56"    248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1
kat "$T/million_a" cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0

# --- byte-length sweep 0..135 (padding boundaries at 55/56/63/64,
#     64-bit length encoding; includes NULs and high bytes) -------
n=0
while [ $n -le 135 ]; do
    python3 ../tools/deterministic_bytes.py $n "$T/len$n"
    check_hash "$T/len$n"
    n=$((n+1))
done

# --- binary transparency: all-NUL and all-0x80 buffers ------------
head -c 555 /dev/zero > "$T/nuls"
head -c 555 /dev/zero | tr '\0' '\200' > "$T/hilo"
check_hash "$T/nuls"
check_hash "$T/hilo"

# --- random sizes (seeded sizes, urandom content) ------------------
for n in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 \
         30 40 50 60 70 80 90 100 128 200 300 500 777 1000 1023 1024 1025 \
         2048 4095 4096 8191 8192 12000 16384 20000; do
    python3 ../tools/deterministic_bytes.py $n "$T/r$n"
    check_hash "$T/r$n"
done

# --- sha256hex argv mode (NUL-free by construction) ---------------
for s in "" "abc" "hello world" "The quick brown fox jumps over the lazy dog"; do
    a=$($A sha256hex "$s")
    b=$(B hashargv "$s")
    if [ "$a" = "$b" ]; then
        PASS=$((PASS+1))
    else
        FAIL=$((FAIL+1)); echo "  FAIL(argv): '$s' ada='$a' rust='$b'"
    fi
done

# --- the marker filter: Rust .lines() semantics edges --------------
printf '\n' > "$T/s1"                 # one empty line
check_state "$T/s1"
printf 'a' > "$T/s2"                  # no trailing LF: gains one
check_state "$T/s2"
printf 'a\n' > "$T/s3"
check_state "$T/s3"
printf 'a\nb' > "$T/s4"               # mixed
check_state "$T/s4"
printf 'x omnid_m_ y\n' > "$T/s5"     # the whole ruleset is the marker
check_state "$T/s5"
printf 'omnid_m_zz\nrest\n' > "$T/s6" # marker at line start
check_state "$T/s6"
printf 'tail omnid_m_' > "$T/s7"      # marker at line end, no LF
check_state "$T/s7"
printf 'omnid_m\n' > "$T/s8"          # NEAR MISS: 7 of 8 bytes -> KEPT
check_state "$T/s8"
printf 'x omnid_m\ny\n' > "$T/s9"     # near miss mid-line -> KEPT
check_state "$T/s9"
printf 'omnid_\nm_\n' > "$T/s10"      # marker split across lines -> BOTH KEPT
check_state "$T/s10"
printf 'a\r\nb\r\n' > "$T/s11"        # CRLF: the CR is part of the terminator
check_state "$T/s11"
printf 'a\r' > "$T/s17"               # final lone CR: STAYS (no LF after)
check_state "$T/s17"
printf 'a\nb\r' > "$T/s18"           # final line keeps its CR
check_state "$T/s18"
printf 'a\r\r\n' > "$T/s19"          # ONE CR stripped, the inner CR stays
check_state "$T/s19"
printf '\r\n\r\n' > "$T/s20"         # CRLF-only: two empty lines
check_state "$T/s20"
printf '\r' > "$T/s21"               # lone CR: one line, kept with its CR
check_state "$T/s21"
printf 'x omnid_m_y\r\nkeep\r\n' > "$T/s22"  # CRLF + marker line dropped
check_state "$T/s22"
printf 'keep\nomnid_m_x' > "$T/s12"   # marker last line, no LF
check_state "$T/s12"
printf 'block omnid_m_inject\npass\n' > "$T/s13"
check_state "$T/s13"
printf '   \n\n\t\n' > "$T/s14"       # whitespace-only lines kept
check_state "$T/s14"
printf 'omnid_m_\n' > "$T/s15"        # the marker IS the whole line
check_state "$T/s15"
printf 'oMnid_m_\n' > "$T/s16"        # case: uppercase O -> KEPT (no marker)
check_state "$T/s16"
check_state "$T/empty"                 # no lines at all
check_state "$T/abc"

# --- the transaction-independence property ------------------------
# a ruleset and its marker-stripped control must hash IDENTICALLY
printf 'pass in quick proto tcp\npass quick from <omnid_m_dead0000beef> to <omnid_m_dead0000beef>\nblock all\n' > "$T/rules_m"
printf 'pass in quick proto tcp\nblock all\n' > "$T/rules_c"
h1=$($A statehash "$T/rules_m")
h2=$($A statehash "$T/rules_c")
h3=$(B statehash "$T/rules_m")
if [ "$h1" = "$h2" ] && [ "$h1" = "$h3" ]; then
    PASS=$((PASS+1))
else
    FAIL=$((FAIL+1)); echo "  FAIL(txn-indep): m='$h1' c='$h2' rust='$h3'"
fi

# --- a realistic 1000-line ruleset, markers every 10th line -------
awk 'BEGIN{
  for (i = 1; i <= 1000; i++) {
    if (i % 10 == 0) print "pass quick from <omnid_m_" i "> to <omnid_m_" i ">";
    else print "pass in on egress proto tcp from 10.0." i ".0/24 to any";
  }
}' > "$T/rules_big"
check_state "$T/rules_big"

# a long single line without LF (~8KB)
awk 'BEGIN{for(i=0;i<8000;i++)printf "x"}' > "$T/longline"
check_state "$T/longline"

# --- the recorded bounds (DIVERGENCES) -----------------------------
head -c 1048576 /dev/zero | tr '\0' 'a' > "$T/at_bound"       # 1 MiB: at bound
check_hash "$T/at_bound"
head -c 1048577 /dev/zero | tr '\0' 'a' > "$T/over_bound"     # +1: Ada rejects
check_diverge "$T/over_bound" sha256file hashfile
head -c 1048575 /dev/zero | tr '\0' 'a' > "$T/state_at"       # raw 1MiB-1, no LF
check_state "$T/state_at"
head -c 1048576 /dev/zero | tr '\0' 'a' > "$T/state_over"     # raw 1MiB
check_diverge "$T/state_over" statehash statehash

echo "sha256/statehash differential: PASS=$PASS FAIL=$FAIL"
[ "$FAIL" -eq 0 ]
