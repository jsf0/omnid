#!/bin/sh
# run_cabi.sh — the interop gate: a RUST main calling the proved SPARK
# core through the C ABI (the exact direction of the final hybrid),
# checked byte-for-byte against the verbatim Rust redact_secrets oracle
# over the whole corpus, plus rollback-index probes through the ABI.
set -e
cd "$(dirname "$0")/.."

mkdir -p tests/out
eval "$(alr -n printenv)"

#  1. Build the static library (auto-init embeds Ada elaboration).
gprclean -P libsparkcore.gpr -q >/dev/null 2>&1 || rm -rf obj-lib lib
gprbuild -P libsparkcore.gpr -q

#  2. Find the GNAT runtime to link against.
ADALIB=$(gnatls -v 2>/dev/null | grep -m1 adalib | awk '{print $1}')
GNATLIB=$(ls "$ADALIB"/libgnat*.so 2>/dev/null | head -1)
if [ -z "$GNATLIB" ]; then
    echo "run_cabi.sh: cannot locate libgnat under $ADALIB" >&2
    exit 1
fi

#  3a. Binder for a foreign main: adainit/adafinal + elaboration of all
#      core units (gnatbind -n over the C-API unit's closure).
gnatbind -n -o b_sparkcore.adb lib/omnid-capi.ali
gcc -c -O2 -fPIC b_sparkcore.adb -o tests/out/b_sparkcore.o
rm -f b_sparkcore.adb b_sparkcore.ali

#  3b. Build the Rust caller. Link order is explicit: binder unit,
#      then the core archive, then the GNAT runtime (dynamic).
rustc -O tests/rust_cabi_demo.rs -o tests/out/rust_cabi_demo \
    -C prefer-dynamic=no \
    -C link-arg="tests/out/b_sparkcore.o" \
    -C link-arg="-Llib" \
    -C link-arg="-l:libsparkcore.a" \
    -C link-arg="-L$ADALIB" \
    -C link-arg="-l:$(basename "$GNATLIB")" \
    -C link-arg="-Wl,-rpath,$ADALIB"

#  4. Oracle for comparison.
rustc -O tests/redact_ref.rs -o tests/out/redact_ref 2>/dev/null

PASS=0; FAIL=0
for f in tests/corpus/*.in; do
    name=$(basename "$f" .in)
    rc=$(./tests/out/rust_cabi_demo redact "$f" "tests/out/$name.cabi" 2>/dev/null); rc=$?
    ./tests/out/redact_ref "$f" "tests/out/$name.rs2"
    if cmp -s "tests/out/$name.cabi" "tests/out/$name.rs2"; then
        PASS=$((PASS+1))
    else
        FAIL=$((FAIL+1))
        echo "  FAIL (cabi): $name (rc=$rc)"
    fi
done
echo "cabi redact corpus: $PASS pass, $FAIL fail"

#  5. Rollback probes through the ABI vs the Rust oracle.
rustc -O tests/rollback_ref.rs -o tests/out/rollback_ref 2>/dev/null
PASS2=0; FAIL2=0
for spec in "5 0" "5 4" "5 5" "0 0" "3 18446744073709551615" "1000 9223372036854775808"; do
    set -- $spec
    cabi_out=$(./tests/out/rust_cabi_demo rbidx "$1" "$2")
    rs_out=$(./tests/out/rollback_ref "$1" "$2")
    if [ "$cabi_out" = "$rs_out" ]; then
        PASS2=$((PASS2+1))
    else
        FAIL2=$((FAIL2+1)); echo "  FAIL (cabi rbidx): len=$1 n=$2 cabi='$cabi_out' rust='$rs_out'"
    fi
done
echo "cabi rbidx probes: $PASS2 pass, $FAIL2 fail"

#  6. The VALID corpus through the C ABI: the same differential as
#     run_valid.sh, but the binary under test is the Rust main calling
#     omnid_valid_* through the C ABI (byte-compatible with the CLI
#     and the verbatim Rust oracle). Drives agreement cases AND the
#     L1 divergences through the exact interop direction the daemon
#     uses at runtime.
BIN=./tests/out/rust_cabi_demo sh tests/run_valid.sh
[ "$FAIL" -eq 0 ] && [ "$FAIL2" -eq 0 ]
