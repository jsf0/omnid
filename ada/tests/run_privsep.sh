#!/bin/sh
#  run_privsep.sh — the W4.2 differential: the Ada Omnid.Privsep port
#  (validators + validate + argv builders + the safe dispatch
#  subset) vs the VERBATIM Rust privsep.rs (the oracle mounts
#  sys.rs + crypto.rs + model.rs + privsep.rs by #[path]; the
#  spark-core feature is OFF, so model.rs uses its retained Rust
#  reference paths — the oracle IS the v1.x behavior).
#
#  * parity: byte-identical stdout over the whole corpus, with the
#    DIV.* lines excluded (see below)
#  * asserted L1 divergences (DIV.*): the Ada side runs the STRICT
#    PROVED grammar (Omnid.Net/Omnid.Valid/Omnid.Model, in-language)
#    and rejects the v1.x-liberal '+1.2.3.4' octet and '/024' plen
#    forms the Rust still accepts — the same liberty family as the
#    shipped endpoint grammar.  run_privsep.sh asserts each side's
#    expected value.
#
#  Safety: dispatch exercises ONLY read-only requests (pgrep probes,
#  pfctl -n / bgpd -n on fixture files, ifconfig lo0, resolv/iked
#  reads); the mutating halves are ported but never executed.  The
#  daemon is untouched (verified after every run).
T=$(cd "$(dirname "$0")" && pwd)
A=$(cd "$T/.." && pwd)
OUT="$T/out"
mkdir -p "$OUT"

echo "== building oracle (cargo --offline)"
(cd "$T/sys_oracle" && cargo build --release --offline) \
  > "$OUT/oracle-build.log" 2>&1 \
  || { echo "oracle build FAILED:"; tail -30 "$OUT/oracle-build.log"; exit 1; }

echo "== building Ada side (GNAT 16, gnatmake)"
sh "$A/build_r1.sh" > "$OUT/ada-build.log" 2>&1 \
  || { echo "Ada build FAILED:"; cat "$OUT/ada-build.log"; exit 1; }

PASS=0
FAIL=0

"$A/bin/w4_privsep_test" > "$OUT/ada-privsep.txt" 2> "$OUT/ada-privsep.err"
"$T/sys_oracle/target/release/sys_oracle" privsep \
  > "$OUT/oracle-privsep.txt" 2> "$OUT/oracle-privsep.err"

# the asserted divergences are excluded from the parity diff and
# checked per side below
grep -v '^DIV\.' "$OUT/oracle-privsep.txt" > "$OUT/oracle-privsep.f"
grep -v '^DIV\.' "$OUT/ada-privsep.txt" > "$OUT/ada-privsep.f"

if diff -u "$OUT/oracle-privsep.f" "$OUT/ada-privsep.f" \
     > "$OUT/diff-privsep.txt"; then
  echo "PASS parity [privsep]"
  PASS=$((PASS + 1))
else
  echo "FAIL parity [privsep] — see $OUT/diff-privsep.txt"
  FAIL=$((FAIL + 1))
fi

# the L1 divergences: oracle (v1.x liberal) accepts, Ada (strict
# proved grammar) rejects — four cases
DIV_OK=1
for CASE in 'DIV.vaddr.1' 'DIV.vprefix.1' 'DIV.vprefix.2' 'DIV.val.1'; do
  if grep -q "^$CASE=ok$" "$OUT/oracle-privsep.txt" \
    && grep -q "^$CASE=err$" "$OUT/ada-privsep.txt"; then
    echo "PASS divergence [$CASE: strict-core rejects, v1.x accepts]"
  else
    echo "FAIL divergence [$CASE]"
    DIV_OK=0
  fi
done
if [ "$DIV_OK" -eq 1 ]; then
  PASS=$((PASS + 1))
else
  FAIL=$((FAIL + 1))
fi

echo "== $PASS pass, $FAIL fail"
[ "$FAIL" -eq 0 ]
