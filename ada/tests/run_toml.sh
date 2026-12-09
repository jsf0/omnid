#!/bin/sh
#  run_toml.sh — the W4.7a TOML RENDER differential: the Ada
#  Omnid.Toml.Render port vs toml 0.8.23's to_string_pretty through
#  the VERBATIM model.rs (sys_oracle mode "toml").  Both sides build
#  the same corpus of Config records (no parsing — W4.7b) and print
#  the normalized render; the transcript is pure text, no fixture
#  roots and no timestamps — a direct byte diff.
T=$(cd "$(dirname "$0")" && pwd)
A=$(cd "$T/.." && pwd)
OUT="$T/out"
mkdir -p "$OUT"
. "$T/golden_env.sh"

echo "== building Ada side (GNAT 16, gnatmake)"
sh "$A/build_r1.sh" > "$OUT/ada-build.log" 2>&1 \
  || { echo "Ada build FAILED:"; cat "$OUT/ada-build.log"; exit 1; }

python3 "$T/../../tools/golden_oracle.py" sys_oracle toml "$T/toml_corpus.txt" \
  > "$OUT/oracle-toml.txt" 2> "$OUT/oracle-toml.err"
"$A/bin/w4_toml_test" "$T/toml_corpus.txt" \
  > "$OUT/ada-toml.txt" 2> "$OUT/ada-toml.err"

if [ ! -s "$OUT/oracle-toml.txt" ] || [ ! -s "$OUT/ada-toml.txt" ]; then
  echo "FAIL a side produced no output"
  cat "$OUT/oracle-toml.err" "$OUT/ada-toml.err"
  exit 1
fi

if diff -u "$OUT/oracle-toml.txt" "$OUT/ada-toml.txt" \
     > "$OUT/diff-toml.txt"; then
  L=$(wc -l < "$OUT/ada-toml.txt" | tr -d ' ')
  echo "PASS parity [toml] ($L lines)"
  exit 0
else
  echo "FAIL parity [toml] — see $OUT/diff-toml.txt"
  head -60 "$OUT/diff-toml.txt"
  exit 1
fi
