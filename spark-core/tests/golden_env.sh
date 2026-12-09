# shellcheck shell=sh
# Deterministic record/replay environment for spark-core test drivers.
GOLDEN_MODE=${GOLDEN_MODE:-replay}
GOLDEN_STORE=${GOLDEN_STORE:-$PWD/tests/golden}
GOLDEN_REAL_DIR=${GOLDEN_REAL_DIR:-$PWD/tests/out}
GOLDEN_COUNTER=$PWD/tests/out/python-random.counter
PYTHONPATH="$PWD/../tools/deterministic${PYTHONPATH:+:$PYTHONPATH}"
RANDOM=30147
export GOLDEN_MODE GOLDEN_STORE GOLDEN_REAL_DIR GOLDEN_COUNTER PYTHONPATH RANDOM
mkdir -p "$GOLDEN_STORE" "$PWD/tests/out"
rm -f "$GOLDEN_COUNTER"
