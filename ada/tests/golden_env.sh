# shellcheck shell=sh
# Golden replay environment for the Ada r1 differential drivers.
GOLDEN_MODE=${GOLDEN_MODE:-replay}
GOLDEN_STORE=${GOLDEN_STORE:-$T/golden}
GOLDEN_REAL_DIR=${GOLDEN_REAL_DIR:-$T/pre-v2-bin}
export GOLDEN_MODE GOLDEN_STORE GOLDEN_REAL_DIR
mkdir -p "$GOLDEN_STORE"
