#!/bin/sh
# History-retention helper: synthetic only, with private roots and no daemon.
set -eu
T=$(CDPATH='' cd -- "$(dirname "$0")" && pwd)
R=$(CDPATH='' cd -- "$T/../.." && pwd)
python3 "$R/tools/history_retention.py" --help >/dev/null
python3 "$T/test_history_retention.py"
echo "PASS history retention [prune/restore, crash recovery, tamper, paths, locks, root boundary]"
