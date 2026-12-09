#!/bin/sh
# Generated-code regression: Ct_Equal must not contain conditional
# not-equal branches fed by token bytes or lengths. Keep the functional
# differential in run_auth.sh as the correctness oracle.
set -e
cd "$(dirname "$0")/.."
alr -n build >/dev/null
mkdir -p tests/out
objdump -d --disassemble=omnid__auth__ct_equal bin/omnid_core \
  > tests/out/auth-ct-equal.asm
python3 - tests/out/auth-ct-equal.asm <<'PY'
import re
import sys
from pathlib import Path
text = Path(sys.argv[1]).read_text()
bad = [line for line in text.splitlines() if re.search(r'\bjne\b', line)]
if bad:
    print('FAIL: Ct_Equal contains conditional not-equal branches:')
    print('\n'.join(bad))
    raise SystemExit(1)
print('PASS: Ct_Equal generated code has no conditional not-equal branches')
PY
