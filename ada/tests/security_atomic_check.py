#!/usr/bin/env python3
import json
import sys
from pathlib import Path

path = Path(sys.argv[1])
try:
    value = json.loads(path.read_text())
    valid = isinstance(value.get('w'), int) and 1 <= value['w'] <= 8 \
        and isinstance(value.get('n'), int) and 1 <= value['n'] <= 200
except Exception as exc:
    print('FAIL atomic-final-content', type(exc).__name__)
    raise SystemExit(1)
leftovers = list(path.parent.glob(path.name + '.tmpnew-*'))
print(f'atomic-final-valid={valid} tmpnew-leftovers={len(leftovers)}')
if not valid or leftovers:
    raise SystemExit(1)
print('PASS atomic-final-content-and-cleanup')
