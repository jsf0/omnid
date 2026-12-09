#!/usr/bin/env python3
import difflib
import re
import sys
from pathlib import Path

oracle_path, ada_path, diff_path = sys.argv[1:4]
pattern = re.compile(r'^(d\.pfrules=output,code=0,sha=)([0-9a-f]{64})$')

def normalize(path):
    rows = Path(path).read_text().splitlines()
    result = []
    count = 0
    for row in rows:
        if row.startswith('d.pfrules='):
            match = pattern.fullmatch(row)
            if not match:
                raise ValueError(f'malformed live pf rules result in {path}: {row}')
            row = match.group(1) + '<live-state-hash>'
            count += 1
        result.append(row)
    if count != 1:
        raise ValueError(f'expected exactly one d.pfrules row in {path}, got {count}')
    return result

try:
    oracle = normalize(oracle_path)
    ada = normalize(ada_path)
except ValueError as exc:
    print(f'FAIL privsep live-hash normalization: {exc}')
    raise SystemExit(1)
if oracle != ada:
    diff = '\n'.join(difflib.unified_diff(oracle, ada, fromfile=oracle_path, tofile=ada_path)) + '\n'
    Path(diff_path).write_text(diff)
    print(f'FAIL parity [privsep] after live-hash normalization — see {diff_path}')
    raise SystemExit(1)
print('PASS parity [privsep] (live pf rules SHA normalized after shape checks)')
