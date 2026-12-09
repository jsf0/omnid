#!/usr/bin/env python3
import sys
from pathlib import Path

oracle_path, ada_path = sys.argv[1:3]
keys = ('a.md5_reset_fail', 'a.md5_reset_err')

def load(path):
    rows = Path(path).read_text().splitlines()
    special = {}
    remaining = []
    for row in rows:
        matched = False
        for key in keys:
            prefix = key + '='
            if row.startswith(prefix):
                special[key] = row[len(prefix):]
                matched = True
                break
        if not matched:
            remaining.append(row)
    return remaining, special

oracle_rest, oracle = load(oracle_path)
ada_rest, ada = load(ada_path)
problems = []
if oracle_rest != ada_rest:
    problems.append('non-security transcript lines differ')
for key in keys:
    if oracle.get(key) != 'ok':
        problems.append(f'{key}: legacy oracle is not the expected success')
    if not ada.get(key, '').startswith('err:'):
        problems.append(f'{key}: remediated side did not return a detailed error')
if problems:
    print('FAIL bgpd security divergence:', '; '.join(problems))
    raise SystemExit(1)
print('PASS intentional BGP MD5 reset-failure security divergence')
