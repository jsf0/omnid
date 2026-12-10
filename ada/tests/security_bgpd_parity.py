#!/usr/bin/env python3
import sys
from pathlib import Path

oracle_path, ada_path = sys.argv[1:3]
keys = ('a.md5_reset_fail', 'a.md5_reset_err')
rollback_pair = ['a.svc_reload bgpd', 'a.neighbor_reset 203.0.113.10']

def load(path, strip_rollback=False):
    rows = Path(path).read_text().splitlines()
    if strip_rollback:
        # F27: after the already-recorded failed reset, Apply restores the
        # old artifact and makes exactly one old-config reload/reset pair.
        # Normalize that pair only; every other line remains differential.
        for key in keys:
            try:
                index = next(i for i, row in enumerate(rows)
                             if row.startswith(key + '='))
            except StopIteration as exc:
                raise ValueError(f'{path}: missing {key}') from exc
            if index < 2 or rows[index - 2:index] != rollback_pair:
                raise ValueError(
                    f'{path}: {key} lacks the exact F27 rollback pair')
            del rows[index - 2:index]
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

try:
    oracle_rest, oracle = load(oracle_path)
    ada_rest, ada = load(ada_path, strip_rollback=True)
except ValueError as exc:
    print('FAIL bgpd security divergence:', exc)
    raise SystemExit(1)

problems = []
if oracle_rest != ada_rest:
    problems.append('non-security transcript lines differ')
for key in keys:
    if oracle.get(key) != 'ok':
        problems.append(f'{key}: legacy oracle is not the expected success')
    ada_error = ada.get(key, '')
    if not ada_error.startswith('err:'):
        problems.append(f'{key}: remediated side did not return a detailed error')
    if 'previous artifact' not in ada_error or 'rotation remains pending' not in ada_error:
        problems.append(f'{key}: missing restored/pending rotation evidence')
if problems:
    print('FAIL bgpd security divergence:', '; '.join(problems))
    raise SystemExit(1)
print('PASS intentional BGP MD5 reset-failure security divergence '
      '(exact F27 rollback pairs normalized)')
