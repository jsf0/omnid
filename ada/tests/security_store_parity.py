#!/usr/bin/env python3
"""Permit only the documented store identity/schema fail-closed divergences."""
import sys
from pathlib import Path

oracle = Path(sys.argv[1]).read_text().splitlines()
ada = Path(sys.argv[2]).read_text().splitlines()

def records(rows):
    result, order, current = {}, [], None
    for row in rows:
        if row.startswith('s.') or row in ('start=store', 'end=store'):
            current = row.split('=', 1)[0]
            if current in result:
                raise SystemExit(f'duplicate store transcript key: {current}')
            result[current] = row
            order.append(current)
        elif current is not None:
            result[current] += '\n' + row
        else:
            raise SystemExit(f'unowned store transcript line: {row}')
    return result, order

expected_new = {
    's.append.hist1': 's.append.hist1=err',
    's.next_seq.after': 's.next_seq.after=1',
    's.hist.len': 's.hist.len=0',
    's.hist.blob': 's.hist.blob=err',
    's.index.bytes': 's.index.bytes=',
    's.append.hist2': 's.append.hist2=err',
    's.index2.bytes': 's.index2.bytes=',
    's.hist.comment2': 's.hist.comment2=err',
    's.append.after_poison': 's.append.after_poison=err',
    's.hist.after_poison_len': 's.hist.after_poison_len=err',
    's.pending.read': 's.pending.read=err',
    's.state.read': 's.state.read=err',
    's.migrate.legacy': 's.migrate.legacy=no',
    's.migrate.legacy.blob': 's.migrate.legacy.blob=err',
}
expected_old = {
    's.append.hist1': 's.append.hist1=ok',
    's.next_seq.after': 's.next_seq.after=2',
    's.hist.len': 's.hist.len=1',
    's.hist.blob': 's.hist.blob=ok,blob1',
    's.append.after_poison': 's.append.after_poison=ok',
    's.hist.after_poison_len': 's.hist.after_poison_len=1',
    's.pending.read': 's.pending.read=ok,99,t',
    's.state.read': 's.state.read=ok,tx1,2,0,1',
    's.migrate.legacy': 's.migrate.legacy=yes',
    's.migrate.legacy.blob': 's.migrate.legacy.blob=ok,legacy',
}
o, o_order = records(oracle)
a, a_order = records(ada)
changed = set(expected_new)
problems = []
if [k for k in o_order if k not in changed] != [k for k in a_order if k not in changed]:
    problems.append('non-divergent store record order differs')
for key in o_order:
    if key not in changed and (key not in a or o[key] != a[key]):
        problems.append(f'non-divergent store record differs: {key}')
for key, expected in expected_new.items():
    if a.get(key) != expected:
        problems.append(f'unexpected fail-closed result for {key}')
for key, expected in expected_old.items():
    if o.get(key) != expected:
        problems.append(f'legacy oracle changed for {key}')
if '"seq": 1' not in o.get('s.index.bytes', '') or '"txn_id": "deadbeef"' not in o['s.index.bytes'] or '"sha256": "x"' not in o['s.index.bytes']:
    problems.append('legacy first-history identity changed')
if '"txn_id": "beef02"' not in o.get('s.index2.bytes', '') or '"sha256": "y"' not in o['s.index2.bytes']:
    problems.append('legacy second-history identity changed')
if problems:
    print('FAIL store boundary divergences:', '; '.join(problems))
    raise SystemExit(1)
print('PASS intentional store identity/schema and legacy-config security divergences')
