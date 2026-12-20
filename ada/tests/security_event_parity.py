#!/usr/bin/env python3
import sys
from pathlib import Path

oracle = Path(sys.argv[1]).read_text().splitlines()
ada = Path(sys.argv[2]).read_text().splitlines()

def partition(rows):
    zero = [r for r in rows if r.startswith('t.zero=')]
    array_data = [r for r in rows if r.startswith('e.log=') and '"ev":"W46TEST6"' in r]
    rest = [r for r in rows if not r.startswith('t.zero=') and r not in array_data]
    return rest, zero, array_data

oracle_rest, oracle_zero, oracle_array = partition(oracle)
ada_rest, ada_zero, ada_array = partition(ada)
problems = []
if oracle_rest != ada_rest:
    problems.append('non-divergent transcript lines differ')
if oracle_zero != ['t.zero=["2026-01-01T00:00:03Z crit  D fourth"]']:
    problems.append('legacy zero-tail oracle changed unexpectedly')
if ada_zero != ['t.zero=[]']:
    problems.append('remediated zero-tail result is not empty')
expected_array = 'e.log={"data":[1,2],"ev":"W46TEST6","msg":"not an object","sev":"debug","ts":"TS"}'
if oracle_array != [expected_array]:
    problems.append('legacy non-object-data oracle changed unexpectedly')
if ada_array:
    problems.append('non-object event data was emitted')
if problems:
    print('FAIL event security divergences:', '; '.join(problems))
    raise SystemExit(1)
print('PASS intentional event N=0 and non-object-data security divergences')
