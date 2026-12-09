#!/usr/bin/env python3
import sys
from pathlib import Path

oracle = Path(sys.argv[1]).read_text().splitlines()
ada = Path(sys.argv[2]).read_text().splitlines()

def split_zero(rows):
    selected = [r for r in rows if r.startswith('t.zero=')]
    rest = [r for r in rows if not r.startswith('t.zero=')]
    return rest, selected

oracle_rest, oracle_zero = split_zero(oracle)
ada_rest, ada_zero = split_zero(ada)
problems = []
if oracle_rest != ada_rest:
    problems.append('non-zero-tail transcript lines differ')
if oracle_zero != ['t.zero=["2026-01-01T00:00:03Z crit  D fourth"]']:
    problems.append('legacy zero-tail oracle changed unexpectedly')
if ada_zero != ['t.zero=[]']:
    problems.append('remediated zero-tail result is not empty')
if problems:
    print('FAIL event zero-tail divergence:', '; '.join(problems))
    raise SystemExit(1)
print('PASS intentional event N=0 empty-tail security divergence')
