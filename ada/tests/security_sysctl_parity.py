#!/usr/bin/env python3
import sys
from pathlib import Path

oracle = Path(sys.argv[1]).read_text().splitlines()
ada = Path(sys.argv[2]).read_text().splitlines()
key = 'sl.seeded='
o_rest = [r for r in oracle if not r.startswith(key)]
a_rest = [r for r in ada if not r.startswith(key)]
o_case = [r for r in oracle if r.startswith(key)]
a_case = [r for r in ada if r.startswith(key)]
expected_old = 'sl.seeded=sysctl:kern.somaxconn=128,kern.definitelynotaknob999=<missing>,stub.err.x=<unmanaged>'
expected_new = 'sl.seeded=cannot observe sysctl stub.err.x'
problems = []
if o_rest != a_rest:
    problems.append('non-divergent sysctl transcript lines differ')
if o_case != [expected_old]:
    problems.append('legacy seeded-state oracle changed unexpectedly')
if a_case != [expected_new]:
    problems.append('unreadable unmanaged sysctl observation did not fail closed')
if problems:
    print('FAIL sysctl observation divergence:', '; '.join(problems))
    raise SystemExit(1)
print('PASS intentional sysctl unreadable-observation divergence')
