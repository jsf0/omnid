#!/usr/bin/env python3
import hashlib
import sys
from pathlib import Path

oracle = Path(sys.argv[1]).read_text().splitlines()
ada = Path(sys.argv[2]).read_text().splitlines()
key = 'sh.ok='
o_rest = [r for r in oracle if not r.startswith(key)]
a_rest = [r for r in ada if not r.startswith(key)]
o_case = [r for r in oracle if r.startswith(key)]
a_case = [r for r in ada if r.startswith(key)]
marker = 'pass quick from <omnid_m_dead0000beef> to <omnid_m_dead0000beef>\n'
ordinary = 'block drop out on egress\npass in quick proto tcp\n'
old_digest = hashlib.sha256(ordinary.encode()).hexdigest()
new_digest = hashlib.sha256((marker + ordinary).encode()).hexdigest()
problems = []
if o_rest != a_rest:
    problems.append('non-divergent PF transcript lines differ')
if o_case != [key + old_digest]:
    problems.append('legacy substring-filter hash does not match its preimage')
if a_case != [key + new_digest]:
    problems.append('exact-marker hash does not match its independently computed preimage')
if problems:
    print('FAIL PF marker-hash divergence:', '; '.join(problems))
    raise SystemExit(1)
print('PASS intentional PF exact-marker hash divergence')
