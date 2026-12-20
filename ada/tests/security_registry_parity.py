#!/usr/bin/env python3
"""Validate registry's intentional exact-PF-marker hash divergence."""
import hashlib
import re
import sys
from pathlib import Path

oracle = Path(sys.argv[1]).read_text().splitlines()
ada = Path(sys.argv[2]).read_text().splitlines()

def fields(rows):
    pre = next((r for r in rows if r.startswith('r.hashpre=')), None)
    digest = next((r for r in rows if r.startswith('r.hash=')), None)
    rest = [r for r in rows if not r.startswith(('r.hashpre=', 'r.hash='))]
    if pre is None or digest is None:
        raise SystemExit('missing registry hash evidence')
    pm = re.fullmatch(r'r.hashpre=Ok\("(.*)"\)', pre)
    dm = re.fullmatch(r'r.hash=Ok\("([0-9a-f]{64})"\)', digest)
    if not pm or not dm:
        raise SystemExit('malformed registry hash evidence')
    return rest, pm.group(1).replace('\\n', '\n'), dm.group(1)

o_rest, o_pre, o_hash = fields(oracle)
a_rest, a_pre, a_hash = fields(ada)
marker = 'pass quick from <omnid_m_empty00> to <omnid_m_empty00>\n'
expected_new_pf = hashlib.sha256(marker.encode()).hexdigest()
empty_hash = hashlib.sha256(b'').hexdigest()
problems = []
if o_rest != a_rest:
    problems.append('non-hash registry transcript lines differ')
if not o_pre.startswith(f'pf={empty_hash}\n'):
    problems.append('legacy PF state is not the empty preimage')
if not a_pre.startswith(f'pf={expected_new_pf}\n'):
    problems.append('new PF state does not hash the exact legacy marker line')
if re.sub(r'^pf=[0-9a-f]{64}', 'pf=<pf>', o_pre) != re.sub(r'^pf=[0-9a-f]{64}', 'pf=<pf>', a_pre):
    problems.append('registry preimages differ beyond the PF digest')
if hashlib.sha256(o_pre.encode()).hexdigest() != o_hash:
    problems.append('legacy overall hash does not match its own preimage')
if hashlib.sha256(a_pre.encode()).hexdigest() != a_hash:
    problems.append('new overall hash does not match its own preimage')
if problems:
    print('FAIL registry hash divergence:', '; '.join(problems))
    raise SystemExit(1)
print('PASS intentional registry exact-PF-marker hash divergence')
