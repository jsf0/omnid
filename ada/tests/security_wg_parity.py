#!/usr/bin/env python3
import difflib
import sys
from pathlib import Path

oracle_path, ada_path, diff_path = sys.argv[1:4]
peer = 'lIv1tv67jUMiN6PpleDqUEVZkZ+ObJ7kVcyDtGEE1wA='
other = '2KvZx8oJm/QE+1AoQCUeypbUoT4lEVmEHTI4I3mRkzo='
psk_ops = [
    f'a.wg_peer_del wg0 {peer}',
    f'a.wg_peer_add wg0 {peer} psk=wg-psk ep=203.0.113.10:51820 aips=10.99.1.0/24,10.99.2.7/32 pka=25',
    f'a.wg_peer_descr wg0 {peer} dc1 uplink',
]
old_error = 'a.peeraddfail=err:wg set wg0 peer 2KvZx8oJ: harness-scripted failure'
new_error = 'a.peeraddfail=err:wg set wg0 peer lIv1tv67: harness-scripted failure'
other_add = f'a.wg_peer_add wg0 {other} psk=- ep=- aips=10.88.0.0/16 pka=-'

oracle_rows = Path(oracle_path).read_text().splitlines()
ada_rows = Path(ada_path).read_text().splitlines()

def strict_cases(rows):
    rest, selected = [], {}
    for row in rows:
        key = next((k for k in ('p.dup=', 'p.badpka=') if row.startswith(k)), None)
        if key is None:
            rest.append(row)
        else:
            selected[key] = row
    return rest, selected

oracle_rows, oracle_strict = strict_cases(oracle_rows)
ada_rows, ada_strict = strict_cases(ada_rows)
problems = []
if not ada_strict.get('p.dup=', '').endswith('aips: ["10.99.1.0/24"] }} }') or '10.99.2.7/32' in ada_strict.get('p.dup=', ''):
    problems.append('duplicate-peer result is not the fail-closed first-observation case')
if ada_strict.get('p.badpka=') != 'p.badpka=WgIfaceState { port: None, pubkey: None, peers: {} }':
    problems.append('malformed numeric WG text did not fail closed')
if '10.99.1.0/24", "10.99.2.7/32' not in oracle_strict.get('p.dup=', ''):
    problems.append('legacy duplicate-peer merge evidence is missing')
if 'pka: Some(25)' not in oracle_strict.get('p.badpka=', '') or 'pubkey: Some(' not in oracle_strict.get('p.badpka=', ''):
    problems.append('legacy malformed-number tolerance evidence is missing')
if 'a.clean=ok' not in ada_rows:
    problems.append('Ada clean result is missing')
elif ada_rows[ada_rows.index('a.clean=ok') - 3:ada_rows.index('a.clean=ok')] != psk_ops:
    problems.append('clean case does not perform the exact PSK update triple')
if 'a.clean=ok' not in oracle_rows:
    problems.append('oracle clean result is missing')
elif oracle_rows[oracle_rows.index('a.clean=ok') - 1] in psk_ops:
    problems.append('legacy oracle unexpectedly already reapplies PSK on clean')

def normalize(rows, is_ada):
    result = []
    psk_count = 0
    for i, row in enumerate(rows):
        if row in psk_ops:
            psk_count += 1
            continue
        if row == old_error or row == new_error:
            result.append('a.peeraddfail=<reviewed-first-peer-failure>')
            continue
        if not is_ada and row == other_add and i + 1 < len(rows) and rows[i + 1] == old_error:
            # In the remediated ordering the PSK peer fails first, so this
            # later add is not reached. No other deleted line is permitted.
            continue
        result.append(row)
    return result, psk_count

oracle_norm, oracle_psk = normalize(oracle_rows, False)
ada_norm, ada_psk = normalize(ada_rows, True)
if oracle_norm != ada_norm:
    problems.append('non-PSK-reapplication transcript lines differ')
if ada_psk <= oracle_psk:
    problems.append('no additional PSK-bearing peer reapplication occurred')
if new_error not in ada_rows or old_error not in oracle_rows:
    problems.append('reviewed first-peer add-failure errors are missing')
if problems:
    diff = '\n'.join(difflib.unified_diff(oracle_norm, ada_norm, fromfile=oracle_path, tofile=ada_path)) + '\n'
    Path(diff_path).write_text(diff)
    print('FAIL wg security divergence:', '; '.join(problems), f'— see {diff_path}')
    raise SystemExit(1)
print(f'PASS intentional WireGuard PSK-reapply and malformed-observation divergences ({ada_psk - oracle_psk} additional exact PSK operations)')
