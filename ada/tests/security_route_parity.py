#!/usr/bin/env python3
"""Admit only exact-destination and incomplete-observation route divergences."""
import sys
from pathlib import Path

oracle = Path(sys.argv[1]).read_text().splitlines()
ada = Path(sys.argv[2]).read_text().splitlines()
expected_new = {
    'get.iface': 'get.iface=absent',
    'get_line.iface': 'get_line.iface=absent',
    'a.mismatch': 'a.mismatch=err:route get 10.91.0.0/24: incomplete, failed, or mismatched route observation',
    'a.iface_renumber': 'a.iface_renumber=err:route get 10.90.0.0/24: incomplete, failed, or mismatched route observation',
    'a.removed': 'a.removed=err:route get 10.88.0.0/24: incomplete, failed, or mismatched route observation',
    'a.del_fail': 'a.del_fail=err:route get stub-fail.0.0.0/24: incomplete, failed, or mismatched route observation',
    'ver.ok': 'ver.ok=err:route get 10.85.0.0/24: incomplete, failed, or mismatched route observation',
    'ver.mismatch': 'ver.mismatch=err:route get 10.85.0.0/24: incomplete, failed, or mismatched route observation',
    'd.drift': 'd.drift=[{"actual":null,"desired":{"gateway":"127.0.1.1","interface":null},"prefix":"10.83.0.0/24"},{"actual":null,"desired":{"gateway":"127.0.1.1","interface":null},"prefix":"10.85.0.0/24"}]',
}
expected_old = {
    'get.iface': 'get.iface=present,gw=-,if=wg0,ifa=10.99.9.1',
    'get_line.iface': 'get_line.iface=:wg0:10.99.9.1',
    'a.mismatch': 'a.mismatch=ok',
    'a.iface_renumber': 'a.iface_renumber=ok',
    'a.removed': 'a.removed=ok',
    'a.del_fail': 'a.del_fail=err:route delete stub-fail.0.0.0/24: harness-scripted failure',
    'ver.ok': 'ver.ok=ok',
    'ver.mismatch': 'ver.mismatch=err:verify route 10.85.0.0/24: live gateway=Some("127.0.1.1") interface=lo1 != desired',
    'd.drift': 'd.drift=[{"actual":{"gateway":null,"if_address":null,"interface":"lo1"},"desired":null,"prefix":"10.82.0.0/24"},{"actual":null,"desired":{"gateway":"127.0.1.1","interface":null},"prefix":"10.83.0.0/24"}]',
}
removed_actions = {
    'a.route_del 10.91.0.0/24',
    'a.route_add 10.91.0.0/24 gw=127.0.1.1 iface=false',
    'a.route_del 10.90.0.0/24',
    'a.route_add 10.90.0.0/24 gw=10.99.9.1 iface=true',
    'a.route_del 10.88.0.0/24',
    'a.route_del stub-fail.0.0.0/24',
}
def select(rows, expected):
    rest, selected = [], {}
    for row in rows:
        if row in removed_actions:
            continue
        key = row.split('=', 1)[0]
        if key in expected:
            if key in selected:
                raise SystemExit(f'duplicate route case: {key}')
            selected[key] = row
        else:
            rest.append(row)
    return rest, selected

o_rest, o_selected = select(oracle, expected_old)
a_rest, a_selected = select(ada, expected_new)
problems = []
if o_rest != a_rest:
    problems.append('non-divergent route transcript lines differ')
if o_selected != expected_old:
    problems.append('legacy route oracle changed unexpectedly')
if a_selected != expected_new:
    problems.append('route fail-closed outcomes differ from the adjudicated set')
if not removed_actions <= set(oracle):
    problems.append('legacy route action evidence is missing')
if any(row in removed_actions for row in ada):
    problems.append('an action occurred after an incomplete observation')
if problems:
    print('FAIL route boundary divergences:', '; '.join(problems))
    raise SystemExit(1)
print('PASS intentional exact-destination and incomplete-observation route divergences')
