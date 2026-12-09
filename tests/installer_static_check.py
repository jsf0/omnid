#!/usr/bin/env python3
from pathlib import Path

root = Path(__file__).resolve().parents[1]
install = (root / 'install.sh').read_text()
required = [
    'rebuild_child_tree /var/omnid _omnid:_omnid',
    'rebuild_child_tree /etc/omnid _omnid:_omnid',
    'resolv.conf.seed resolv.conf bgpd.conf',
    'trap rollback_on_exit EXIT',
    'rcctl check omnid',
    'rcctl check omnid_control',
    'ada/tests/control_client.py',
    'timeout 15 /usr/local/bin/omnid status',
]
missing = [x for x in required if x not in install]
forbidden = [
    'chown -R _omnid:_omnid /var/omnid /etc/omnid',
]
present = [x for x in forbidden if x in install]
if missing or present:
    print('FAIL installer-health-and-boundary', 'missing=', missing, 'forbidden=', present)
    raise SystemExit(1)
print('PASS installer-health-and-boundary')
