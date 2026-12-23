#!/usr/bin/env python3
from pathlib import Path

root = Path(__file__).resolve().parents[1]
install = (root / 'install.sh').read_text()
required = [
    'rebuild_child_tree /var/omnid _omnid:_omnid "$_install_work/var.check"',
    'rebuild_child_tree /etc/omnid _omnid:_omnid "$_install_work/etc.check"',
    '_install_work=$(mktemp -d /tmp/omnid-install.XXXXXX)',
    'python3 tools/install_unbound_anchor.py /var/unbound/db/root.key _unbound',
    'pkg_add python || {',
    'resolv.conf.seed resolv.conf bgpd.conf',
    'trap rollback_on_exit EXIT',
    'rcctl check omnid',
    'rcctl check omnid_control',
    'ada/tests/control_client.py',
    'tools/history_retention.py',
    '/usr/local/libexec/omnid/history-retention',
    'timeout 15 /usr/local/bin/omnid status',
]
missing = [x for x in required if x not in install]
forbidden = [
    'chown -R _omnid:_omnid /var/omnid /etc/omnid',
    '/tmp/omnid-install-var.check',
    '/tmp/omnid-install-etc.check',
    'chown _unbound:_unbound /var/unbound/db/root.key',
    'unbound-anchor -a /var/unbound/db/root.key',
    'pkg_add python3',
]
present = [x for x in forbidden if x in install]
if missing or present:
    print('FAIL installer-health-and-boundary', 'missing=', missing, 'forbidden=', present)
    raise SystemExit(1)
print('PASS installer-health-and-boundary')
