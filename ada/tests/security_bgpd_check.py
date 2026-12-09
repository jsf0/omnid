#!/usr/bin/env python3
import sys
from pathlib import Path

values = {}
for raw in Path(sys.argv[1]).read_text().splitlines():
    if '=' in raw:
        key, value = raw.split('=', 1)
        values[key] = value
failed = False
expected = {'a.md5_rotation': 'ok'}
for key, wanted in expected.items():
    got = values.get(key)
    print(('PASS' if got == wanted else 'FAIL'), key, 'got=', got, 'want=', wanted)
    failed |= got != wanted
for key in ('a.md5_reset_fail', 'a.md5_reset_err'):
    got = values.get(key, '')
    ok = got.startswith('err:')
    print(('PASS' if ok else 'FAIL'), key, 'got=', got, 'want=err:<detail>')
    failed |= not ok
raise SystemExit(failed)
