#!/usr/bin/env python3
import re
import sys
from pathlib import Path

def peak(path):
    text = Path(path).read_text()
    match = re.search(r'^\s*(\d+)\s+maximum resident set size\s*$', text, re.M)
    if not match:
        print(f'FAIL missing-peak-rss in {path}')
        raise SystemExit(1)
    return int(match.group(1))

valid = peak(sys.argv[1])
malformed = peak(sys.argv[2])
allowed = valid + 4096
print(f'json-rss-valid-kib={valid} json-rss-malformed-kib={malformed} allowed={allowed}')
if malformed > allowed:
    print('FAIL malformed-json-heap-growth')
    raise SystemExit(1)
print('PASS malformed-json-bounded-heap')
