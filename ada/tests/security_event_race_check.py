#!/usr/bin/env python3
import json
import sys
from pathlib import Path

base = Path(sys.argv[1])
seen = set()
invalid = []
duplicates = []
lines = 0
for path in [base, *[Path(str(base) + f'.{i}') for i in range(1, 6)]]:
    if not path.exists():
        continue
    for number, raw in enumerate(path.read_text().splitlines(), 1):
        lines += 1
        try:
            item = json.loads(raw)
            key = (item['w'], item['n'])
        except Exception as exc:
            invalid.append((str(path), number, type(exc).__name__))
            continue
        if key in seen:
            duplicates.append(key)
        seen.add(key)
print(f'event-race lines={lines} unique={len(seen)} invalid={len(invalid)} duplicates={len(duplicates)}')
if invalid:
    print('invalid-examples=', invalid[:10])
if duplicates:
    print('duplicate-examples=', duplicates[:10])
if invalid or duplicates or lines != 1600 or len(seen) != 1600:
    raise SystemExit(1)
print('PASS concurrent-append-jsonl-integrity')
