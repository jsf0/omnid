#!/usr/bin/env python3
from pathlib import Path

path = Path('/root/omnid/ada/src/omnid-sys.adb') if Path('/root/omnid/ada/src/omnid-sys.adb').exists() else Path(__file__).resolve().parents[1] / 'src/omnid-sys.adb'
text = path.read_text()
old_read = 'Slot : constant Interfaces.Unsigned_64 := Tmpnew_Counter'
old_write = 'Tmpnew_Counter := Slot + 1'
if old_read in text and old_write in text:
    print('FAIL tmpnew-counter-is-two-statement-read-write')
    raise SystemExit(1)
if 'Tmpnew_Lock.Next (Slot)' not in text:
    print('FAIL tmpnew-counter-lacks-single-protected-fetch-add')
    raise SystemExit(1)
print('PASS tmpnew-counter-single-protected-fetch-add')
