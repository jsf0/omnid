#!/usr/bin/env python3
from pathlib import Path

path = Path(__file__).resolve().parents[1] / 'src/omnid-event.adb'
text = path.read_text()
problems = []
if 'function Tail_Unlocked' not in text:
    problems.append('raw tail reader is not separated from its lock wrapper')
if 'Append_Lock.Acquire;\n      begin\n         Result := Tail_Unlocked' not in text:
    problems.append('tail read does not share the append/rotation lock')
if 'if N = 0 then\n         return (Ok => True' not in text:
    problems.append('zero-line tail does not return before file I/O')
if problems:
    print('FAIL event-tail-rotation-fence:', '; '.join(problems))
    raise SystemExit(1)
print('PASS event-tail-rotation-fence')
