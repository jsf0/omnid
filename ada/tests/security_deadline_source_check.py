#!/usr/bin/env python3
from pathlib import Path

path = Path(__file__).resolve().parents[1] / 'src/omnid-sys.adb'
text = path.read_text()
problems = []
if 'Csys.C_Setpgid (Pid, Pid)' not in text:
    problems.append('parent does not establish the helper process group')
if 'Csys.C_Kill (Pid, Csys.Sigkill)' not in text:
    problems.append('deadline cleanup lacks direct-child kill fallback')
if problems:
    print('FAIL helper-deadline-process-group-race:', '; '.join(problems))
    raise SystemExit(1)
print('PASS helper-deadline-process-group-race')
