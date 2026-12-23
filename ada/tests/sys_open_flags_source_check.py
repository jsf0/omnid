#!/usr/bin/env python3
"""Focused MR-2 source regression for every Openat_Path open site."""
import re
import sys
from pathlib import Path

SOURCE = Path(__file__).resolve().parents[1] / "src" / "omnid-sys.adb"
text = SOURCE.read_text()
body = text.split("function Openat_Path", 1)[1].split("end Openat_Path;", 1)[0]
opens = re.findall(r"Csys\.C_Open(?:at)?\s*\(.*?\);", body, re.DOTALL)
failures = []
if len(opens) != 4:
    failures.append(f"expected four open sites, found {len(opens)}")
for index, statement in enumerate(opens, 1):
    if "Csys.O_Nonblock" not in statement:
        failures.append(f"open site {index} lacks O_NONBLOCK")
if "Csys.C_Fstat" not in body or "Csys.S_Ifdir" not in body:
    failures.append("intermediate directory checks were removed")
if failures:
    for failure in failures:
        print("FAIL", failure)
    sys.exit(1)
print("PASS all Openat_Path anchor/intermediate/final opens are nonblocking")
print("PASS intermediate directory checks retained")
