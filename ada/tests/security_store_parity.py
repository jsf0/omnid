#!/usr/bin/env python3
"""Permit only the intentional corrupt-history fail-closed divergence."""
import sys
from pathlib import Path

oracle = Path(sys.argv[1]).read_text().splitlines()
ada = Path(sys.argv[2]).read_text().splitlines()
prefixes = ("s.append.after_poison=", "s.hist.after_poison_len=")

def split(rows):
    selected = [r for r in rows if r.startswith(prefixes)]
    rest = [r for r in rows if not r.startswith(prefixes)]
    return rest, selected

oracle_rest, oracle_selected = split(oracle)
ada_rest, ada_selected = split(ada)
problems = []
if oracle_rest != ada_rest:
    problems.append("non-history transcript lines differ")
if oracle_selected != [
    "s.append.after_poison=ok",
    "s.hist.after_poison_len=1",
]:
    problems.append("legacy corrupt-history oracle changed unexpectedly")
if ada_selected != [
    "s.append.after_poison=err",
    "s.hist.after_poison_len=err",
]:
    problems.append("corrupt history is not rejected without resetting the index")
if problems:
    print("FAIL store corrupt-history divergence:", "; ".join(problems))
    raise SystemExit(1)
print("PASS intentional corrupt-history fail-closed divergence")
