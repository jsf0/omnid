#!/usr/bin/env python3
"""The 29-suite aggregator may not turn a failed suite into a PASS."""

import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
RUNALL = ROOT / "ada/tests/runall.sh"


def suites() -> list[str]:
    match = re.search(r"for s in (.*?); do", RUNALL.read_text(), re.DOTALL)
    if not match:
        raise AssertionError("runall suite inventory not found")
    names = match.group(1).replace("\\", " ").split()
    if len(names) != 29:
        raise AssertionError(f"expected 29 suites, found {len(names)}")
    return names


class RunallTest(unittest.TestCase):
    def invoke(self, first_body: str):
        with tempfile.TemporaryDirectory() as raw:
            base = pathlib.Path(raw)
            target = base / "tests"
            target.mkdir()
            shutil.copy(RUNALL, target / "runall.sh")
            for name in suites():
                body = first_body if name == "sys" else f'printf "%s\\n" "PASS {name}"'
                (target / f"run_{name}.sh").write_text(f"#!/bin/sh\n{body}\n")
            logs = base / "logs"
            logs.mkdir()
            env = dict(os.environ, TMPDIR=str(logs))
            return subprocess.run(
                ["sh", str(target / "runall.sh")], env=env,
                text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                timeout=30, check=False,
            )

    def test_exit_after_pass_is_failure(self):
        result = self.invoke('printf "%s\\n" "PASS early"; exit 7')
        self.assertNotEqual(result.returncode, 0, result.stdout)

    def test_fail_after_pass_is_failure(self):
        result = self.invoke('printf "%s\\n%s\\n" "PASS early" "FAIL late"')
        self.assertNotEqual(result.returncode, 0, result.stdout)

    def test_exactly_29_green_suites_pass(self):
        result = self.invoke('printf "%s\\n" "PASS sys"')
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(result.stdout.count(": PASS"), 29, result.stdout)
        self.assertIn("ALL-SUITES-GREEN", result.stdout)


if __name__ == "__main__":
    unittest.main()
