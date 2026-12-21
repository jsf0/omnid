#!/usr/bin/env python3
"""Admit only the intentional history-administration usage additions."""
import difflib
import sys
from pathlib import Path

ANCHOR = b"  omnid history                         list config revisions\n"
ADDITIONS = (
    b"  omnid history prune --keep N --archive DIR [--check]\n"
    b"  omnid history restore --archive DIR --replaced DIR\n"
)


def main() -> int:
    if len(sys.argv) != 3:
        raise SystemExit("usage: check_cli_usage_divergence.py REFERENCE ADA")
    reference = Path(sys.argv[1]).read_bytes()
    actual = Path(sys.argv[2]).read_bytes()
    if reference.count(ANCHOR) != 1:
        print("FAIL reference usage anchor is missing or repeated")
        return 1
    expected = reference.replace(ANCHOR, ANCHOR + ADDITIONS, 1)
    if actual != expected:
        print("FAIL CLI usage differs beyond the two exact administration lines")
        print("".join(difflib.unified_diff(
            [line.decode("utf-8", "replace") for line in expected.splitlines(keepends=True)],
            [line.decode("utf-8", "replace") for line in actual.splitlines(keepends=True)],
            fromfile="expected-usage",
            tofile="actual-usage",
        )), end="")
        return 1
    print("PASS intentional history-administration usage divergence")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
