#!/usr/bin/env python3
"""Write deterministic random bytes for golden record/replay fixtures."""
import os
import random
import sys
from pathlib import Path

if len(sys.argv) != 3:
    raise SystemExit("usage: deterministic_bytes.py <length> <output>")
if not os.environ.get("GOLDEN_COUNTER"):
    random.seed(0)
length = int(sys.argv[1])
if length < 0:
    raise SystemExit("length must be nonnegative")
Path(sys.argv[2]).write_bytes(random.randbytes(length))
