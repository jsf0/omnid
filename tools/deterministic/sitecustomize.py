"""Seed each Python process deterministically in golden test drivers.

A tiny persistent invocation counter gives successive processes different but
reproducible seeds. Drivers delete the counter before each record/replay run.
"""
import os
import random
import sys
from pathlib import Path

counter_text = os.environ.get("GOLDEN_COUNTER")
if counter_text:
    counter = Path(counter_text)
    try:
        index = int(counter.read_text().strip()) + 1
    except (FileNotFoundError, ValueError):
        index = 0
    counter.parent.mkdir(parents=True, exist_ok=True)
    counter.write_text(str(index) + "\n")
    random.seed(0x0B1D + index)
    trace = os.environ.get("GOLDEN_TRACE")
    if trace:
        with Path(trace).open("a") as trace_file:
            trace_file.write(f"{index} {sys.argv!r}\n")
