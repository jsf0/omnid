#!/usr/bin/env python3
"""Deterministic source invariants for daemon startup/signal/accept fixes."""
import re
import sys
from pathlib import Path

mode = sys.argv[1]
repo = Path(sys.argv[2] if len(sys.argv) > 2 else ".")
daemon = (repo / "ada/src/omnid-daemon.adb").read_text()
run_child = daemon[daemon.index("procedure Run_Child"):daemon.index("procedure Server_Parent")]
run = daemon[daemon.index("procedure Run is"):]
failures = []

if mode == "c3":
    lock = run_child.find("St.With_Lock")
    startup = run_child.find("procedure Startup")
    locked_body = run_child[startup:] if startup >= 0 else ""
    bind = locked_body.find("Proto.Bind_Unix")
    recovery = locked_body.find("Txn.Crash_Recovery")
    migrate = locked_body.find("St.Migrate")
    if startup < 0 or lock < 0:
        failures.append("startup has no store exclusion")
    if not (0 <= bind < recovery):
        failures.append("startup does not bind before recovery")
    if not (0 <= migrate < recovery):
        failures.append("migration is outside the startup exclusion")
elif mode == "c4":
    if "C_Sigprocmask" not in daemon and "Sigprocmask" not in daemon:
        failures.append("SIGTERM is not blocked across generation fork/publication")
    block = daemon.find("C_Sigprocmask")
    fork = daemon.find("Pid := Csys.C_Fork", block)
    publish = daemon.find("Server_Pid := Pid", fork)
    restore = daemon.find("C_Sigprocmask", publish)
    if not (0 <= block < fork < publish < restore):
        failures.append("signal block/fork/PID publication/restore ordering is wrong")
elif mode == "c6":
    accept = daemon[daemon.index("Proto.Accept_Unix (Listener)"):]
    if "C_Errno" not in accept:
        failures.append("accept failures do not inspect errno")
    if not re.search(r"Accept_Backoff|Accept_Failures|accept backoff", accept, re.IGNORECASE):
        failures.append("accept failures have no bounded backoff state")
    if not re.search(r"delay\s+(Accept_Backoff|Backoff)", accept):
        failures.append("accept failure path does not delay")
    if not re.search(r"EBADF|EINVAL", accept):
        failures.append("permanent accept descriptor errors are not handled")
else:
    raise SystemExit("unknown mode: " + mode)

if failures:
    for failure in failures:
        print("FAIL " + mode + ": " + failure)
    raise SystemExit(1)
print("PASS " + mode)
