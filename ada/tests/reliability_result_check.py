#!/usr/bin/env python3
"""Acceptance checks for isolated omnid reliability fixtures."""
import json
import sys
from pathlib import Path

if len(sys.argv) != 3 or sys.argv[1] not in {"history", "event", "txn", "rpc"}:
    raise SystemExit("usage: reliability_result_check.py history|event|txn|rpc LOG")
mode, log = sys.argv[1], Path(sys.argv[2]).read_text()
problems = []
if mode == "history":
    expected = [
        "append-after-corrupt-ok=FALSE",
        "rollback-blob=ORIGINAL-ROLLBACK-BLOB",
        "history-ok-after=FALSE",
    ]
    for item in expected:
        if item not in log:
            problems.append(f"missing {item!r}")
elif mode == "event":
    if "rotation-raised=TRUE" not in log:
        problems.append("blocked rotation did not fail loudly")
    if "active-log-bytes=30" not in log:
        problems.append("active log changed despite failed rotation")
elif mode == "rpc":
    if "second-error=rpc: channel poisoned after I/O failure" not in log:
        problems.append("late RPC response was consumed instead of poisoning the channel")
    if "second-ms= 0" not in log:
        problems.append("poisoned RPC channel did not fail immediately")
else:
    quarantine = log.split("t.quarantine.nonregular", 1)
    if len(quarantine) != 2 or '"ok": false' not in quarantine[1].split("t.audit.pf_hash_unavailable", 1)[0]:
        problems.append("non-regular canonical path is still a silent quarantine no-op")
    section = log.split("t.audit.pf_hash_unavailable", 1)
    if len(section) != 2:
        problems.append("missing PF-hash audit result")
    else:
        audit = section[1].split("t.load.b", 1)[0]
        if '"ok": false' not in audit:
            problems.append("PF-hash failure still reports audit ok=true")
        if '"stage": "audit"' not in audit:
            problems.append("PF-hash failure is not attributed to audit")
    if '"ok": false' not in log.split("t.commit.confirm_overflow", 1)[-1]:
        problems.append("overflowing confirm interval was not rejected")
    if "t.confirm_overflow.pending_absent=true" not in log:
        problems.append("overflowing confirm interval left an armed timer")
    decoder = json.JSONDecoder()

    def result(tag):
        marker = f"t.{tag}\n"
        if marker not in log:
            problems.append(f"missing result {tag}")
            return {}
        return decoder.raw_decode(log.split(marker, 1)[1].lstrip())[0]

    for operation in ("diff", "status", "commit"):
        value = result(f"operator.{operation}.committed_error")
        if value.get("ok") is not False or value.get("stage") != "store":
            problems.append(f"committed read error did not stop {operation}")
        if "READ_NOT_UTF8" not in value.get("detail", ""):
            problems.append(f"committed read error not diagnosed by {operation}")
    if "t.operator.committed_error_preserved=true" not in log:
        problems.append("committed read error changed history or committed bytes")
    iked = result("operator.audit.iked")
    if iked.get("iked_drift") is not True or not iked.get("adapters", {}).get("iked"):
        problems.append("real IKE drift missing its summary flag")
if problems:
    print("FAIL reliability", mode, "-", "; ".join(problems))
    raise SystemExit(1)
print(f"PASS reliability {mode}")
