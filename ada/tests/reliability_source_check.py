#!/usr/bin/env python3
"""Structural guards for daemon liveness and transaction durability fixes."""
from pathlib import Path

root = Path(__file__).resolve().parents[1]
daemon = (root / "src/omnid-daemon.adb").read_text()
txn = (root / "src/omnid-txn.adb").read_text()
store = (root / "src/omnid-store.adb").read_text()
event = (root / "src/omnid-event.adb").read_text()
privops = (root / "src/omnid-privops.adb").read_text()
problems = []
for needle, message in [
    ("Parent_Last_Activity := Sys.Monotonic_Ms", "parent RPC activity is not tracked"),
    ("Parent_Fresh_Window_Ms", "heartbeat is not freshness-gated"),
    ("Csys.C_Waitpid (Pid, Status, Csys.Wnohang)", "supervisor still has only a blocking wait"),
    ("PARENT_WATCHDOG", "watchdog has no distinct operator signal"),
    ("confirm/parent-liveness timer failed", "timer task failure is not fatal"),
    ("watcher task failed", "watcher task failure is not fatal"),
]:
    if needle not in daemon:
        problems.append(message)
if "if not Keep_Wal then\n         Cleanup_Wal (S, Txn);" not in txn:
    problems.append("Record_Deploy lacks conditional WAL retention")
commit = txn[txn.index("   function Commit\n"):txn.index("   function Confirm (S")]
pending_write = commit.find("St.Write_Pending (S, P)")
pending_cleanup = commit.find("Cleanup_Wal (S, Txt (D.Txn_Id))")
if pending_write < 0 or pending_cleanup < 0 or pending_write > pending_cleanup:
    problems.append("commit does not arm pending state before WAL cleanup")
if "Sys.Unlink_Durable (U (S.Pending_Path))" not in store:
    problems.append("pending clear is not durable")
if "the `let _ = rename` semantics" in event:
    problems.append("event rotation still suppresses rename failures")
if "Poisoned := True" not in privops or "channel poisoned after I/O failure" not in privops:
    problems.append("RPC I/O failures do not permanently poison the channel")
if problems:
    print("FAIL reliability source invariants:", "; ".join(problems))
    raise SystemExit(1)
print("PASS reliability source invariants")
