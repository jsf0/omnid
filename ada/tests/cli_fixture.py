#!/usr/bin/env python3
"""Two-connection omnid CLI fixture; replies from request op, never system state."""
import json
import os
import socket
import sys

path = sys.argv[1]
try:
    os.unlink(path)
except FileNotFoundError:
    pass
server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
server.bind(path)
server.listen(4)

def response(req):
    op = req.get("op", "")
    if op == "status":
        return {"ok": True, "pf_enabled": True, "committed_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "committed_comment": "fixture commit", "candidate_differs": False,
                "state_matches_live": True, "history_status": "present", "history_len": 2,
                "pending": {"seconds_remaining": 42, "txn_id": "t000000000042"}}
    if op == "history":
        return {"ok": True, "entries": [
            {"seq": 1, "txn_id": "t000000000001", "comment": "first"},
            {"seq": 22, "txn_id": "t000000000022", "comment": "second"}]}
    if op == "audit":
        return {"ok": True, "file_drift": True, "running_drift": False,
                "iface_drift": True, "wg_drift": False, "route_drift": False,
                "sysctl_drift": False, "dhcpd_drift": False, "unbound_drift": False,
                "bgpd_drift": False, "iked_drift": False, "resolver_drift": False,
                "adapters": {"interfaces": ["em0 changed"], "wireguard": [],
                             "routes": ["10.0.0.0/8 missing"], "dhcpd": [],
                             "unbound": []},
                "fixed": {"fixed": bool(req.get("fix", False))}}
    if op == "diff":
        return {"ok": True, "detail": "--- committed\n+++ candidate\n@@ -1 +1 @@\n-old\n+new\n"}
    if op == "log":
        return {"ok": True, "lines": ["first event", "second \"event\""]}
    if op == "debug_hash":
        return {"ok": True, "live_sha": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "recorded_sha": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "preimage": "pf=one\niface.em0=two\n"}
    if op == "check":
        return {"ok": False, "stage": "check", "detail": "fixture rejection",
                "revert": {"ok": False}}
    if op == "secret_ls":
        return {"ok": True, "secrets": [{"name": "alpha", "bytes": 3}]}
    if op == "commit":
        return {"ok": True, "txn_id": "t000000000042", "committed": True}
    if op == "rollback":
        return {"ok": True, "rolled_back": req.get("n", 0)}
    if op == "load":
        return {"ok": True, "loaded": True}
    return {"ok": True, "operation": op}

with open(path + ".requests", "w") as log:
    connections = int(os.environ.get("CLI_FIXTURE_CONNECTIONS", "2"))
    for _ in range(connections):
        conn, _ = server.accept()
        data = b""
        while not data.endswith(b"\n"):
            chunk = conn.recv(65536)
            if not chunk:
                break
            data += chunk
        req = json.loads(data.decode("utf-8").strip())
        log.write(json.dumps(req, sort_keys=True, separators=(",", ":")) + "\n")
        log.flush()
        wire = json.dumps(response(req), sort_keys=True, separators=(",", ":")) + "\n"
        conn.sendall(wire.encode("utf-8"))
        conn.close()
server.close()
