#!/usr/bin/env python3
"""Dynamic omnid log/status fixture for streaming-follow integration tests."""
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
server.listen(8)
log_poll = 0

with open(path + ".requests", "w") as log:
    while True:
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
        if req.get("op") == "log":
            log_poll += 1
            if log_poll == 3:
                # One daemon-restart blip: EOF without a JSON response.
                conn.close()
                continue
            lines = ["first event", "second \"event\""]
            if log_poll >= 4:
                lines.append("third event")
            response = {"ok": True, "lines": lines}
        elif req.get("op") == "status":
            response = {
                "ok": True,
                "pf_enabled": True,
                "committed_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "committed_comment": "fixture commit",
                "candidate_differs": False,
                "state_matches_live": True,
                "history_status": "present",
                "history_len": 2,
                "pending": {"seconds_remaining": 42, "txn_id": "t000000000042"},
            }
        else:
            response = {"ok": False, "stage": "fixture", "detail": "unexpected op"}
        wire = json.dumps(response, sort_keys=True, separators=(",", ":")) + "\n"
        conn.sendall(wire.encode("utf-8"))
        conn.close()
