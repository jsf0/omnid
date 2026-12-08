#!/usr/bin/env python3
import json
import sys

records = {}
with open(sys.argv[1], encoding="utf-8") as source:
    for raw in source:
        tag, wire = raw.rstrip("\n").split("=", 1)
        records[tag] = json.loads(wire)

expected = {"rollback.string", "rollback.negative", "rollback.float", "rollback.bool",
            "confirm.string", "unknown", "secrets.empty", "secrets.two",
            "secret.badname", "config.redacted"}
assert set(records) == expected, (set(records), expected)
for tag in sorted(t for t in records if t.startswith("rollback.")):
    r = records[tag]
    assert r["ok"] is False and r["stage"] == "rollback"
    assert "non-negative integer" in r["detail"]
r = records["confirm.string"]
assert r["ok"] is False and r["stage"] == "confirm"
assert records["unknown"] == {"detail": 'unknown op "frobnicate"',
                              "ok": False, "stage": "dispatch"}
assert records["secrets.empty"] == {"ok": True, "secrets": []}
assert records["secrets.two"] == {"ok": True, "secrets": [
    {"bytes": 5, "name": "alpha"}, {"bytes": 3, "name": "zeta"}]}
assert records["secret.badname"]["ok"] is False
assert records["secret.badname"]["stage"] == "secret"
config = records["config.redacted"]
assert config["ok"] is True and config["candidate"] == ""
assert "<redacted>" in config["committed"]
assert "SECRET-MUST-NOT-PRINT" not in json.dumps(config)
