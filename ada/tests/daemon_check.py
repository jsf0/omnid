#!/usr/bin/env python3
import hashlib
import json
import sys

records = {}
with open(sys.argv[1], encoding="utf-8") as source:
    for raw in source:
        tag, wire = raw.rstrip("\n").split("=", 1)
        assert tag not in records, tag
        records[tag] = json.loads(wire)

expected = {"rollback.string", "rollback.negative", "rollback.float", "rollback.bool",
            "confirm.string", "unknown", "secrets.empty", "secrets.two",
            "secret.badname", "config.redacted", "config.native", "diff.native",
            "config.invalid", "diff.invalid", "config.unreadable"}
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
document = "AS 65010\nneighbor 203.0.113.10 {\n    tcp md5sig key deadbeef\n}\n"
comment = "# candidate-only native comment\n"


def marker(text):
    return f"<native-sha256:{hashlib.sha256(text.encode()).hexdigest()}>"


native = records["config.native"]
diff = records["diff.native"]
assert native["ok"] is True
assert diff["ok"] is True and diff["changed"] is True
for key, text in (("committed", document), ("candidate", document + comment)):
    assert marker(text) in native[key], key
    assert marker(text) in diff["detail"], key
for response in (native, diff):
    display = json.dumps(response)
    for token in ("deadbeef", "tcp md5sig", comment.strip()):
        assert token not in display, "native source appeared in operator display"
for tag, stage in (("config.invalid", "redact"), ("diff.invalid", "parse"),
                   ("config.unreadable", "store")):
    response = records[tag]
    assert response["ok"] is False and response["stage"] == stage, tag
    assert "invalid fixture" not in response["detail"], tag

print(f"PASS integration [daemon] ({len(records)} dispatch checks)")
