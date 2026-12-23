#!/usr/bin/env python3
"""Record pre-v2.0 reference results and replay them without a reference build.

The caller supplies the reference program name and its arguments. Golden keys
include argv (with content hashes for file-input modes) and optional stdin.
Replay misses are hard failures. Output is byte-preserving via base64 JSON.
"""
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

if len(sys.argv) < 2 or not re.fullmatch(r"[A-Za-z0-9_-]+", sys.argv[1]):
    raise SystemExit("usage: golden_oracle.py <program> [args ...]")
program = sys.argv[1]
args = sys.argv[2:]
mode = os.environ.get("GOLDEN_MODE", "replay")
if mode not in ("record", "replay"):
    raise SystemExit("GOLDEN_MODE must be record or replay")
store_text = os.environ.get("GOLDEN_STORE")
if not store_text:
    raise SystemExit("GOLDEN_STORE is required")
store = Path(store_text)
store.mkdir(parents=True, exist_ok=True)
map_path = store / f"{program}.json"
stdin_data = sys.stdin.buffer.read() if os.environ.get("GOLDEN_STDIN") == "1" else None


def file_hash(path_text):
    data = Path(path_text).read_bytes()
    return f"sha256:{hashlib.sha256(data).hexdigest()}:{len(data)}"


def normalized_args():
    if program == "redact_ref":
        return [file_hash(args[0]), "<output-file>"]
    if program == "sha256_ref":
        return [file_hash(a) if Path(a).is_file() else a for a in args]
    if program == "omnid" and args and args[0] == "load":
        return [args[0], file_hash(args[1]), *args[2:]]
    if program == "sys_oracle" and args and args[0] in {"rpc", "toml"}:
        return [args[0], *(file_hash(a) if Path(a).is_file() else a for a in args[1:])]
    return args


key = json.dumps(
    {
        "args": normalized_args(),
        "stdin": None
        if stdin_data is None
        else f"sha256:{hashlib.sha256(stdin_data).hexdigest()}:{len(stdin_data)}",
    },
    sort_keys=True,
    separators=(",", ":"),
)


def load_map():
    if not map_path.exists():
        return {"version": 1, "program": program, "entries": {}}
    data = json.loads(map_path.read_text())
    if data.get("version") != 1 or data.get("program") != program:
        raise SystemExit(f"invalid golden map: {map_path}")
    return data


def emit(entry):
    sys.stdout.buffer.write(base64.b64decode(entry["stdout_b64"]))
    sys.stdout.buffer.flush()
    sys.stderr.buffer.write(base64.b64decode(entry["stderr_b64"]))
    sys.stderr.buffer.flush()
    file_output = entry.get("file_output")
    if file_output is not None:
        Path(args[file_output["arg"]]).write_bytes(
            base64.b64decode(file_output["data_b64"])
        )
    raise SystemExit(entry["exit"])


if mode == "replay":
    entries = load_map()["entries"]
    if key not in entries:
        print(f"golden replay miss: {map_path} key={key}", file=sys.stderr)
        raise SystemExit(97)
    emit(entries[key])

real_dir = os.environ.get("GOLDEN_REAL_DIR")
if not real_dir:
    raise SystemExit("GOLDEN_REAL_DIR is required in record mode")
real = Path(real_dir) / program
if not real.is_file():
    raise SystemExit(f"reference executable missing: {real}")
result = subprocess.run(
    [str(real), *args],
    input=stdin_data,
    capture_output=True,
    check=False,
)
entry = {
    "stdout_b64": base64.b64encode(result.stdout).decode("ascii"),
    "stderr_b64": base64.b64encode(result.stderr).decode("ascii"),
    "exit": result.returncode if result.returncode >= 0 else 128 - result.returncode,
}
if program == "redact_ref":
    entry["file_output"] = {
        "arg": 1,
        "data_b64": base64.b64encode(Path(args[1]).read_bytes()).decode("ascii"),
    }
data = load_map()
data["entries"][key] = entry
tmp = map_path.with_suffix(f".tmp.{os.getpid()}")
tmp.write_text(json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n")
tmp.replace(map_path)
emit(entry)
