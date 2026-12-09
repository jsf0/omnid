#!/usr/bin/env python3
"""W5.2 control-protocol fixture client; token is read from a file, never argv."""
import os
import socket
import sys

if len(sys.argv) < 5:
    raise SystemExit("usage: control_client.py SOCKET TOKEN-FILE NARGS OP [ARG ...]")

path, token_path = sys.argv[1:3]
nargs = int(sys.argv[3])
op = sys.argv[4]
args = sys.argv[5:5 + nargs]
if len(args) != nargs:
    raise SystemExit("not enough operation arguments")
with open(token_path, "rb") as f:
    token = f.read().strip()

def field(data):
    if isinstance(data, str):
        data = data.encode("utf-8")
    return str(len(data)).encode("ascii") + b":" + data + b","

def make_frame(token, op, args):
    expanded = []
    for arg in args:
        if isinstance(arg, str) and arg.startswith("@"):
            with open(arg[1:], "rb") as f:
                expanded.append(f.read())
        else:
            expanded.append(arg)
    return b"OMNID/1\n" + field(token) + field(op) + b"".join(field(a) for a in expanded) + b"END\n"

def read_exact(stream, count, cap):
    data = b""
    while len(data) < count:
        chunk = stream.read(count - len(data))
        if not chunk:
            raise SystemExit("truncated response frame")
        data += chunk
        if len(data) > cap:
            raise SystemExit("response too large")
    return data


def read_frame(stream, cap=16 * 1024 * 1024):
    """Read one complete response without waiting for stream EOF."""
    prefix = stream.read(len(b"OMNID/1\n"))
    if not prefix:
        return None
    if prefix != b"OMNID/1\n":
        raise SystemExit("bad response framing")
    consumed = len(prefix)
    fields = []
    while True:
        raw_len = b""
        while not raw_len.endswith(b":"):
            raw_len += read_exact(stream, 1, cap)
            consumed += 1
            if len(raw_len) > 9 or consumed > cap:
                raise SystemExit("bad response field length")
        digits = raw_len[:-1]
        if not digits.isdigit() or (len(digits) > 1 and digits.startswith(b"0")):
            raise SystemExit("noncanonical response field length")
        n = int(digits)
        consumed += n + 1
        if consumed > cap:
            raise SystemExit("response too large")
        value = read_exact(stream, n, cap)
        if read_exact(stream, 1, cap) != b",":
            raise SystemExit("truncated response field")
        fields.append(value)
        if len(fields) == 5:
            break
    if read_exact(stream, len(b"END\n"), cap) != b"END\n":
        raise SystemExit("bad response terminator")
    return fields

raw_path = os.environ.get("CONTROL_RAW")
if raw_path:
    with open(raw_path, "rb") as f:
        wire = f.read()
else:
    wire = make_frame(token, op, args)
expected_op = os.environ.get("CONTROL_OP", op)
client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
client.connect(path)
client.sendall(wire)
client.shutdown(socket.SHUT_WR)
stream = client.makefile("rb")
following = not raw_path and op == "log" and nargs == 4 and args[3] == "1"
max_frames = int(os.environ.get("CONTROL_MAX_FRAMES", "0"))
if max_frames < 0:
    raise SystemExit("CONTROL_MAX_FRAMES must be nonnegative")
frames = 0
while True:
    fields = read_frame(stream)
    if fields is None:
        raise SystemExit("response stream ended before a frame")
    outcome, response_op, code, stdout, stderr = fields
    if response_op.decode("ascii") != expected_op:
        raise SystemExit("response operation mismatch")
    if outcome not in (b"ok", b"error", b"deny", b"reject"):
        raise SystemExit("unknown response outcome")
    sys.stdout.buffer.write(stdout)
    sys.stderr.buffer.write(stderr)
    sys.stdout.buffer.flush()
    sys.stderr.buffer.flush()
    frames += 1
    exit_code = int(code)
    if exit_code != 0 or outcome in (b"deny", b"reject"):
        raise SystemExit(exit_code)
    if not following or (max_frames and frames >= max_frames):
        break
client.close()
raise SystemExit(0)
