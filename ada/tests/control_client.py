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

def read_frame(sock, cap=16 * 1024 * 1024):
    data = b""
    while True:
        chunk = sock.recv(65536)
        if not chunk:
            break
        data += chunk
        if len(data) > cap:
            raise SystemExit("response too large")
    return data

def parse_frame(data):
    if not data.startswith(b"OMNID/1\n") or not data.endswith(b"END\n"):
        raise SystemExit("bad response framing")
    pos = len(b"OMNID/1\n")
    fields = []
    while pos < len(data) - 4:
        colon = data.find(b":", pos, pos + 9)
        if colon < 0:
            raise SystemExit("bad response field length")
        raw_len = data[pos:colon]
        if not raw_len.isdigit() or (len(raw_len) > 1 and raw_len.startswith(b"0")):
            raise SystemExit("noncanonical response field length")
        n = int(raw_len)
        start = colon + 1
        end = start + n
        if end >= len(data) or data[end:end + 1] != b",":
            raise SystemExit("truncated response field")
        fields.append(data[start:end])
        pos = end + 1
    if data[pos:] != b"END\n" or len(fields) != 5:
        raise SystemExit("wrong response field set")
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
fields = parse_frame(read_frame(client))
client.close()
outcome, response_op, code, stdout, stderr = fields
if response_op.decode("ascii") != expected_op:
    raise SystemExit("response operation mismatch")
if outcome not in (b"ok", b"error", b"deny", b"reject"):
    raise SystemExit("unknown response outcome")
sys.stdout.buffer.write(stdout)
sys.stderr.buffer.write(stderr)
sys.stdout.buffer.flush()
sys.stderr.buffer.flush()
raise SystemExit(int(code))
