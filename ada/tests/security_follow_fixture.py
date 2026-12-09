#!/usr/bin/env python3
import json
import os
import socket
import sys

path = sys.argv[1]
count = int(sys.argv[2])
try:
    os.unlink(path)
except FileNotFoundError:
    pass
server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
server.bind(path)
server.listen(8)
for i in range(1, count + 2):
    conn, _ = server.accept()
    data = b''
    while not data.endswith(b'\n'):
        chunk = conn.recv(65536)
        if not chunk:
            break
        data += chunk
    event = 'event-1' if i == count + 1 else f'event-{i}'
    wire = json.dumps({'ok': True, 'lines': [event]}, separators=(',', ':')) + '\n'
    conn.sendall(wire.encode())
    conn.close()
server.close()
