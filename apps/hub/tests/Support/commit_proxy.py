# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
"""A PostgreSQL proxy that forwards the first COMMIT and loses its reply. Plain TCP, for tests only.

usage: commit_proxy.py <upstream host or socket directory> <upstream port>   (prints the listening port)
"""

import socket
import sys
import threading

HOST, PORT = sys.argv[1], int(sys.argv[2])
dropped = threading.Event()


def upstream():
    if HOST.startswith("/"):
        connection = socket.socket(socket.AF_UNIX)
        connection.connect(f"{HOST}/.s.PGSQL.{PORT}")
        return connection
    return socket.create_connection((HOST, PORT))


def pipe(source, target, lose):
    try:
        while data := source.recv(65536):
            if lose.is_set() and source is not None and target is not None and lose.role == "server":
                break  # the server answered the COMMIT; the client never learns it
            if lose.role == "client" and b"COMMIT\x00" in data and not dropped.is_set():
                dropped.set()
                lose.other.set()
            target.sendall(data)
    except OSError:
        pass
    for end in (source, target):
        try:
            end.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


def serve(client):
    server = upstream()
    to_server, to_client = threading.Event(), threading.Event()
    to_server.role, to_server.other = "client", to_client
    to_client.role = "server"
    threading.Thread(target=pipe, args=(client, server, to_server), daemon=True).start()
    pipe(server, client, to_client)


listener = socket.create_server(("127.0.0.1", 0))
print(listener.getsockname()[1], flush=True)
while True:
    threading.Thread(target=serve, args=(listener.accept()[0],), daemon=True).start()
