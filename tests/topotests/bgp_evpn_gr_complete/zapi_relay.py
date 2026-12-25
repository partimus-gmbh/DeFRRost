# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A relay between bgpd and zebra. A test runs it at a router, bgpd is started
with its socket (-z) and it connects to zebra's for each connection of bgpd.

usage: zapi_relay.py SOCKET ZEBRAS-SOCKET

It obeys the lines it reads from its standard input and answers "ok" to each:

  pass   carries everything both ways (so it starts)
  stall  reads nothing from bgpd: what bgpd sends fills the socket, then
         bgpd keeps it
  lose   reads what bgpd sends and throws it away: bgpd has sent it, zebra
         does not get it
  drop   closes every connection to both sides with what is under way, and
         carries what comes in new ones. zebra and bgpd run on.

What zebra sends is always carried. The relay ends with its standard input.
"""

import os
import select
import socket
import sys


def main(path, zserv):
    if os.path.exists(path):
        os.unlink(path)
    listener = socket.socket(socket.AF_UNIX)
    listener.bind(path)
    os.chmod(path, 0o777)
    listener.listen(8)
    # bgpd's end of each connection -> zebra's
    peers = {}
    mode = "pass"

    def close(client):
        peers.pop(client).close()
        client.close()

    print("ok", flush=True)
    while True:
        servers = {server: client for client, server in peers.items()}
        ready = [sys.stdin, listener] + list(servers)
        if mode != "stall":
            ready += list(peers)
        for sock in select.select(ready, [], [])[0]:
            if sock is sys.stdin:
                command = sys.stdin.readline().strip()
                if not command:
                    return
                mode = command
                if command == "drop":
                    for client in list(peers):
                        close(client)
                    mode = "pass"
                print("ok", flush=True)
                # the sockets of this round can be closed
                break
            if sock is listener:
                client, _ = listener.accept()
                server = socket.socket(socket.AF_UNIX)
                try:
                    server.connect(zserv)
                except OSError:
                    client.close()
                    server.close()
                    continue
                peers[client] = server
                continue
            client = sock if sock in peers else servers.get(sock)
            if client not in peers:
                continue
            other = peers[client] if sock is client else client
            try:
                data = sock.recv(65536)
                if data and not (sock is client and mode == "lose"):
                    other.sendall(data)
            except OSError:
                data = b""
            if not data:
                close(client)


if __name__ == "__main__":
    main(*sys.argv[1:])
