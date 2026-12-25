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
  hold NUMBER...
         carries everything but zebra's messages of these commands. It keeps
         them and sends them in one piece, in their order, when it passes.

The relay ends with its standard input.
"""

import os
import select
import socket
import struct
import sys

# length, marker, version, VRF and command of a message
HEADER = struct.Struct("!HBBIH")


def sort_out(data, commands):
    """The messages at the start of data that are carried, those of commands, and
    the rest: the start of a message that has not come whole."""
    carried, kept = b"", b""
    while len(data) >= HEADER.size:
        length, _, _, _, command = HEADER.unpack_from(data)
        if len(data) < length:
            break
        if command in commands:
            kept += data[:length]
        else:
            carried += data[:length]
        data = data[length:]
    return carried, kept, data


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
    commands = set()
    # bgpd's end -> the start of a message of zebra, and its messages kept back
    begun, held = {}, {}

    def close(client):
        peers.pop(client).close()
        begun.pop(client, None)
        held.pop(client, None)
        client.close()

    print("ok", flush=True)
    while True:
        servers = {server: client for client, server in peers.items()}
        ready = [sys.stdin, listener] + list(servers)
        if mode != "stall":
            ready += list(peers)
        for sock in select.select(ready, [], [])[0]:
            if sock is sys.stdin:
                words = sys.stdin.readline().split()
                if not words:
                    return
                command = mode = words[0]
                commands = {int(word) for word in words[1:]}
                if command == "pass":
                    for client, data in held.items():
                        client.sendall(data)
                    held.clear()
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
                if sock is client:
                    if data and mode != "lose":
                        other.sendall(data)
                elif data:
                    # whole messages: a hold can begin between any two
                    carried, kept, begun[client] = sort_out(
                        begun.get(client, b"") + data, commands
                    )
                    held[client] = held.get(client, b"") + kept
                    client.sendall(carried)
            except OSError:
                data = b""
            if not data:
                close(client)


if __name__ == "__main__":
    main(*sys.argv[1:])
