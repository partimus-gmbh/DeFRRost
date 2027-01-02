# SPDX-License-Identifier: ISC
# Copyright (c) 2026 Robin Christ for partimus GmbH
"""
A BGP speaker that holds several TCP connections to one router, driven line by
line: a JSON object on stdin is a request, one line on stdout its answer.

{"do": "listen", "from": ADDRESS}    wait for connections of the router
{"do": "take", "from": ADDRESS, "name": NAME}   take one of them
{"do": "dial", "from": ADDRESS, "to": ADDRESS, "name": NAME}   open one
   both send the OPEN at once. "restarted": the Restart State bit.
   "slow": the KEEPALIVE that answers the router's OPEN waits for "confirm"
{"do": "called", "from": ADDRESS, "within": SECONDS}
   whether a connection of the router waits to be taken, or comes by then
{"do": "confirm", "name": NAME}
{"do": "announce", "name": NAME, "count": N}   N routes and End-of-RIB
{"do": "leave", "name": NAME, "how": HOW}
   "refused" sends a Cease/Connection Collision Resolution and closes, "closed"
   only closes, "reset" resets the TCP connection
{"do": "seen", "name": NAME}   what the router sent on it
"""

import json
import select
import socket
import struct
import sys
import threading

AS = 65020
OPEN, UPDATE, NOTIFICATION, KEEPALIVE = 1, 2, 3, 4


def message(kind, body=b""):
    return b"\xff" * 16 + struct.pack("!HB", 19 + len(body), kind) + body


def open_message(address, restarted):
    ipv4 = struct.pack("!BBHBB", 1, 4, 1, 0, 1)
    # restart time 120 s, IPv4 unicast with the forwarding state preserved
    flags = 0x8000 if restarted else 0
    graceful = struct.pack("!BBHHBB", 64, 6, flags | 120, 1, 1, 0x80)
    options = b"".join(bytes([2, len(cap)]) + cap for cap in (ipv4, graceful))
    return message(
        OPEN,
        struct.pack("!BHH4sB", 4, AS, 180, socket.inet_aton(address), len(options))
        + options,
    )


def updates(address, count):
    attrs = (
        bytes([64, 1, 1, 0])
        + bytes([64, 2, 4, 2, 1])
        + struct.pack("!H", AS)
        + bytes([64, 3, 4])
        + socket.inet_aton(address)
    )
    routes = [bytes([32, 10, 64, n >> 8, n & 255]) for n in range(count)]
    for start in range(0, count, 500):
        yield message(
            UPDATE,
            struct.pack("!HH", 0, len(attrs))
            + attrs
            + b"".join(routes[start : start + 500]),
        )
    yield message(UPDATE, bytes(4))


class Connection:
    def __init__(self, sock, address, request):
        self.sock = sock
        self.address = address
        self.slow = request.get("slow", False)
        self.seen = {"open": 0, "keepalive": 0, "notification": None, "end": False}
        self.left = False
        sock.sendall(open_message(address, request.get("restarted", False)))
        self.reader = threading.Thread(target=self.read, daemon=True)
        self.reader.start()

    def take(self, size):
        data = b""
        while len(data) < size:
            # never blocked in recv(): the kernel would keep the connection
            # open behind a close() until that returns
            while not select.select([self.sock], [], [], 0.05)[0]:
                if self.left:
                    raise EOFError
            more = self.sock.recv(size - len(data))
            if not more:
                raise EOFError
            data += more
        return data

    def read(self):
        try:
            while True:
                length, kind = struct.unpack("!HB", self.take(19)[16:])
                body = self.take(length - 19)
                if kind == OPEN:
                    self.seen["open"] += 1
                    if not self.slow:
                        self.say(message(KEEPALIVE))
                elif kind == KEEPALIVE:
                    self.seen["keepalive"] += 1
                elif kind == NOTIFICATION:
                    self.seen["notification"] = list(body[:2])
        except (EOFError, OSError):
            self.seen["end"] = True

    def say(self, data):
        # a router that has ended the connection shows in "seen"
        try:
            self.sock.sendall(data)
        except OSError:
            pass

    def leave(self, how):
        if how == "reset":
            self.left = True
            self.reader.join()
            self.sock.setsockopt(
                socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0)
            )
            self.sock.close()
            return
        if how == "refused":
            self.say(message(NOTIFICATION, bytes([6, 7])))
        # the end goes out behind what was sent. The reader goes on: a close()
        # with unread data would be a reset, which can overtake it
        try:
            self.sock.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def bound(address, port):
    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((address, port))
    return sock


def main():
    listeners, connections = {}, {}
    for line in sys.stdin:
        request = json.loads(line)
        do, name, address = (request.get(key) for key in ("do", "name", "from"))
        answer = {}
        if do == "listen":
            listeners[address] = bound(address, 179)
            listeners[address].listen(5)
        elif do == "take":
            listener = listeners.pop(address)
            if select.select([listener], [], [], 30)[0]:
                connections[name] = Connection(listener.accept()[0], address, request)
            else:
                answer = {"error": "the router opened no connection"}
            listener.close()
        elif do == "called":
            ready = select.select([listeners[address]], [], [], request["within"])
            answer = {"called": bool(ready[0])}
        elif do == "dial":
            sock = bound(address, 0)
            sock.settimeout(10)
            sock.connect((request["to"], 179))
            sock.settimeout(None)
            connections[name] = Connection(sock, address, request)
        elif do == "confirm":
            connections[name].say(message(KEEPALIVE))
        elif do == "announce":
            for update in updates(connections[name].address, request["count"]):
                connections[name].say(update)
        elif do == "leave":
            connections[name].leave(request["how"])
        elif do == "seen":
            answer = connections[name].seen
        else:
            answer = {"error": "unknown request"}
        print(json.dumps(answer), flush=True)


main()
