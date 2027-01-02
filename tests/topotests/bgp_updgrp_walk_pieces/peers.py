#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
usage: peers.py ROUTER AS

Many neighbors of ROUTER in one process, each a session from an address of its own.
Read from the standard input, one line each, answered with one line of JSON:

  open ADDRESS         a session from ADDRESS, True
  feed ADDRESS COUNT   the first COUNT routes from this neighbor, True
  change ADDRESS N     route N from this neighbor again, with another ORIGIN, True
  route ADDRESS N      route N from this neighbor, True
  withdraw ADDRESS N   route N is gone from this neighbor, True
  refresh ADDRESS N C  this neighbor asks for all routes again (RFC 7313), and C times more,
                       each time it was told N of them, True
  enough ADDRESS       it asks no more, True
  has ADDRESS N COUNT  how many of the COUNT routes from route N on this neighbor has
  stat                 of each session: up, the routes it has, whether End-of-RIB came,
                       how many it had when it was told of another ORIGIN first, how
                       many it was told since a refresh began (named, null: there is
                       none), whether it asked for one that did not begin yet, how often
                       one began, and how many it was told by the end of each (over)

What a refresh did not name is gone for the neighbor at its end.
"""

import json
import select
import socket
import struct
import sys
import time

MARKER = b"\xff" * 16
BASE = 0x0A000000
REFRESH, BORR, EORR = 0, 1, 2
# an EBGP neighbor is not told a MED that came from another one, but the ORIGIN
ORIGIN, CHANGED_ORIGIN = 0, 2


def message(kind, body):
    return MARKER + struct.pack("!HB", 19 + len(body), kind) + body


def nlri(n):
    return b"\x18" + struct.pack("!I", BASE + (n << 8))[:3]


def prefixes(octets):
    at = 0
    while at < len(octets):
        size = 1 + (octets[at] + 7) // 8
        yield octets[at : at + size]
        at += size


def attribute(flags, kind, value):
    return struct.pack("!BBB", flags, kind, len(value)) + value


class Session:
    def __init__(self, router, asn, address):
        self.router, self.asn, self.address = router, asn, address
        self.up = self.eor = False
        self.routes = set()
        self.changed = None
        # the routes since the refresh began, None: there is none
        self.named = None
        # ask again behind so many of them, so often, and whether the answer is awaited
        self.behind = self.more = 0
        self.asked = False
        self.begun = 0
        self.over = []
        self.connect()

    def connect(self):
        self.data = b""
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((self.address, 0))
        self.sock.connect((self.router, 179))
        capabilities = (
            b"\x01\x04\x00\x01\x00\x01"
            + b"\x02\x00"
            + b"\x46\x00"
            + b"\x41\x04"
            + struct.pack("!I", self.asn)
        )
        self.sock.sendall(
            message(
                1,
                struct.pack("!BHH", 4, self.asn, 0)
                + socket.inet_aton(self.address)
                + struct.pack("!BBB", len(capabilities) + 2, 2, len(capabilities))
                + capabilities,
            )
        )

    def announce(self, first, count, origin):
        attributes = (
            attribute(0x40, 1, bytes([origin]))
            + attribute(0x40, 2, struct.pack("!BBI", 2, 1, self.asn))
            + attribute(0x40, 3, socket.inet_aton(self.address))
        )
        out = []
        for at in range(first, first + count, 500):
            routes = b"".join(nlri(n) for n in range(at, min(first + count, at + 500)))
            out.append(
                message(2, struct.pack("!HH", 0, len(attributes)) + attributes + routes)
            )
        self.sock.sendall(b"".join(out))

    def withdraw(self, n):
        self.sock.sendall(
            message(2, struct.pack("!H", 4) + nlri(n) + struct.pack("!H", 0))
        )

    def refresh(self):
        self.asked = True
        self.sock.sendall(message(5, struct.pack("!HBB", 1, REFRESH, 1)))

    def refresh_marker(self, subtype):
        if subtype == BORR:
            self.named = set()
            self.asked = False
            self.begun += 1
        elif subtype == EORR:
            self.over.append(len(self.named))
            self.routes &= self.named
            self.named = None

    def update(self, body):
        withdrawn = struct.unpack_from("!H", body)[0]
        length = struct.unpack_from("!H", body, 2 + withdrawn)[0]
        at, end = 4 + withdrawn, 4 + withdrawn + length
        if len(body) == 4:
            self.eor = True
            return
        for route in prefixes(body[2 : 2 + withdrawn]):
            self.routes.discard(route)
            if self.named is not None:
                self.named.discard(route)
        origin = None
        while at < end:
            flags, kind = body[at], body[at + 1]
            if flags & 0x10:
                size, at = struct.unpack_from("!H", body, at + 2)[0], at + 4
            else:
                size, at = body[at + 2], at + 3
            if kind == 1:
                origin = body[at]
            at += size
        if origin == CHANGED_ORIGIN and self.changed is None:
            self.changed = len(self.routes)
        for route in prefixes(body[end:]):
            if self.named is not None:
                self.named.add(route)
            self.routes.add(route)
        if self.more and not self.asked and len(self.named or ()) >= self.behind:
            self.more -= 1
            self.refresh()

    def read(self):
        try:
            got = self.sock.recv(1 << 20)
        except ConnectionResetError:
            got = b""
        if not got and not self.up:
            # the router did not wait for this neighbor yet
            time.sleep(0.2)
            self.connect()
            return
        if not got:
            raise SystemExit("%s: the session ended" % self.address)
        self.data += got
        at = 0
        while len(self.data) - at >= 19:
            size, kind = struct.unpack_from("!HB", self.data, at + 16)
            if len(self.data) - at < size:
                break
            body = self.data[at + 19 : at + size]
            at += size
            if kind == 1:
                self.sock.sendall(message(4, b""))
            elif kind == 4:
                self.up = True
            elif kind == 2:
                self.update(body)
            elif kind == 5:
                self.refresh_marker(body[2])
            elif kind == 3:
                raise SystemExit("%s: a NOTIFICATION, %r" % (self.address, body))
        self.data = self.data[at:]


def main(router, asn):
    sessions = {}

    def answer(words):
        if words[0] == "open":
            sessions[words[1]] = Session(router, asn, words[1])
        elif words[0] == "feed":
            sessions[words[1]].announce(0, int(words[2]), ORIGIN)
        elif words[0] == "change":
            sessions[words[1]].announce(int(words[2]), 1, CHANGED_ORIGIN)
        elif words[0] == "route":
            sessions[words[1]].announce(int(words[2]), 1, ORIGIN)
        elif words[0] == "withdraw":
            sessions[words[1]].withdraw(int(words[2]))
        elif words[0] == "refresh":
            one = sessions[words[1]]
            one.behind, one.more = int(words[2]), int(words[3])
            one.refresh()
        elif words[0] == "enough":
            sessions[words[1]].more = 0
        elif words[0] == "has":
            first, count = int(words[2]), int(words[3])
            routes = sessions[words[1]].routes
            return sum(nlri(n) in routes for n in range(first, first + count))
        else:
            return {
                s.address: {
                    "up": s.up,
                    "routes": len(s.routes),
                    "eor": s.eor,
                    "changed": s.changed,
                    "named": None if s.named is None else len(s.named),
                    "asked": s.asked,
                    "begun": s.begun,
                    "over": s.over,
                }
                for s in sessions.values()
            }
        return True

    while True:
        ready, _, _ = select.select(
            [sys.stdin] + [s.sock for s in sessions.values()], [], []
        )
        by_socket = {s.sock: s for s in sessions.values()}
        for one in ready:
            if one is sys.stdin:
                line = sys.stdin.readline()
                if not line:
                    return
                print(json.dumps(answer(line.split())), flush=True)
            else:
                by_socket[one].read()


main(sys.argv[1], int(sys.argv[2]))
