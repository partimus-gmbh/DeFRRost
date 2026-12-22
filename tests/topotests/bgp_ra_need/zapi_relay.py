#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A relay between a daemon and zebra, which can lose the connection while both
run on.

    python3 zapi_relay.py LISTEN ZEBRA

It takes connections on the socket LISTEN and passes their octets to and from
zebra's socket ZEBRA. Two commands on its standard input, each answered with
its name on the standard output once it is done:

- "cut": every connection is closed, and a new one is refused
- "join": new connections are taken again

It ends when its standard input ends.
"""

import os
import selectors
import socket
import sys


class Relay:
    def __init__(self, listen, zebra):
        self.path, self.zebra = listen, zebra
        self.selector = selectors.DefaultSelector()
        self.listener = None
        # the other end of each socket
        self.other = {}

    def join(self):
        if os.path.exists(self.path):
            os.unlink(self.path)
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listener.bind(self.path)
        # the daemon does not run as root
        os.chmod(self.path, 0o666)
        self.listener.listen()
        self.selector.register(self.listener, selectors.EVENT_READ, self.accept)

    def cut(self):
        self.selector.unregister(self.listener)
        self.listener.close()
        os.unlink(self.path)
        while self.other:
            self.close(next(iter(self.other)))

    def accept(self, _):
        client, _ = self.listener.accept()
        zebra = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            zebra.connect(self.zebra)
        except OSError:
            zebra.close()
            client.close()
            return
        for one, other in ((client, zebra), (zebra, client)):
            self.other[one] = other
            self.selector.register(one, selectors.EVENT_READ, self.forward)

    def forward(self, sock):
        # closed by an event of the same round
        if sock not in self.other:
            return
        try:
            data = sock.recv(65536)
            if data:
                self.other[sock].sendall(data)
        except OSError:
            data = b""
        if not data:
            self.close(sock)

    def close(self, sock):
        for one in (sock, self.other[sock]):
            self.selector.unregister(one)
            del self.other[one]
            one.close()

    def command(self, stdin):
        line = stdin.readline().strip()
        if not line:
            sys.exit(0)
        {"cut": self.cut, "join": self.join}[line]()
        print(line, flush=True)

    def run(self):
        self.join()
        self.selector.register(sys.stdin, selectors.EVENT_READ, self.command)
        print("join", flush=True)
        while True:
            for key, _ in self.selector.select():
                key.data(key.fileobj)


if __name__ == "__main__":
    Relay(sys.argv[1], sys.argv[2]).run()
