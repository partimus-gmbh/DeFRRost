#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Stands in for the bgpd of a neighbor that restarts: takes the port of ADDRESS as
soon as bgpd gives it up, so that the router's next dial finds it, and never
sends a route or an End-of-RIB. It ends with its stdin.

usage: peer.py ADDRESS AS (silent|open)

silent: it sends nothing, so a session does not get beyond the router's OPEN
open: it sends an OPEN with the restart and the forwarding state kept, for the
    unicast routes of the family of ADDRESS, and KEEPALIVEs
"""

import select
import socket
import struct
import sys
import threading
import time

OPEN, KEEPALIVE = 1, 4


def message(kind, body=b""):
    return b"\xff" * 16 + struct.pack("!HB", 19 + len(body), kind) + body


def open_message(asn, afi):
    family = struct.pack("!BBHBB", 1, 4, afi, 0, 1)
    graceful = struct.pack("!BBHHBB", 64, 6, 0x8000 | 120, afi, 1, 0x80)
    options = b"".join(bytes([2, len(cap)]) + cap for cap in (family, graceful))
    name = socket.inet_aton("10.0.0.99")
    head = struct.pack("!BHH4sB", 4, asn, 180, name, len(options))
    return message(OPEN, head + options)


def serve(sock, first):
    "One connection, until the router ends it."
    try:
        if first:
            sock.sendall(first)
        while True:
            ready, _, _ = select.select([sock], [], [], 5)
            if ready and not sock.recv(65536):
                return
            if first:
                sock.sendall(message(KEEPALIVE))
    except OSError:
        pass
    finally:
        sock.close()


def main():
    address, asn, mode = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    ipv6 = ":" in address
    listener = socket.socket(socket.AF_INET6 if ipv6 else socket.AF_INET)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    print("waiting", flush=True)
    while True:
        try:
            listener.bind((address, 179))
            listener.listen(5)
            break
        except OSError:
            if select.select([sys.stdin], [], [], 0)[0]:
                return
            time.sleep(0.01)
    print("listening", flush=True)
    first = open_message(asn, 2 if ipv6 else 1) if mode == "open" else b""
    while True:
        ready, _, _ = select.select([listener, sys.stdin], [], [])
        if sys.stdin in ready:
            return
        sock = listener.accept()[0]
        threading.Thread(target=serve, args=(sock, first), daemon=True).start()


main()
