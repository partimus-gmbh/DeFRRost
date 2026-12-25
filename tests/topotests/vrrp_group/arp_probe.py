#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Who answers for an address, at every moment.

"ask DEV IP" broadcasts ten ARP requests for IP each second, each one for
another host of the /24. "sent DEV IP" sees the ARP replies for IP that this
node itself hands to DEV, from which of its devices ever they come. The host
in the reply tells which request it is for. So two routers with one virtual MAC
can be told apart. Both print one JSON object a frame until their stdin ends.
"""

import json
import select
import socket
import struct
import sys
import time

INTERVAL = 0.1
# the hosts asked for: none of them exists
FIRST, HOSTS = 110, 140
ETH_ARP = 0x0806


def show(**kw):
    print(json.dumps(kw), flush=True)


def ask(sock, dev, ip):
    with open("/sys/class/net/%s/address" % dev, encoding="ascii") as f:
        mac = bytes.fromhex(f.read().strip().replace(":", ""))
    count, due = 0, time.monotonic()
    while not select.select([sys.stdin], [], [], max(0, due - time.monotonic()))[0]:
        host = FIRST + count % HOSTS
        arp = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1)
        arp += mac + ip[:3] + bytes([host]) + bytes(6) + ip
        # the reply can be on its way before send() is back
        now = time.time()
        sock.send(b"\xff" * 6 + mac + struct.pack("!H", ETH_ARP) + arp)
        show(time=now, host=host)
        count += 1
        due += INTERVAL


def sent(sock, ip):
    show(ready=True)
    while True:
        ready = select.select([sock, sys.stdin], [], [])[0]
        if sock in ready:
            try:
                frame, addr = sock.recvfrom(2048)
            except OSError:
                # the device went down: the socket goes on when it is up again
                continue
            arp = frame[14:]
            if addr[2] != socket.PACKET_OUTGOING or len(arp) < 28:
                continue
            if arp[6:8] == b"\0\2" and arp[14:18] == ip:
                show(time=time.time(), host=arp[27])
        elif sys.stdin in ready:
            break


if __name__ == "__main__":
    MODE, DEV, IP = sys.argv[1], sys.argv[2], socket.inet_aton(sys.argv[3])
    # a socket of one protocol does not see what its own node sends
    SOCK = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    SOCK.bind((DEV, 0 if MODE == "sent" else ETH_ARP))
    if MODE == "ask":
        ask(SOCK, DEV, IP)
    else:
        sent(SOCK, IP)
