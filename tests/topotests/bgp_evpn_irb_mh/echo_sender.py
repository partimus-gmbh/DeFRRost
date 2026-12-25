#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
echo_sender.py ADDRESS SECONDS: ten ICMP echo requests a second to an
IPv4 or IPv6 address, and what came back, as one JSON object: sent (a
number), lost (the sequence numbers without a reply) and duplicates.

Not ping: ping marks its packets as a confirmation of the next hop
(MSG_CONFIRM). Between the namespaces of one kernel the mark stays on the
packet, and the router that forwards it confirms its own neighbor entry
with it. That entry is then not probed. Behind a wire it would be.
"""

import json
import os
import select
import socket
import struct
import sys
import time

INTERVAL = 0.1
# How long the last request may wait for its reply.
GRACE = 2


def checksum(data):
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    total = (total >> 16) + (total & 0xFFFF)
    return ~(total + (total >> 16)) & 0xFFFF


def request(ipv6, ident, seq):
    "The kernel fills in the checksum of ICMPv6, not that of ICMP."
    if ipv6:
        return struct.pack("!BBHHH", 128, 0, 0, ident, seq)
    head = struct.pack("!BBHHH", 8, 0, 0, ident, seq)
    return struct.pack("!BBHHH", 8, 0, checksum(head), ident, seq)


def main():
    target, count = sys.argv[1], round(float(sys.argv[2]) / INTERVAL)
    ipv6 = ":" in target
    if ipv6:
        sock = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
    else:
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    ident = os.getpid() & 0xFFFF
    replies = {}
    sent = 0
    start = last = time.monotonic()
    while True:
        due = start + sent * INTERVAL if sent < count else last + GRACE
        left = due - time.monotonic()
        if left <= 0:
            if sent == count:
                break
            sent += 1
            last = time.monotonic()
            try:
                sock.sendto(request(ipv6, ident, sent), (target, 0))
            except OSError:
                # an error of the path, the request counts as lost
                pass
            continue
        if sent == count and len(replies) == count:
            break
        if not select.select([sock], [], [], left)[0]:
            continue
        data, peer = sock.recvfrom(2048)
        if not ipv6:
            data = data[(data[0] & 0xF) * 4 :]
        kind, _, _, got, seq = struct.unpack_from("!BBHHH", data)
        if kind == (129 if ipv6 else 0) and got == ident and peer[0] == target:
            replies[seq] = replies.get(seq, 0) + 1
    print(
        json.dumps(
            {
                "sent": sent,
                "lost": [n for n in range(1, count + 1) if n not in replies],
                "duplicates": sum(replies.values()) - len(replies),
            }
        )
    )


if __name__ == "__main__":
    main()
