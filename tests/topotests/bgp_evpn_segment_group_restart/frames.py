#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The frames of the hosts, from the sender to the leaves.

frames.py send INTERFACE DESTINATION...
    A UDP packet to each destination, an IPv4 or an IPv6 address, every 20 ms,
    each round from another source port, with the number of the round.
frames.py receive FILE
    The VXLAN packets that come to any address of this node, one line each:
    the time, the VTEP, the VNI, the source and the destination of the packet
    in it and its round.
"""

import itertools
import socket
import struct
import sys
import time

PORT = 7000
VXLAN_PORT = 4789
# linux/in.h: a struct in_pktinfo comes with each packet
IP_PKTINFO = 8
ETHERNET = 14
UDP = 8
# by EtherType: the family, the header's length, where the protocol is and where
# the addresses begin
HEADERS = {
    b"\x08\x00": (socket.AF_INET, 20, 9, 12),
    b"\x86\xdd": (socket.AF_INET6, 40, 6, 8),
}


def send(interface, destinations):
    "Until the process ends."
    socks = {socket.AF_INET: [], socket.AF_INET6: []}
    for family, port in itertools.product(socks, range(PORT, PORT + 32)):
        sock = socket.socket(family, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, interface.encode())
        if family == socket.AF_INET6:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        sock.bind(("", port))
        socks[family].append(sock)
    turn = 0
    while True:
        for destination in destinations:
            family = socket.AF_INET6 if ":" in destination else socket.AF_INET
            sock = socks[family][turn % len(socks[family])]
            try:
                sock.sendto(b"%d" % turn, (destination, PORT))
            except OSError:
                # no route or neighbor at the moment: the packet is lost
                pass
        turn += 1
        time.sleep(0.02)


def receive(path):
    "Until the process ends."
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.IPPROTO_IP, IP_PKTINFO, 1)
    sock.bind(("", VXLAN_PORT))
    with open(path, "w", encoding="utf-8", buffering=1) as f:
        while True:
            data, ancillary, _, _ = sock.recvmsg(2048, 128)
            inner = data[8 + ETHERNET :]
            header = HEADERS.get(data[8 + 12 : 8 + 14])
            if header is None:
                continue
            family, length, protocol, at = header
            if len(inner) <= length + UDP or inner[protocol] != socket.IPPROTO_UDP:
                continue
            size = 4 if family == socket.AF_INET else 16
            source, destination = (
                socket.inet_ntop(family, inner[begin : begin + size])
                for begin in (at, at + size)
            )
            vtep = next(
                socket.inet_ntoa(value[8:12])
                for level, kind, value in ancillary
                if level == socket.IPPROTO_IP and kind == IP_PKTINFO
            )
            f.write(
                "%.3f %s %d %s %s %d\n"
                % (
                    time.time(),
                    vtep,
                    struct.unpack("!I", data[4:8])[0] >> 8,
                    source,
                    destination,
                    int(inner[length + UDP :]),
                )
            )


if __name__ == "__main__":
    if sys.argv[1] == "send":
        send(sys.argv[2], sys.argv[3:])
    else:
        receive(sys.argv[2])
