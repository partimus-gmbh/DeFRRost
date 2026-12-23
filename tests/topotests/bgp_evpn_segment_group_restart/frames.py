#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The frames of the hosts, from the sender to the leaves.

frames.py send INTERFACE DESTINATION...
    A UDP packet to each destination every 20 ms, each round from another
    source port.
frames.py receive FILE
    The VXLAN packets that come to any address of this node, one line each:
    the time, the VTEP, the VNI, the source and the destination of the packet
    in it.
"""

import socket
import struct
import sys
import time

PORT = 7000
VXLAN_PORT = 4789
# linux/in.h: a struct in_pktinfo comes with each packet
IP_PKTINFO = 8
ETHERNET = 14


def send(interface, destinations):
    "Until the process ends."
    socks = []
    for port in range(PORT, PORT + 32):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, interface.encode())
        sock.bind(("", port))
        socks.append(sock)
    turn = 0
    while True:
        for destination in destinations:
            try:
                socks[turn % len(socks)].sendto(b"frame", (destination, PORT))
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
            if len(inner) < 20 or data[8 + 12 : 8 + 14] != b"\x08\x00":
                continue
            vtep = next(
                socket.inet_ntoa(value[8:12])
                for level, kind, value in ancillary
                if level == socket.IPPROTO_IP and kind == IP_PKTINFO
            )
            f.write(
                "%.3f %s %d %s %s\n"
                % (
                    time.time(),
                    vtep,
                    struct.unpack("!I", data[4:8])[0] >> 8,
                    socket.inet_ntoa(inner[12:16]),
                    socket.inet_ntoa(inner[16:20]),
                )
            )


if __name__ == "__main__":
    if sys.argv[1] == "send":
        send(sys.argv[2], sys.argv[3:])
    else:
        receive(sys.argv[2])
