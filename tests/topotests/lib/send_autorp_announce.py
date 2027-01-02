# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Announce one RP by Auto-RP until the process is stopped, with the groups of the
command line. A group with a "-" in front of it is a negative one, "not at this
RP": a candidate of pimd has none to announce, and other routers send them.

    send_autorp_announce.py SOURCE RP GROUP [GROUP ...]

SOURCE is the address of the interface that the packets leave by.
"""

import ipaddress
import socket
import struct
import sys
import time

ANNOUNCEMENTS = ("224.0.1.39", 496)
VERSION_1_ANNOUNCEMENT = 0x11
PIM_VERSION_2 = 2
HOLDTIME = 15
INTERVAL = 1


def packet(rp, groups):
    out = struct.pack("!BBHI", VERSION_1_ANNOUNCEMENT, 1, HOLDTIME, 0)
    out += ipaddress.ip_address(rp).packed
    out += struct.pack("!BB", PIM_VERSION_2, len(groups))
    for group in groups:
        network = ipaddress.ip_network(group.lstrip("-"))
        out += struct.pack("!BB", group.startswith("-"), network.prefixlen)
        out += network.network_address.packed
    return out


def main():
    source, rp = sys.argv[1:3]
    data = packet(rp, sys.argv[3:])
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((source, 0))
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(source))
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 31)
    while True:
        sock.sendto(data, ANNOUNCEMENTS)
        time.sleep(INTERVAL)


if __name__ == "__main__":
    main()
