#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A ZAPI client that says hello and adds IPv4 blackhole routes with any
route type number, including numbers no FRR daemon can send.

usage: zapi_raw_client.py SOCKET VERSION HELLO_CMD ROUTE_ADD_CMD PROTO TYPE:PREFIX...

The client keeps the session open until it is terminated, because zebra
removes the routes of a client that goes away.
"""

import ipaddress
import socket
import struct
import sys

HEADER_MARKER = 254
ZAPI_MESSAGE_NEXTHOP = 0x01
SAFI_UNICAST = 1
NEXTHOP_TYPE_BLACKHOLE = 6


def message(version, command, body):
    "One ZAPI message for the default VRF"
    return (
        struct.pack("!HBBIH", 10 + len(body), HEADER_MARKER, version, 0, command) + body
    )


def hello(proto):
    "proto, instance, session id, not synchronous"
    return struct.pack("!BHIB", proto, 0, 0, 0)


def route(route_type, prefix):
    "A unicast route with one blackhole nexthop"
    net = ipaddress.ip_network(prefix)
    plen = net.prefixlen
    body = struct.pack("!BHIIB", route_type, 0, 0, ZAPI_MESSAGE_NEXTHOP, SAFI_UNICAST)
    body += struct.pack("!BB", socket.AF_INET, plen)
    body += net.network_address.packed[: (plen + 7) // 8]
    # nexthop count, then vrf, type, flags, blackhole type
    body += struct.pack("!HIBBB", 1, 0, NEXTHOP_TYPE_BLACKHOLE, 0, 0)
    return body


def main():
    path = sys.argv[1]
    version, hello_cmd, route_add_cmd, proto = (int(arg) for arg in sys.argv[2:6])

    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.connect(path)
    sock.sendall(message(version, hello_cmd, hello(proto)))
    for arg in sys.argv[6:]:
        route_type, prefix = arg.split(":", 1)
        sock.sendall(message(version, route_add_cmd, route(int(route_type), prefix)))

    # Drain what zebra sends until it closes the session.
    while sock.recv(65536):
        pass


if __name__ == "__main__":
    main()
