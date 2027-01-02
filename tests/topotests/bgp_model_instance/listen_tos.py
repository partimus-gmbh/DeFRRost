#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The IPv4 TOS of the TCP sockets that listen on a port, in the network
namespace this runs in: one number per socket, one per line.

    listen_tos.py PORT

Asked of the kernel by sock_diag (linux/inet_diag.h), which reports the
value a socket holds; neither ss nor /proc shows it.
"""

import socket
import struct
import sys

NETLINK_SOCK_DIAG = 4
SOCK_DIAG_BY_FAMILY = 20
NLM_F_REQUEST = 0x1
NLM_F_DUMP = 0x300
NLMSG_ERROR = 2
NLMSG_DONE = 3
TCP_LISTEN = 10
INET_DIAG_TOS = 5
# struct nlmsghdr and struct inet_diag_msg
NLMSG_LEN = 16
DIAG_MSG_LEN = 72


def listening_tos(port):
    # struct inet_diag_req_v2: family, protocol, extensions, pad, states,
    # and an inet_diag_sockid of 48 bytes that a dump does not look at
    request = struct.pack(
        "=BBBBI",
        socket.AF_INET,
        socket.IPPROTO_TCP,
        1 << (INET_DIAG_TOS - 1),
        0,
        1 << TCP_LISTEN,
    ) + bytes(48)
    header = struct.pack(
        "=IHHII",
        NLMSG_LEN + len(request),
        SOCK_DIAG_BY_FAMILY,
        NLM_F_REQUEST | NLM_F_DUMP,
        1,
        0,
    )
    sock = socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, NETLINK_SOCK_DIAG)
    sock.sendto(header + request, (0, 0))
    found = []
    while True:
        data = sock.recv(65536)
        at = 0
        while at + NLMSG_LEN <= len(data):
            length, kind = struct.unpack_from("=IH", data, at)
            if kind == NLMSG_DONE:
                return found
            if kind == NLMSG_ERROR:
                raise OSError(-struct.unpack_from("=i", data, at + NLMSG_LEN)[0])
            msg = at + NLMSG_LEN
            # inet_diag_sockid starts after 4 bytes, the source port first
            sport = struct.unpack_from("!H", data, msg + 4)[0]
            attr = msg + DIAG_MSG_LEN
            while attr + 4 <= at + length:
                attr_len, attr_type = struct.unpack_from("=HH", data, attr)
                if attr_len < 4:
                    break
                if attr_type == INET_DIAG_TOS and sport == port:
                    found.append(data[attr + 4])
                attr += (attr_len + 3) & ~3
            at += (length + 3) & ~3


if __name__ == "__main__":
    for tos in listening_tos(int(sys.argv[1])):
        print(tos)
