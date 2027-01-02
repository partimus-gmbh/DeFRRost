#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A ZAPI client that asks zebra about next hops and writes down every answer.

usage: nht_recorder.py SOCKET VERSION HEADER HELLO REGISTER UPDATE PROTOCOL

HEADER is the size of the header of an answer in bytes. HELLO, REGISTER and
UPDATE are the numbers of the three messages. Each line on stdin is an address
to register. Each answer is a line of JSON on stdout, in the order zebra sent
them: {"address": A, "nexthops": N, "after": SECONDS}, the time counted from the
register of the address.
"""

import ipaddress
import json
import socket
import struct
import sys
import threading
import time

HEADER_MARKER = 254
HEADER = "!HBBIH"
HEADER_SIZE = struct.calcsize(HEADER)

FAMILY = {4: socket.AF_INET, 6: socket.AF_INET6}


def read_exact(sock, size):
    "size bytes, None when zebra closed the session"
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            return None
        data += chunk
    return data


def prefix_at(body, at):
    "The address of the family, length and address at a place, and what follows"
    family = struct.unpack_from("!H", body, at)[0]
    size = 4 if family == socket.AF_INET else 16
    at += 3
    return str(ipaddress.ip_address(body[at : at + size])), at + size


def main():
    path = sys.argv[1]
    version, answer_header, hello, register, update, proto = map(int, sys.argv[2:8])
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.connect(path)
    asked = {}

    def send(command, body):
        size = HEADER_SIZE + len(body)
        header = struct.pack(HEADER, size, HEADER_MARKER, version, 0, command)
        sock.sendall(header + body)

    def ask():
        for line in sys.stdin:
            address = ipaddress.ip_address(line.strip())
            asked[str(address)] = time.monotonic()
            # neither connected nor by the default route, SAFI unicast, id 0
            body = struct.pack(
                "!BBHHB", 0, 0, 1, FAMILY[address.version], address.max_prefixlen
            )
            send(register, body + address.packed + struct.pack("!Q", 0))

    send(hello, struct.pack("!BHIB", proto, 0, 0, 0))
    threading.Thread(target=ask, daemon=True).start()

    while True:
        header = read_exact(sock, HEADER_SIZE)
        if header is None:
            return
        size, _, _, _, command = struct.unpack(HEADER, header)
        body = read_exact(sock, size - HEADER_SIZE)
        if body is None:
            return
        if command != update:
            continue
        # message flags and SAFI, what was asked, what matched, the header of
        # the answer, then type, instance, distance and metric
        address, at = prefix_at(body, 6)
        _, at = prefix_at(body, at)
        assert body[at + answer_header - 1] == 0, "an address in a bridge domain"
        nexthops = struct.unpack_from("!H", body, at + answer_header + 8)[0]
        after = time.monotonic() - asked[address]
        print(
            json.dumps({"address": address, "nexthops": nexthops, "after": after}),
            flush=True,
        )


if __name__ == "__main__":
    main()
