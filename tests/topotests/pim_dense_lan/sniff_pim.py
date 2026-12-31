#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Print each PIM message that comes in or goes out on an interface, one line of
JSON for each: the time, the addresses, the TTL and the message in hex.

usage: sniff_pim.py INTERFACE
"""

import json
import socket
import sys
import time

ETH_P_ALL = 3
PIM = 103


def read_frame(frame):
    "The IP header that a PIM message has, and the message. None for others."
    kind = int.from_bytes(frame[12:14], "big")
    packet = frame[14:]
    if kind == 0x0800 and packet[9] == PIM:
        size = int.from_bytes(packet[2:4], "big")
        family, addresses, ttl = socket.AF_INET, packet[12:20], packet[8]
        message = packet[(packet[0] & 15) * 4 : size]
    elif kind == 0x86DD and packet[6] == PIM:
        size = int.from_bytes(packet[4:6], "big")
        family, addresses, ttl = socket.AF_INET6, packet[8:40], packet[7]
        message = packet[40 : 40 + size]
    else:
        return None
    half = len(addresses) // 2
    return {
        "time": time.time(),
        "ip": "ip" if family == socket.AF_INET else "ipv6",
        "from": socket.inet_ntop(family, addresses[:half]),
        "to": socket.inet_ntop(family, addresses[half:]),
        "ip_ttl": ttl,
        "message": message.hex(),
    }


def main():
    "Read until somebody ends it"
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    sock.bind((sys.argv[1], 0))
    print("ready", flush=True)
    while True:
        found = read_frame(sock.recv(65535))
        if found:
            print(json.dumps(found), flush=True)


if __name__ == "__main__":
    main()
