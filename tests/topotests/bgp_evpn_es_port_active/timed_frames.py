# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Frames with the time at which they were sent.

timed_frames.py say LINK SOURCE DESTINATION
    A UDP packet each 5 ms until the input ends. Prints the longest time in ms between
    two of them: what is lost is no shorter than the sender was silent.
timed_frames.py hear LINK...
    Says "ready" and listens until its input ends. Prints for each link when what came
    in on it had been sent.

All times are monotonic, in ms.
"""

import json
import select
import socket
import struct
import sys
import time

INTERVAL = 0.005
MARK = b"timed-frame"
OUTGOING = 4


def now():
    return time.monotonic_ns() / 1000000


def octets(mac):
    return bytes(int(part, 16) for part in mac.split(":"))


def packet(source, destination, number):
    data = MARK + struct.pack("!d", now())
    data = struct.pack("!HHHH", 20000 + number % 40000, 9, 8 + len(data), 0) + data
    head = struct.pack("!BBHHHBB", 0x45, 0, 20 + len(data), 0, 0, 64, 17)
    addresses = bytes((10, 1, 1, source[5])) + bytes((10, 1, 1, destination[5]))
    total = sum(struct.unpack("!9H", head + addresses))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    head += struct.pack("!H", ~total & 0xFFFF) + addresses
    return (destination + source + b"\x08\x00" + head + data).ljust(60, b"\0")


def say(link, source, destination):
    out = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    out.bind((link, 0))
    number, last, silent = 0, now(), 0
    while not select.select([sys.stdin], [], [], INTERVAL)[0]:
        try:
            out.send(packet(octets(source), octets(destination), number))
        except OSError:
            # the link is down: this one is lost, as one on the way would be
            pass
        at = now()
        number, last, silent = number + 1, at, max(silent, at - last)
    print(json.dumps({"silent": round(silent)}))


def hear(*links):
    hears = {}
    for link in links:
        # ETH_P_ALL: a member of a bond passes its frames to the bond
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
        sock.bind((link, 0))
        hears[sock] = link
    got = {link: [] for link in links}
    print("ready", flush=True)
    end = 42 + len(MARK)
    while True:
        for sock in select.select(list(hears) + [sys.stdin], [], [])[0]:
            if sock is sys.stdin:
                print(json.dumps(got))
                return
            try:
                data, where = sock.recvfrom(2048)
            except OSError:
                # the link went down
                continue
            if where[2] != OUTGOING and data[42:end] == MARK:
                got[hears[sock]].append(struct.unpack("!d", data[end : end + 8])[0])


if __name__ == "__main__":
    {"say": say, "hear": hear}[sys.argv[1]](*sys.argv[2:])
