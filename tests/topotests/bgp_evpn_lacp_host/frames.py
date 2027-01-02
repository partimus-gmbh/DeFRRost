# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Frames of a host that can be counted.

frames.py say LINK SOURCE DESTINATION TAG COUNT
    COUNT UDP packets from one MAC to another, 5 ms apart, each a flow of its
    own by its source port, with its number behind TAG.
frames.py hear TAG LINK...
    Says "ready", listens until its input ends, and prints for each link how
    often each number came in on it.
"""

import json
import select
import socket
import struct
import sys
import time

INTERVAL = 0.005
PORT = 20000


def checksum(data):
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def octets(mac):
    return bytes(int(part, 16) for part in mac.split(":"))


def packet(source, destination, tag, number):
    data = tag.encode() + struct.pack("!I", number)
    # no UDP checksum, IPv4 allows that
    data = struct.pack("!HHHH", PORT + number, 9, 8 + len(data), 0) + data
    addresses = bytes((10, 1, 1, source[5])) + bytes((10, 1, 1, destination[5]))
    head = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(data), 0, 0, 64, 17, 0)
    total = struct.pack("!H", checksum(head + addresses))
    return (
        destination + source + b"\x08\x00" + head[:10] + total + addresses + data
    ).ljust(60, b"\0")


def say(link, source, destination, tag, count):
    out = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    out.bind((link, 0))
    for number in range(int(count)):
        try:
            out.send(packet(octets(source), octets(destination), tag, number))
        except OSError:
            # the link is down: this one is lost, as one on the way would be
            pass
        time.sleep(INTERVAL)


def hear(tag, *links):
    hears = {}
    for link in links:
        # ETH_P_ALL: a member of a bond passes its frames to the bond
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
        sock.bind((link, 0))
        hears[sock] = link
    got = {link: {} for link in links}
    mark = tag.encode()
    print("ready", flush=True)
    while True:
        ready = select.select(list(hears) + [sys.stdin], [], [])[0]
        for sock in ready:
            if sock is sys.stdin:
                continue
            try:
                data, where = sock.recvfrom(2048)
            except OSError:
                # said once when the link goes down, the next frames come when it is up
                continue
            at = data.find(mark)
            if where[2] == socket.PACKET_OUTGOING or at < 0:
                continue
            at += len(mark)
            number = struct.unpack("!I", data[at : at + 4])[0]
            row = got[hears[sock]]
            row[number] = row.get(number, 0) + 1
        if ready == [sys.stdin]:
            break
    print(json.dumps(got))


{"say": say, "hear": hear}[sys.argv[1]](*sys.argv[2:])
