#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Broadcasts that each say their VLAN, to see which port lets which VLAN out.

    vlan_frames.py listen FILE PORT...
    vlan_frames.py vxlan TAG SOURCE VLAN:VNI,... LEAF...
    vlan_frames.py tagged TAG PORT VLAN,...
    vlan_frames.py stream TAG EVERY FILE SOURCE VLAN:VNI,... LEAF...
    vlan_frames.py site TAG EVERY FILE PORT VLAN,...

listen writes one line "PORT TAG VLAN" for each such frame that comes in at a
PORT, until SIGTERM. vxlan sends one broadcast in each VNI straight to the VXLAN
device of each LEAF, as a VTEP with the address SOURCE. tagged sends one from
PORT in each VLAN. stream is vxlan every EVERY ms until SIGTERM, each round with the
next TAG: how many rounds a host got twice, or not at all, is a time. site is the same
for tagged, and goes on while PORT is down. Both write each round into FILE.
"""

import errno
import itertools
import select
import socket
import struct
import sys
import time

MAGIC = b"FRR-vlan"
BODY = struct.Struct("!8sIH")
# <asm-generic/socket.h>, and room for the frames of 4,000 VLANs at once
SO_RCVBUFFORCE = 33
ROOM = 64 << 20
# an Ethernet type for local experiments, IEEE 802
EXPERIMENT = 0x88B5
BROADCAST = b"\xff" * 6
SENDER = bytes.fromhex("00005e005401")
PACKET_OUTGOING = 4


def frame(tag, vlan, tagged):
    header = struct.pack("!HH", 0x8100, vlan) if tagged else b""
    body = struct.pack("!H", EXPERIMENT) + BODY.pack(MAGIC, tag, vlan)
    return (BROADCAST + SENDER + header + body).ljust(64, b"\0")


def listen(path, *ports):
    sockets = {}
    for port in ports:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
        sock.setsockopt(socket.SOL_SOCKET, SO_RCVBUFFORCE, ROOM)
        sock.bind((port, 0))
        sockets[sock] = port
    with open(path, "w", encoding="utf-8") as out:
        print("ready", file=out, flush=True)
        while True:
            for sock in select.select(list(sockets), [], [])[0]:
                try:
                    data, address = sock.recvfrom(2048)
                except OSError as error:
                    # said once when the PORT goes down, it is heard again when up
                    if error.errno != errno.ENETDOWN:
                        raise
                    continue
                at = data.find(MAGIC, 0, 64)
                if at < 0 or address[2] == PACKET_OUTGOING:
                    continue
                _, tag, vlan = BODY.unpack_from(data, at)
                print(sockets[sock], tag, vlan, file=out, flush=True)


def vxlan(tag, source, vlans, *leaves):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind((source, 0))
        for leaf in leaves:
            for pair in vlans.split(","):
                vlan, vni = map(int, pair.split(":"))
                header = struct.pack("!II", 0x08000000, vni << 8)
                sock.sendto(header + frame(int(tag), vlan, False), (leaf, 4789))


def rounds(tag, every, path, send):
    "path gets the number of each round that is out, whether anybody hears it or not."
    due = time.monotonic()
    with open(path, "w", encoding="utf-8") as sent:
        for number in itertools.count(int(tag)):
            send(number)
            print(number, file=sent, flush=True)
            due += int(every) / 1000
            time.sleep(max(0, due - time.monotonic()))


def stream(tag, every, path, source, vlans, *leaves):
    rounds(tag, every, path, lambda number: vxlan(number, source, vlans, *leaves))


def tagged(tag, port, vlans):
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as sock:
        sock.bind((port, 0))
        for vlan in map(int, vlans.split(",")):
            sock.send(frame(int(tag), vlan, True))


def site(tag, every, path, port, vlans):
    def send(number):
        try:
            tagged(number, port, vlans)
        except OSError as error:
            if error.errno not in (errno.ENETDOWN, errno.ENXIO):
                raise

    rounds(tag, every, path, send)


if __name__ == "__main__":
    {
        "listen": listen,
        "vxlan": vxlan,
        "tagged": tagged,
        "stream": stream,
        "site": site,
    }[sys.argv[1]](*sys.argv[2:])
