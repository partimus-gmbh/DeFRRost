#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Many hosts behind one device that say nothing by themselves and answer when asked.

argv: device, seconds, and the MACs of hosts that do not answer. An ARP request or neighbor solicitation to the MAC of a host is
answered with that MAC, whatever address it asks for. Prints how many came in each
second, how many frames came at all, and how many for each address of a host that does
not answer, as JSON, when the seconds are over or it is told to end (SIGTERM).
"""

import json
import signal
import socket
import struct
import sys
import time

ARP = b"\x08\x06"
IP6 = b"\x86\xdd"
# asm-generic/socket.h
SO_RCVBUFFORCE = 33
PREFIX = bytes.fromhex("0200000a")


def checksum(data):
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def answer(frame, dead):
    "The answer to the question in frame, None if it is none to a host here"
    to, sender, kind = frame[:6], frame[6:12], frame[12:14]
    if not to.startswith(PREFIX) or to in dead:
        return None
    if kind == ARP and frame[20:22] == b"\x00\x01":
        head = frame[14:20] + b"\x00\x02"
        return sender + to + ARP + head + to + frame[38:42] + sender + frame[28:32]
    if kind == IP6 and frame[20] == 58 and frame[54] == 135:
        asks, target = frame[22:38], frame[62:78]
        # solicited and override, with the MAC as an option
        body = struct.pack("!I", 0x60000000) + target + b"\x02\x01" + to
        pseudo = target + asks + struct.pack("!II", len(body) + 4, 58)
        total = checksum(pseudo + b"\x88\x00\x00\x00" + body)
        icmp = b"\x88\x00" + struct.pack("!H", total) + body
        head = struct.pack("!IHBB", 0x60000000, len(icmp), 58, 255)
        return sender + to + IP6 + head + target + asks + icmp
    return None


def address_of(frame):
    "The address that the question in frame asks for, None if it is none"
    if frame[12:14] == ARP and frame[20:22] == b"\x00\x01":
        return socket.inet_ntop(socket.AF_INET, frame[38:42])
    if frame[12:14] == IP6 and frame[20] == 58 and frame[54] == 135:
        return socket.inet_ntop(socket.AF_INET6, frame[62:78])
    return None


class Ends(Exception):
    pass


def ends(_signum, _frame):
    raise Ends


def main():
    signal.signal(signal.SIGTERM, ends)
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    sock.setsockopt(socket.SOL_SOCKET, SO_RCVBUFFORCE, 1 << 24)
    sock.bind((sys.argv[1], 0))
    # the frames are not for the MAC of the device: struct packet_mreq, PACKET_MR_PROMISC
    mreq = struct.pack("IHH8s", socket.if_nametoindex(sys.argv[1]), 1, 0, b"")
    sock.setsockopt(263, 1, mreq)
    sock.settimeout(0.2)
    dead = {bytes.fromhex(mac.replace(":", "")) for mac in sys.argv[3:]}
    seconds, seen = [0] * int(sys.argv[2]), 0
    unanswered = {}
    begin = time.monotonic()
    try:
        while time.monotonic() - begin < len(seconds):
            try:
                frame, where = sock.recvfrom(2048)
            except socket.timeout:
                continue
            if where[2] == socket.PACKET_OUTGOING:
                continue
            seen += 1
            reply = answer(frame, dead)
            asked_for = address_of(frame) if frame[:6] in dead else None
            if asked_for:
                unanswered[asked_for] = unanswered.get(asked_for, 0) + 1
            if reply:
                sock.send(reply)
                seconds[min(int(time.monotonic() - begin), len(seconds) - 1)] += 1
    except Ends:
        pass
    print(json.dumps({"asked": seconds, "seen": seen, "unanswered": unanswered}))


if __name__ == "__main__":
    main()
