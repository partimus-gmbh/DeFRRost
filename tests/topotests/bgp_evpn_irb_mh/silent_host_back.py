#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
silent_host_back.py BOND MEMBER ADDRESS GATEWAY PAUSE COUNT DELAY SECONDS

Runs on a host that has just stopped to answer. The leaf behind MEMBER asks for ADDRESS,
waits for its hold time, and asks again. This counts the questions (ARP requests, neighbor
solicitations) behind the first PAUSE seconds without one, and DELAY seconds behind the one
with number COUNT the host is back. It pings GATEWAY once then and says nothing more by
itself.

It goes on to look for SECONDS and prints one JSON object. The times are seconds behind the
question with number COUNT: asked (each question behind the pause), back (the host answers
from then on), spoke (its first frame that names ADDRESS as its own, behind back).
"""

import ipaddress
import json
import select
import socket
import subprocess
import sys
import time

ETH_P_ALL = 0x0003
PACKET_OUTGOING = 4


def named(frame, address):
    "Whether the frame asks for address, and whether its sender says that it has it."
    kind = frame[12:14]
    if address.version == 4:
        if kind != b"\x08\x06" or len(frame) < 42:
            return False, False
        sender, target = frame[28:32], frame[38:42]
        asks = frame[20:22] == b"\x00\x01" and target == address.packed
        return asks and sender != address.packed, sender == address.packed
    if kind != b"\x86\xdd" or len(frame) < 78 or frame[20] != 58:
        return False, False
    asks = frame[54] == 135 and frame[62:78] == address.packed
    says = frame[22:38] == address.packed and frame[54] in (135, 136)
    return asks, says


def run(*args):
    subprocess.run(args, check=False, stdout=subprocess.DEVNULL)


def comes_back(bond, address, gateway):
    "The bond asks and answers again. IPv6 begins anew, without its address and its route."
    run("ip", "link", "set", "dev", bond, "arp", "on")
    path = "/proc/sys/net/ipv6/conf/%s/disable_ipv6" % bond
    with open(path, "w", encoding="ascii") as knob:
        knob.write("0")
    if address.version == 6:
        run("ip", "-6", "addr", "add", "%s/64" % address, "dev", bond, "nodad")
        run("ip", "-6", "route", "add", "default", "via", gateway)


def main():
    bond, member, address, gateway = sys.argv[1:5]
    pause, count, delay, seconds = (float(arg) for arg in sys.argv[5:9])
    address = ipaddress.ip_address(address)
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    sock.bind((member, ETH_P_ALL))

    asked, back, spoke, last, ping = [], None, None, None, None
    begin = time.monotonic()
    zero = None
    while True:
        now = time.monotonic()
        if zero is not None and back is None and now >= zero + delay:
            comes_back(bond, address, gateway)
            back = time.monotonic()
            ping = subprocess.Popen(
                ["ping", "-c", "1", "-W", "1", gateway], stdout=subprocess.DEVNULL
            )
            continue
        if back is not None and now >= back + seconds:
            break
        if zero is None and now >= begin + 120:
            sys.exit("not asked often enough: %s" % asked)
        left = 0.5
        if zero is not None and back is None:
            left = min(left, max(0, zero + delay - now))
        if not select.select([sock], [], [], left)[0]:
            continue
        frame, meta = sock.recvfrom(2048)
        now = time.monotonic()
        asks, says = named(frame, address)
        if meta[2] == PACKET_OUTGOING:
            if says and back is not None and spoke is None:
                spoke = now
            continue
        if not asks:
            continue
        # the first silence of this length is the hold time
        if asked or (last is not None and now - last >= pause):
            asked.append(now)
            if len(asked) == count:
                zero = now
        last = now
    print(
        json.dumps(
            {
                "asked": [round(at - zero, 3) for at in asked],
                "back": round(back - zero, 3),
                "spoke": None if spoke is None else round(spoke - zero, 3),
                "answered": ping.wait() == 0,
            }
        )
    )


if __name__ == "__main__":
    main()
