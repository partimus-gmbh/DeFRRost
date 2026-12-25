# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Send a broadcast of a host each 0.1 s on one link of the node and list what
comes in on others. Arguments: seconds, output, link, source MAC, VLAN, the
links to hear on. The output: when each frame was sent, and for each link the
numbers of the frames that came, one entry a copy.
"""

import json
import select
import socket
import struct
import sys
import time

TYPE = 0x88B5
INTERVAL = 0.1


def listen(link):
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    sock.bind((link, 0))
    return sock


def main(seconds, output, link, mac, vlan, *links):
    hears = {listen(one): one for one in links}
    out = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    out.bind((link, 0))
    head = b"\xff" * 6 + bytes.fromhex(mac.replace(":", ""))
    head += struct.pack("!HHH", 0x8100, int(vlan), TYPE)
    mark = struct.pack("!H", TYPE)
    sent, got = [], {one: [] for one in links}
    due = time.time()
    end = due + float(seconds)
    while time.time() < end + 1:
        now = time.time()
        if due <= now < end:
            out.send(head + struct.pack("!I", len(sent)) + b"\0" * 46)
            sent.append(now)
            due += INTERVAL
        for sock in select.select(list(hears), [], [], 0.02)[0]:
            data, where = sock.recvfrom(2048)
            at = data.find(mark, 12, 18)
            if where[2] == socket.PACKET_OUTGOING or at < 0:
                continue
            number = struct.unpack("!I", data[at + 2 : at + 6])[0]
            got[hears[sock]].append(number)
    with open(output, "w") as text:
        json.dump({"sent": sent, "got": got}, text)


main(*sys.argv[1:])
