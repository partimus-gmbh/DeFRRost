# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What the leaf teaches the switch: every frame of EtherType 0x88b5 that comes in
at the given devices, until SIGTERM.

    teach_watch.py OUT DEVICE...

OUT.live is there once all are read. OUT gets one line for each frame: the
device, the tag's VLAN or null, the target, the source, the length and the time
(CLOCK_MONOTONIC).
"""

import json
import select
import signal
import socket
import struct
import sys
import time

ETH_P_ALL, SOL_PACKET, PACKET_AUXDATA, SO_RCVBUFFORCE = 3, 263, 8, 33
SO_TIMESTAMPNS = 35
OUTGOING, VLAN_VALID, TEACH = 4, 1 << 4, 0x88B5
ending = []


def text(mac):
    return ":".join("%02x" % b for b in mac)


def main():
    out, devices = sys.argv[1], sys.argv[2:]
    signal.signal(signal.SIGTERM, lambda *_: ending.append(1))
    socks = {}
    for dev in devices:
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
        s.setsockopt(socket.SOL_SOCKET, SO_RCVBUFFORCE, 1 << 26)
        s.setsockopt(SOL_PACKET, PACKET_AUXDATA, 1)
        # when a frame came, and not when this process gets to it
        s.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMPNS, 1)
        s.bind((dev, ETH_P_ALL))
        s.setblocking(False)
        socks[s] = dev
    with open(out, "w", encoding="utf-8") as lines:
        with open(out + ".live", "w", encoding="utf-8"):
            pass
        while not ending:
            for s in select.select(list(socks), [], [], 0.1)[0]:
                data, aux, _, addr = s.recvmsg(2048, 256)
                if addr[2] == OUTGOING:
                    continue
                vlan, at = None, 12
                age = 0
                for level, _, d in aux:
                    if level == socket.SOL_SOCKET:
                        seconds, nanoseconds = struct.unpack("@ll", d)
                        age = time.time() - seconds - nanoseconds / 1e9
                        continue
                    status, _, _, _, _, tci, _ = struct.unpack("=IIIHHHH", d[:20])
                    if status & VLAN_VALID:
                        vlan = tci & 0xFFF
                kind = struct.unpack("!H", data[at : at + 2])[0]
                if kind == 0x8100 and vlan is None:
                    vlan = struct.unpack("!H", data[14:16])[0] & 0xFFF
                    at += 4
                    kind = struct.unpack("!H", data[at : at + 2])[0]
                if kind != TEACH:
                    continue
                seen = [socks[s], vlan, text(data[:6]), text(data[6:12])]
                came = time.monotonic() - age
                lines.write(json.dumps(seen + [len(data), came]) + "\n")
            lines.flush()


if __name__ == "__main__":
    main()
