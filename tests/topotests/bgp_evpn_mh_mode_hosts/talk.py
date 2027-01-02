#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Hosts that talk: each VLAN/MAC of HOST sends a frame through the port, again
every --every milliseconds until the program is told to end, or once without it.

The frame goes to everybody. With --alone it goes from the MAC to itself: the
bridge behind the port learns the MAC and hands the frame to no other port.
"""

import argparse
import signal
import socket
import struct
import sys
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dev", required=True)
    parser.add_argument("--every", type=int, default=0)
    parser.add_argument("--alone", action="store_true")
    parser.add_argument("host", nargs="+")
    args = parser.parse_args()
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    port = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    port.bind((args.dev, 0))
    frames = []
    for host in args.host:
        vlan, mac = host.split("/")
        mac = bytes.fromhex(mac.replace(":", ""))
        tag = struct.pack("!HHH", 0x8100, int(vlan), 0x88B5)
        frames.append((mac if args.alone else b"\xff" * 6) + mac + tag + bytes(46))
    while True:
        for frame in frames:
            try:
                port.send(frame)
            except OSError:
                # the link is down for a moment
                pass
        if not args.every:
            break
        time.sleep(args.every / 1000)


if __name__ == "__main__":
    main()
