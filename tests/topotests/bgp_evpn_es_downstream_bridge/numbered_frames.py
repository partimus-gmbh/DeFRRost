#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Send flooded frames that each have a number, and write down where they arrive.

    numbered_frames.py send --dev h1-eth0 --sender 1 --mac 00:00:5e:00:53:11
        --vlans 100,101 --interval 1 --out sent.json
    numbered_frames.py watch --dev sw-eth0 --dev sw-eth1 --below 1
        --events events.jsonl --out seen.json

Both run in a node until SIGTERM, send also until --count frames are out.

send goes round the VLANs and the kinds of frame a bridge floods: a broadcast
(IPv4), the all-nodes multicast (IPv6) and a unicast to a MAC nobody has. The
number counts all frames of one sender, so a sender and a number name one frame.
With --macs the frames go round that many source MACs too.

watch reads every frame that comes in at the ports, before the port's tc
filters and before the bridge. It keeps no sample: when the socket had to drop
a frame, "lost" in the result is not 0. The time of a frame is that of its
arrival, by the kernel: this process may be held for seconds. An event is
- "returned": a frame of a sender below this node came in from above,
- "twice": a frame of another sender came in once more, at any of the ports.
Each event is a line of the events file at once, the first MAX_LINES of them;
the result counts all. After SIGTERM it reads on for DRAIN seconds, for what is
still under way, and then writes the result.
"""

import argparse
import json
import os
import select
import signal
import socket
import struct
import sys
import time

MAGIC = b"FRRnumbr"
BODY = struct.Struct("!8sBBHI")
KINDS = ("broadcast", "multicast", "unknown")
NOBODY = "00:00:5e:00:53:fe"
DRAIN = 1.0
MAX_LINES = 1000
ETH_P_ALL = 3
ETH_P_IP = 0x0800
ETH_P_IPV6 = 0x86DD
ETH_P_8021Q = 0x8100
SOL_PACKET = 263
PACKET_STATISTICS = 6
SO_RCVBUFFORCE = 33
RCVBUF = 64 << 20
SO_TIMESTAMPNS = 35
STAMP = struct.Struct("@ll")
UDP_PORT = 9

_stop = False


def _request_stop(_signum, _frame):
    global _stop
    _stop = True


def mac_bytes(mac):
    return bytes(int(octet, 16) for octet in mac.split(":"))


def checksum(data):
    "The Internet checksum of data."
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def udp4(source, target, body):
    size = 20 + 8 + len(body)
    head = struct.pack("!BBHHHBBH", 0x45, 0, size, 0, 0, 1, 17, 0) + source + target
    head = head[:10] + struct.pack("!H", checksum(head)) + head[12:]
    return head + struct.pack("!HHHH", UDP_PORT, UDP_PORT, 8 + len(body), 0) + body


def udp6(source, target, body):
    size = 8 + len(body)
    udp = struct.pack("!HHHH", UDP_PORT, UDP_PORT, size, 0) + body
    pseudo = source + target + struct.pack("!II", size, 17)
    udp = udp[:6] + struct.pack("!H", checksum(pseudo + udp) or 0xFFFF) + udp[8:]
    return struct.pack("!IHBB", 6 << 28, size, 17, 1) + source + target + udp


def frame(sender, mac, vlan, kind, number, tagged=True):
    "One frame, padded to 60 octets."
    body = BODY.pack(MAGIC, sender, KINDS.index(kind), vlan, number)
    if kind == "multicast":
        target, ethertype = "33:33:00:00:00:01", ETH_P_IPV6
        source6 = socket.inet_pton(socket.AF_INET6, "fe80::%x" % sender)
        packet = udp6(source6, socket.inet_pton(socket.AF_INET6, "ff02::1"), body)
    else:
        target = "ff:ff:ff:ff:ff:ff" if kind == "broadcast" else NOBODY
        ethertype = ETH_P_IP
        last = 255 if kind == "broadcast" else 254
        net = [10, 10, vlan & 0xFF]
        packet = udp4(bytes(net + [200 + sender]), bytes(net + [last]), body)
    tag = struct.pack("!HH", ETH_P_8021Q, vlan) if tagged else b""
    out = mac_bytes(target) + mac_bytes(mac) + tag + struct.pack("!H", ethertype)
    return (out + packet).ljust(60, b"\0")


def write_json(path, value):
    with open(path + ".new", "w", encoding="utf-8") as out:
        json.dump(value, out)
    os.rename(path + ".new", path)


def send(args):
    "Send until told to stop or until --count frames are out."
    vlans = [int(v) for v in args.vlans.split(",")]
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
    sock.bind((args.dev, 0))
    rounds = [(vlan, kind) for kind in KINDS for vlan in vlans]
    prefix, low = args.mac.rsplit(":", 2)[0], int(args.mac.replace(":", "")[-4:], 16)
    macs = [
        "%s:%02x:%02x" % ((prefix,) + divmod(low + n, 256)) for n in range(args.macs)
    ]
    sent = dict.fromkeys(vlans, 0)
    failed = 0
    number = 0
    due = time.monotonic()
    while not _stop and (not args.count or number < args.count):
        vlan, kind = rounds[number % len(rounds)]
        mac = macs[number % len(macs)]
        number += 1
        data = frame(args.sender, mac, vlan, kind, number, not args.untagged)
        try:
            sock.send(data)
            sent[vlan] += 1
        except OSError:
            failed += 1
        due += args.interval / 1000.0
        left = due - time.monotonic()
        if left > 0:
            time.sleep(left)
        else:
            due -= left
    write_json(args.out, {"sent": sent, "failed": failed})


class Seen:
    "What came in at the ports, by port, sender and VLAN."

    def __init__(self, below, events):
        self.below = below
        self.events = events
        self.lines = 0
        self.arrived = set()
        self.count = {"returned": 0, "twice": 0}
        # those of them that went to a MAC nobody has
        self.unknown = {"returned": 0, "twice": 0}
        # frames, the last arrival, the longest time without one, the first arrival
        self.flows = {}

    def take(self, port, data, now):
        at = data.find(MAGIC)
        if at < 0 or len(data) < at + BODY.size:
            return
        _, sender, kind, vlan, number = BODY.unpack_from(data, at)
        flow = self.flows.setdefault((port, sender, vlan), [0, now, 0.0, now])
        flow[0] += 1
        flow[2] = max(flow[2], now - flow[1])
        flow[1] = now
        what = None
        if sender in self.below:
            what = "returned"
        elif (sender, number) in self.arrived:
            what = "twice"
        self.arrived.add((sender, number))
        if what is None:
            return
        self.count[what] += 1
        if KINDS[kind] == "unknown":
            self.unknown[what] += 1
        if self.lines < MAX_LINES:
            self.lines += 1
            line = {
                "what": what,
                "time": now,
                "port": port,
                "sender": sender,
                "kind": KINDS[kind],
                "vlan": vlan,
                "number": number,
            }
            self.events.write(json.dumps(line) + "\n")

    def result(self, lost):
        flows = [
            {
                "port": port,
                "sender": sender,
                "vlan": vlan,
                "frames": f[0],
                "last": f[1],
                "gap": f[2],
                "first": f[3],
            }
            for (port, sender, vlan), f in sorted(self.flows.items())
        ]
        return dict(
            self.count,
            unknown=self.unknown,
            lost=lost,
            flows=flows,
            time=time.monotonic(),
        )


def arrival(ancillary):
    "When the frame came, by the monotonic clock. The kernel stamps it by the wall clock."
    seconds, nanoseconds = STAMP.unpack(ancillary[0][2])
    age = time.time() - seconds - nanoseconds / 1e9
    return time.monotonic() - age


def watch(args):
    "Read the ports until told to stop, then DRAIN seconds more."
    socks = {}
    for dev in args.dev:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
        sock.setsockopt(socket.SOL_SOCKET, SO_RCVBUFFORCE, RCVBUF)
        sock.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMPNS, 1)
        sock.bind((dev, ETH_P_ALL))
        sock.setblocking(False)
        socks[sock] = dev
    lost = 0
    end = None
    report = 0.0
    with open(args.events, "w", encoding="utf-8", buffering=1) as events:
        seen = Seen(set(args.below), events)
        write_json(args.out + ".live", seen.result(0))
        while end is None or time.monotonic() < end:
            if _stop and end is None:
                end = time.monotonic() + DRAIN
            for sock in select.select(list(socks), [], [], 0.05)[0]:
                for _ in range(500):
                    try:
                        data, ancillary, _, address = sock.recvmsg(2048, 64)
                    except BlockingIOError:
                        break
                    except OSError:
                        # the port went down, the socket works again when it is up
                        break
                    if address[2] != socket.PACKET_OUTGOING:
                        seen.take(socks[sock], data, arrival(ancillary))
            if time.monotonic() > report:
                report = time.monotonic() + 0.2
                write_json(args.out + ".live", seen.result(0))
        for sock in socks:
            stats = sock.getsockopt(SOL_PACKET, PACKET_STATISTICS, 8)
            lost += struct.unpack("=II", stats)[1]
        write_json(args.out, seen.result(lost))


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    sub = parser.add_subparsers(dest="mode", required=True)
    one = sub.add_parser("send")
    one.add_argument("--dev", required=True)
    one.add_argument("--sender", type=int, required=True)
    one.add_argument("--mac", required=True)
    one.add_argument("--macs", type=int, default=1, help="that many from --mac on")
    one.add_argument("--vlans", required=True)
    one.add_argument("--interval", type=float, default=1, help="milliseconds")
    one.add_argument("--count", type=int, default=0)
    one.add_argument("--untagged", action="store_true")
    one.add_argument("--out", required=True)
    one.set_defaults(run=send)
    two = sub.add_parser("watch")
    two.add_argument("--dev", action="append", required=True)
    two.add_argument("--below", type=int, action="append", default=[])
    two.add_argument("--events", required=True)
    two.add_argument("--out", required=True)
    two.set_defaults(run=watch)
    args = parser.parse_args()
    signal.signal(signal.SIGTERM, _request_stop)
    signal.signal(signal.SIGINT, _request_stop)
    args.run(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
