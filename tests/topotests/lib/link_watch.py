#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Every link message of some devices, from before an event to after it.

A look at the end of a daemon's start does not show what the daemon did to a
device meanwhile. LinkWatch(node, devs) records what each link message of the
devices says: the protodown flag, the reasons, the carrier, the admin state.
The first record of a device is its state when the watch began, and the
constructor returns when all of these are there.

Run as a script inside the node it prints one JSON object for each message,
until its stdin ends. A lost message is an error, not a gap.
"""

import json
import os
import select
import socket
import struct
import subprocess
import sys
import threading
import time

RTM_NEWLINK, RTM_DELLINK, RTM_GETLINK = 16, 17, 18
NLM_F_REQUEST = 1
RTMGRP_LINK = 1
IFLA_IFNAME, IFLA_PROTO_DOWN, IFLA_PROTO_DOWN_REASON = 3, 39, 55
REASON_VALUE = 2
IFF_UP, IFF_LOWER_UP = 0x1, 0x10000


def _attrs(data):
    out = {}
    while len(data) >= 4:
        length, kind = struct.unpack_from("HH", data)
        if length < 4:
            break
        out[kind & 0x3FFF] = data[4:length]
        data = data[(length + 3) & ~3 :]
    return out


def _messages(data):
    while len(data) >= 16:
        length, kind = struct.unpack_from("IH", data)
        yield kind, data[16:length]
        data = data[(length + 3) & ~3 :]


def _record(kind, body):
    index, flags = struct.unpack_from("iI", body, 4)
    attrs = _attrs(body[16:])
    reasons = _attrs(attrs.get(IFLA_PROTO_DOWN_REASON, b"")).get(REASON_VALUE)
    bits = struct.unpack("I", reasons)[0] if reasons else 0
    return {
        "time": time.time(),
        "index": index,
        "name": attrs.get(IFLA_IFNAME, b"").rstrip(b"\0").decode(),
        "gone": kind == RTM_DELLINK,
        "protodown": bool(attrs.get(IFLA_PROTO_DOWN, b"\0")[0]),
        "reasons": [b for b in range(32) if bits & (1 << b)],
        "carrier": bool(flags & IFF_LOWER_UP),
        "up": bool(flags & IFF_UP),
    }


def _main(indexes):
    sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
    sock.bind((0, RTMGRP_LINK))
    for seq, index in enumerate(indexes, 1):
        body = struct.pack("BxHiII", 0, 0, index, 0, 0)
        head = struct.pack("IHHII", 16 + len(body), RTM_GETLINK, NLM_F_REQUEST, seq, 0)
        sock.send(head + body)
    while True:
        ready = select.select([sock, sys.stdin], [], [])[0]
        if sock in ready:
            for kind, body in _messages(sock.recv(1 << 20)):
                if kind not in (RTM_NEWLINK, RTM_DELLINK):
                    continue
                record = _record(kind, body)
                if record["index"] in indexes:
                    print(json.dumps(record), flush=True)
        elif sys.stdin in ready:
            break


class LinkWatch:
    "What the link messages of devs on node say, from now until stop()."

    def __init__(self, node, *devs):
        self.name = "%s %s" % (node.name, " ".join(devs))
        self.records = []
        indexes = []
        for dev in devs:
            link = json.loads(node.cmd_raises("ip -j link show dev %s" % dev))[0]
            indexes.append(link["ifindex"])
        self.proc = node.popen(
            ["python3", "-I", "-S", os.path.realpath(__file__)]
            + [str(i) for i in indexes],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        while {r["index"] for r in self.records} != set(indexes):
            line = self.proc.stdout.readline()
            assert line, "watch on %s: %s" % (self.name, self.proc.stderr.read())
            self.records.append(json.loads(line))
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

    def _read(self):
        for line in self.proc.stdout:
            self.records.append(json.loads(line))

    def stop(self):
        "End the watch: the records in their order."
        if not self.proc.stdin.closed:
            self.proc.stdin.close()
            assert self.proc.wait(timeout=30) == 0, "watch on %s: %s" % (
                self.name,
                self.proc.stderr.read(),
            )
            self.reader.join(timeout=30)
        return self.records


def let_go(records):
    "The records of a device that is not protodown."
    return [r for r in records if not r["protodown"]]


def with_carrier(records):
    "The records of a device that has its carrier."
    return [r for r in records if r["carrier"]]


def brief(records, begin):
    "One short line for each record, its time counted from begin."
    return [
        "%.3f %s protodown %s %s%s"
        % (
            r["time"] - begin,
            r["name"],
            "on" if r["protodown"] else "off",
            r["reasons"],
            " carrier" if r["carrier"] else "",
        )
        for r in records
    ]


if __name__ == "__main__":
    _main([int(a) for a in sys.argv[1:]])
