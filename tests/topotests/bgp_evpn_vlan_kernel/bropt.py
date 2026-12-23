#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The link messages about a bridge and whether each says if the bridge has
multiple spanning trees. Runs as root in a fresh network namespace, prints a
JSON list of [step, messages with the kind bridge, those with the option].
"""

import json
import socket
import struct
import subprocess

NEWLINK = 16
IFLA_LINKINFO, INFO_KIND, INFO_DATA, BR_MULTI_BOOLOPT = 18, 1, 2, 46
MST = 1 << 2

STEPS = (
    "ip link add br0 type bridge vlan_filtering 1",
    "ip link set br0 up",
    "ip link add d0 type dummy",
    "ip link set d0 master br0",
    "ip link set d0 up",
    "ip link set br0 address 02:00:00:00:00:01",
    "ip link set br0 mtu 1400",
    "ip link set br0 type bridge ageing_time 5000",
    "ip link set br0 alias a",
    "ip link set d0 nomaster",
    "bridge vlan del vid 1 dev br0 self",
    "ip link set br0 type bridge mst_enabled 1",
    "ip link set br0 down",
)


def attrs(b):
    out = {}
    while len(b) >= 4:
        size, kind = struct.unpack_from("HH", b)
        if size < 4:
            break
        out[kind & 0x3FFF] = b[4:size]
        b = b[(size + 3) & ~3 :]
    return out


def told(data):
    "For each message of data about a bridge: the option's value and mask."
    while len(data) >= 16:
        size, typ = struct.unpack_from("IH", data)
        if typ == NEWLINK:
            info = attrs(attrs(data[32:size]).get(IFLA_LINKINFO, b""))
            if info.get(INFO_KIND, b"").rstrip(b"\0") == b"bridge":
                yield attrs(info.get(INFO_DATA, b"")).get(BR_MULTI_BOOLOPT)
        data = data[(size + 3) & ~3 :]


def main():
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE)
    s.bind((0, 1))
    out = []
    for step in STEPS:
        subprocess.run(step.split(), check=True)
        seen = []
        while True:
            try:
                seen += told(s.recv(1 << 17, socket.MSG_DONTWAIT))
            except BlockingIOError:
                break
        named = [struct.unpack("II", o) for o in seen if o]
        out.append([step, len(seen), sum(bool(mask & MST) for _, mask in named)])
        last = [bool(value & MST) for value, _ in named][-1:]
        out[-1].append(last[0] if last else None)
    print(json.dumps(out))


main()
