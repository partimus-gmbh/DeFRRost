#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Record the kernel's link messages as zebra receives them: one netlink socket
in the link group, as zebra joins it, and first a dump asked with AF_PACKET
as zebra asks it. Run in the router's namespace: linkrec.py OUT. Each message
is one JSON line of OUT, flushed at once; the dump's lines have "dump": true, its end is a line {"dumpDone": true}.
"""

import json
import os
import socket
import struct
import sys

NETLINK_ROUTE = 0
RTMGRP_LINK = 1
NLMSG_DONE = 3
NLMSG_ERROR = 2
RTM_NEWLINK = 16
RTM_DELLINK = 17
RTM_GETLINK = 18
NLM_F_REQUEST = 1
NLM_F_DUMP = 0x300
AF_PACKET = 17

IFLA_ADDRESS = 1
IFLA_IFNAME = 3
IFLA_MTU = 4
IFLA_LINK = 5
IFLA_MASTER = 10
IFLA_LINKINFO = 18
IFLA_LINK_NETNSID = 37
IFLA_INFO_KIND = 1
IFLA_INFO_DATA = 2
IFLA_INFO_SLAVE_KIND = 4
IFLA_VLAN_ID = 1
IFLA_BR_VLAN_FILTERING = 7
IFLA_VXLAN_ID = 1
IFLA_VXLAN_GROUP = 2
IFLA_VXLAN_LINK = 3
IFLA_VXLAN_LOCAL = 4
IFLA_VXLAN_PORT = 15
IFLA_VXLAN_GROUP6 = 16
IFLA_VXLAN_LOCAL6 = 17
IFLA_VXLAN_COLLECT_METADATA = 25
IFLA_GRE_LINK = 1

TYPED_LINK = {
    "vxlan": IFLA_VXLAN_LINK,
    "gre": IFLA_GRE_LINK,
    "gretap": IFLA_GRE_LINK,
    "ip6gre": IFLA_GRE_LINK,
    "ip6gretap": IFLA_GRE_LINK,
}

# the attributes of a kind's own data that are kept as the kernel's octets
RAW_DATA = {
    "bridge": {"vlanFiltering": IFLA_BR_VLAN_FILTERING},
    "vlan": {"vlanId": IFLA_VLAN_ID},
    "vxlan": {
        "group": IFLA_VXLAN_GROUP,
        "group6": IFLA_VXLAN_GROUP6,
        "local": IFLA_VXLAN_LOCAL,
        "local6": IFLA_VXLAN_LOCAL6,
        "port": IFLA_VXLAN_PORT,
    },
}


def attrs(buf):
    """The attributes of buf by type, the nested flag masked."""
    out = {}
    off = 0
    while off + 4 <= len(buf):
        alen, atype = struct.unpack_from("=HH", buf, off)
        if alen < 4:
            break
        out[atype & 0x3FFF] = buf[off + 4 : off + alen]
        off += (alen + 3) & ~3
    return out


def u32(b):
    return struct.unpack("=I", b[:4])[0]


def s32(b):
    return struct.unpack("=i", b[:4])[0]


def cstr(b):
    return b.split(b"\0", 1)[0].decode(errors="replace")


def link_message(mtype, body):
    family, _, hwtype, index, flags, change = struct.unpack_from("=BBHiII", body, 0)
    a = attrs(body[16:])
    rec = {
        "type": "NEWLINK" if mtype == RTM_NEWLINK else "DELLINK",
        "family": family,
        "ifindex": index,
        "flags": flags,
        "change": change,
        "hwType": hwtype,
        "address": a[IFLA_ADDRESS].hex() if IFLA_ADDRESS in a else None,
        "name": cstr(a[IFLA_IFNAME]) if IFLA_IFNAME in a else None,
        "mtu": IFLA_MTU in a,
        "master": u32(a[IFLA_MASTER]) if IFLA_MASTER in a else None,
        "link": s32(a[IFLA_LINK]) if IFLA_LINK in a else None,
        "netnsid": s32(a[IFLA_LINK_NETNSID]) if IFLA_LINK_NETNSID in a else None,
        "kind": None,
        "slaveKind": None,
        "infoData": False,
        "typedLink": None,
        "vni": None,
        "collectMetadata": None,
        "raw": {},
    }
    if IFLA_LINKINFO in a:
        li = attrs(a[IFLA_LINKINFO])
        if IFLA_INFO_KIND in li:
            rec["kind"] = cstr(li[IFLA_INFO_KIND])
        if IFLA_INFO_SLAVE_KIND in li:
            rec["slaveKind"] = cstr(li[IFLA_INFO_SLAVE_KIND])
        if IFLA_INFO_DATA in li:
            rec["infoData"] = True
            data = attrs(li[IFLA_INFO_DATA])
            t = TYPED_LINK.get(rec["kind"])
            if t is not None and t in data:
                rec["typedLink"] = u32(data[t])
            for key, attr in RAW_DATA.get(rec["kind"], {}).items():
                rec["raw"][key] = data[attr].hex() if attr in data else None
            if rec["kind"] == "vxlan":
                if IFLA_VXLAN_ID in data:
                    rec["vni"] = u32(data[IFLA_VXLAN_ID])
                if IFLA_VXLAN_COLLECT_METADATA in data:
                    rec["collectMetadata"] = data[IFLA_VXLAN_COLLECT_METADATA][0]
    return rec


def messages(data):
    off = 0
    while off + 16 <= len(data):
        mlen, mtype, _, seq, _ = struct.unpack_from("=IHHII", data, off)
        if mlen < 16:
            break
        yield mtype, seq, data[off + 16 : off + mlen]
        off += (mlen + 3) & ~3


def main():
    out = open(sys.argv[1], "w", buffering=1)
    sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_ROUTE)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
    sock.bind((0, RTMGRP_LINK))

    # the dump, as zebra asks it: AF_PACKET
    req = struct.pack("=IHHII", 32, RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP, 1, 0)
    req += struct.pack("=BBHiII", AF_PACKET, 0, 0, 0, 0, 0)
    sock.send(req)
    while True:
        data = sock.recv(1 << 20)
        # the dump's replies carry its sequence number, events carry 0
        for mtype, seq, body in messages(data):
            if mtype in (RTM_NEWLINK, RTM_DELLINK):
                rec = link_message(mtype, body)
                rec["dump"] = seq == 1
                out.write(json.dumps(rec) + "\n")
            elif mtype == NLMSG_DONE and seq == 1:
                out.write(json.dumps({"dumpDone": True}) + "\n")
            elif mtype == NLMSG_ERROR:
                out.write(json.dumps({"error": s32(body)}) + "\n")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        os._exit(0)
