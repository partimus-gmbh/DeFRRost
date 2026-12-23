#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
FDB next hops, their groups and the VXLAN device's rows that point to a group,
daemon-free.

Run as root inside a fresh, empty network namespace:

    nhgx.py PROGRAM

PROGRAM is a JSON list of steps, each a list [verb, arg...]. Output is one
JSON object: the kernel release and one record per step.

- put ID CONTENT [HOW]: RTM_NEWNEXTHOP. CONTENT is a gateway's address or a
  list of members. HOW may have "flags" (any of create, excl, replace, without
  it create and replace), "fdb" (false: no FDB next hop) and "proto".
- del ID, get ID: RTM_DELNEXTHOP, RTM_GETNEXTHOP by number.
- row MAC ID: the VXLAN device's row of MAC points to the group ID.
- cmd COMMAND: a command, another program for the kernel.
- frames MAC N: N frames to MAC leave the VXLAN device, each a flow of its
  own. The record's "to" counts the underlay's packets by their destination.
- many N ROWS: N groups of three next hops, one of them with ROWS rows, then
  the changes of all of them. The record's "ms" has the times.

A record has the errno of the request and its text, the things of the kernel
by number after the step ("nh"), the rows by MAC ("rows"), and the messages of
the step ("told") with their sender: own (the socket of the request) or other.
The steps' messages end with a marker next hop, so no step waits for a time.
"""

import errno
import json
import os
import select
import socket
import struct
import subprocess
import sys
import time

NEWNH, DELNH, GETNH = 104, 105, 106
NEWNEIGH, DELNEIGH, GETNEIGH = 28, 29, 30
REQUEST, ACK, REPLACE, EXCL, CREATE, DUMP = 1, 4, 0x100, 0x200, 0x400, 0x300
FLAGS = {"create": CREATE, "excl": EXCL, "replace": REPLACE}
NHA_ID, NHA_GROUP, NHA_GATEWAY, NHA_FDB = 1, 2, 6, 11
NDA_LLADDR, NDA_NH_ID = 2, 13
NTF_SELF, NTF_EXT_LEARNED, NUD_REACHABLE = 0x02, 0x10, 0x02
SOL_NETLINK, ADD_MEMBERSHIP, EXT_ACK, STRICT = 270, 1, 11, 12
GROUP_NEIGH, GROUP_NEXTHOP = 3, 32
ZERO_MAC = "00:00:00:00:00:00"
MARKER = 60000
# the source of the frames a step sends
SOURCE = bytes.fromhex("020000000099")
PROTO_ZEBRA = 11


def sh(cmd):
    "A command that has to succeed."
    p = subprocess.run(cmd, shell=True, capture_output=True, text=True, check=False)
    if p.returncode:
        sys.exit("%s: %s" % (cmd, p.stderr))
    return p.stdout


def attr(typ, data=b""):
    "One netlink attribute, padded."
    return struct.pack("=HH", 4 + len(data), typ) + data + b"\0" * (-len(data) % 4)


def attrs(data):
    "The attributes of data by type."
    found = {}
    while len(data) >= 4:
        size, typ = struct.unpack_from("=HH", data)
        if size < 4:
            break
        found[typ & 0x3FFF] = data[4:size]
        data = data[(size + 3) & ~3 :]
    return found


def messages(data):
    "The netlink messages of one datagram: type, flags, sequence, sender, body."
    at = 0
    while at + 16 <= len(data):
        size, typ, flags, seq, pid = struct.unpack_from("=IHHII", data, at)
        yield typ, flags, seq, pid, data[at + 16 : at + size]
        at += (size + 3) & ~3


class Netlink:
    "A socket for requests, or with groups one that listens."

    def __init__(self, *groups):
        self.sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 24)
        self.sock.setsockopt(SOL_NETLINK, EXT_ACK, 1)
        self.sock.setsockopt(SOL_NETLINK, STRICT, 1)
        self.sock.bind((0, 0))
        self.pid = self.sock.getsockname()[0]
        for group in groups:
            self.sock.setsockopt(SOL_NETLINK, ADD_MEMBERSHIP, group)
        self.seq = 0

    def ask(self, typ, flags, body):
        "The errno's name or None, the kernel's text, and the bodies answered."
        self.seq += 1
        size = 16 + len(body)
        head = struct.pack("=IHHII", size, typ, REQUEST | flags, self.seq, self.pid)
        self.sock.send(head + body)
        got = []
        while True:
            for kind, flag, seq, _, data in messages(self.sock.recv(1 << 18)):
                if seq != self.seq:
                    continue
                if kind == 3:
                    return None, "", got
                if kind == 2:
                    code = -struct.unpack_from("=i", data)[0]
                    text = ""
                    if code and flag & 0x200:
                        skip = 20
                        if not flag & 0x100:
                            skip = 4 + struct.unpack_from("=I", data, 4)[0]
                        text = attrs(data[skip:]).get(1, b"").rstrip(b"\0").decode()
                    return errno.errorcode[code] if code else None, text, got
                got.append(data)
                if not flags & (ACK | DUMP):
                    return None, "", got


def number(value):
    "NHA_ID of value."
    return attr(NHA_ID, struct.pack("=I", value))


def nh_text(data):
    "The number and the content of a next hop message."
    family, _, proto, _, _ = struct.unpack_from("=BBBBI", data)
    a = attrs(data[8:])
    text = []
    if NHA_GROUP in a:
        members = a[NHA_GROUP]
        parts = []
        for at in range(0, len(members), 8):
            member, weight = struct.unpack_from("=IB", members, at)
            parts.append("%d%s" % (member, "" if not weight else "*%d" % (weight + 1)))
        text.append("group " + "/".join(parts))
    if NHA_GATEWAY in a:
        text.append("via " + socket.inet_ntop(family, a[NHA_GATEWAY]))
    if NHA_FDB in a:
        text.append("fdb")
    text.append("proto %d" % proto)
    return struct.unpack("=I", a[NHA_ID])[0], " ".join(text)


class Harness:
    "The kernel of one namespace and what it told."

    def __init__(self):
        self.own = Netlink()
        self.marker = Netlink()
        self.told = Netlink(GROUP_NEIGH, GROUP_NEXTHOP)
        self.vxlan = socket.if_nametoindex("vx0")

    def put(self, value, content, how=None, sock=None):
        "RTM_NEWNEXTHOP."
        how = how or {}
        flags = 0
        for name in how.get("flags", ["create", "replace"]):
            flags |= FLAGS[name]
        family, body = 0, number(value)
        if how.get("fdb", True):
            body += attr(NHA_FDB)
        if isinstance(content, str):
            family = socket.AF_INET6 if ":" in content else socket.AF_INET
            body += attr(NHA_GATEWAY, socket.inet_pton(family, content))
        else:
            members = b"".join(struct.pack("=IBBH", m, 0, 0, 0) for m in content)
            body += attr(NHA_GROUP, members)
        head = struct.pack("=BBBBI", family, 0, how.get("proto", PROTO_ZEBRA), 0, 0)
        return (sock or self.own).ask(NEWNH, flags | ACK, head + body)

    def delete(self, value, sock=None):
        "RTM_DELNEXTHOP."
        return (sock or self.own).ask(DELNH, ACK, bytes(8) + number(value))

    def row(self, mac, group):
        "The VXLAN device's row of mac points to group."
        flags = NTF_SELF | NTF_EXT_LEARNED
        head = struct.pack("=BBHiHBB", 7, 0, 0, self.vxlan, NUD_REACHABLE, flags, 0)
        body = attr(NDA_LLADDR, bytes.fromhex(mac.replace(":", "")))
        body += attr(NDA_NH_ID, struct.pack("=I", group))
        return self.own.ask(NEWNEIGH, CREATE | REPLACE | ACK, head + body)

    def things(self):
        "What the kernel has, by number."
        _, _, got = self.own.ask(GETNH, DUMP, bytes(8))
        return {str(k): v for k, v in map(nh_text, got)}

    def rows(self):
        "The device's rows of MACs that point to a group."
        found = {}
        if "vx0" not in [name for _, name in socket.if_nameindex()]:
            return found
        for r in json.loads(sh("bridge -j fdb show dev vx0") or "[]"):
            if r["mac"] != ZERO_MAC:
                found[r["mac"]] = r.get("nhid", r.get("dst"))
        return found

    def heard(self):
        "The messages since the last call, the marker's not among them."
        self.put(MARKER, "192.0.2.250", sock=self.marker)
        self.delete(MARKER, sock=self.marker)
        texts = []
        while True:
            for typ, _, _, pid, data in messages(self.told.sock.recv(1 << 18)):
                sender = "own" if pid == self.own.pid else "other"
                if typ in (NEWNH, DELNH):
                    value, text = nh_text(data)
                    if value == MARKER:
                        if typ == DELNH:
                            return texts
                        continue
                    verb = "new" if typ == NEWNH else "del"
                    texts.append("%s %d %s, %s" % (verb, value, text, sender))
                else:
                    mac = attrs(data[12:]).get(NDA_LLADDR, b"").hex(":")
                    if mac and mac != ZERO_MAC:
                        verb = "new" if typ == NEWNEIGH else "del"
                        texts.append("%s row %s" % (verb, mac))


def frames(mac, count):
    "Where the underlay's packets of count frames to mac go."
    out = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    out.bind(("vx0", 0))
    see = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    see.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 24)
    see.bind(("und", 3))
    before = dropped()
    head = bytes.fromhex(mac.replace(":", "")) + SOURCE
    for i in range(count):
        # each its own flow: another inner IPv4 address
        inner = struct.pack(
            "!BBHHHBBH4s4s",
            *(0x45, 0, 20, i, 0, 64, 17, 0),
            socket.inet_aton("198.51.100.%d" % (i % 250 + 1)),
            socket.inet_aton("203.0.113.%d" % (i // 250 + 1)),
        )
        out.send(head + struct.pack("!H", 0x0800) + inner + bytes(40))
    to = {}
    # the dummy sends in the call above: what is not there now never comes
    while select.select([see], [], [], 0.2)[0]:
        data = see.recv(4096)
        kind = struct.unpack_from("!H", data, 12)[0]
        # behind the UDP and the VXLAN header: the frame's destination, its source
        if kind == 0x0800 and data[56:62] == SOURCE:
            dst = socket.inet_ntoa(data[30:34])
        elif kind == 0x86DD and data[76:82] == SOURCE:
            dst = socket.inet_ntop(socket.AF_INET6, data[38:54])
        else:
            continue
        to[dst] = to.get(dst, 0) + 1
    return {"to": to, "dropped": dropped() - before}


def dropped():
    "The frames the VXLAN device could not send."
    stats = json.loads(sh("ip -j -s link show dev vx0"))[0]["stats64"]["tx"]
    return stats["dropped"] + stats["errors"] + stats["carrier_errors"]


def many(h, count, rows):
    "count groups with three next hops, rows rows on the first."
    ms, wrong = {}, []

    def timed(name, calls):
        start = time.monotonic()
        for error, text, _ in calls:
            if error:
                wrong.append("%s: %s %s" % (name, error, text))
        ms[name] = round((time.monotonic() - start) * 1000, 1)

    first = 100
    groups = range(first, first + count)
    new = {"flags": ["create", "excl"]}
    timed("next hops", (h.put(i, "192.0.2.%d" % (i + 1)) for i in (1, 2, 3)))
    timed("made", (h.put(g, [1, 2, 3], new) for g in groups))
    timed("read", (h.own.ask(GETNH, 0, bytes(8) + number(g)) for g in groups))
    timed("3 to 2", (h.put(g, [1, 2], {"flags": ["replace"]}) for g in groups))
    timed("2 to 3", (h.put(g, [1, 2, 3], {"flags": ["replace"]}) for g in groups))
    macs = ("02:00:00:00:%02x:%02x" % (i >> 8, i & 255) for i in range(rows))
    timed("rows", (h.row(mac, first) for mac in macs))
    record = {"ms": ms, "rows made": len(h.rows())}
    timed("a next hop deleted", (h.delete(i) for i in (3,)))
    texts = [v for k, v in h.things().items() if int(k) in groups]
    record["groups"] = {t: texts.count(t) for t in set(texts)}
    timed("a group deleted", (h.delete(i) for i in (first,)))
    record["rows left"] = len(h.rows())
    record["wrong"] = wrong[:5]
    return record


def step(h, verb, args):
    "One step's record."
    record = {}
    if verb == "put":
        record["error"], record["text"], _ = h.put(*args)
    elif verb == "del":
        record["error"], record["text"], _ = h.delete(*args)
    elif verb == "get":
        record["error"], _, got = h.own.ask(GETNH, 0, bytes(8) + number(args[0]))
        record["got"] = nh_text(got[0])[1] if got else None
    elif verb == "row":
        record["error"], record["text"], _ = h.row(*args)
    elif verb == "cmd":
        sh(args[0])
    elif verb == "frames":
        record.update(frames(*args))
    elif verb == "many":
        record.update(many(h, *args))
        return record
    else:
        sys.exit("no verb %s" % verb)
    record["told"] = h.heard()
    record["nh"] = h.things()
    record["rows"] = h.rows()
    return record


def main():
    "The underlay und, the VXLAN device vx0, then the program."
    for cmd in (
        "ip link set lo up",
        "ip link add und type dummy",
        "ip addr add 192.0.2.1/24 dev und",
        "ip addr add 2001:db8::1/64 dev und nodad",
        "ip link set und up",
        "ip link add vx0 type vxlan id 100 dstport 4789 local 192.0.2.1 nolearning",
        "ip link set vx0 up",
        # the flood list of vx0
        "bridge fdb append %s dev vx0 dst 192.0.2.2" % ZERO_MAC,
        "bridge fdb append %s dev vx0 dst 192.0.2.3" % ZERO_MAC,
    ):
        sh(cmd)
    h = Harness()
    h.heard()
    steps = [step(h, s[0], s[1:]) for s in json.loads(sys.argv[1])]
    print(json.dumps({"kernel": os.uname().release, "steps": steps}))


if __name__ == "__main__":
    main()
