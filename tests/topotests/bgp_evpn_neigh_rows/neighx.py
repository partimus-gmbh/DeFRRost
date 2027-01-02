#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Neighbor rows of a device, read and written over netlink. No daemon.

    neighx.py show DEV       the rows of DEV in this network namespace
    neighx.py put DEV IP ROW write ROW there, whatever row the address has
    neighx.py run PROGRAM    the steps of PROGRAM in a fresh, empty namespace

A row is an object: ip, mac, state, learned (externally learned), valid
(externally validated, the mark of a row synchronized from a peer), router,
proto. iproute2 may be too old to print the extended flags, so the rows are
decoded here.

PROGRAM is a JSON list of steps, each a list [verb, arg...]. The namespace
has a bridge with VLAN 10, a port p0 with the host end h0, and the bridge's
VLAN device v10 with 10.0.0.1/24 and fd00::1/64. Every step answers with one
object. The verbs:

- put IP ROW [excl]: write ROW, create only with excl. Answers the errno.
- del IP, get IP [TYPE]: the errno, or the row. TYPE is the type in the
  header of the read.
- send IP: a datagram to IP, so that the kernel resolves it.
- says IP MAC: the host IP with MAC asks for the address of v10, by ARP or by
  a neighbor solicitation that names its MAC.
- advertises IP MAC: the host IP with MAC says to all, without a question, that
  it is a router. IPv6 alone.
- cmd COMMAND [CARRIER]: run it, wait until v10 has a carrier (true) or none
  (false) if given, and answer once the kernel tells nothing more.
- asks BITS: a write of a row with these extended flags for a device that nobody
  has, without leave to create a row.
- told: the messages since the last told step: new or del, the row, and
  whether the message names this program as its sender, nobody, or another.
- grown FAMILY COUNT: write COUNT permanent rows, read all rows, and make the
  kernel's table of FAMILY grow while the first answer of that read is handled.
  Answers how many of the COUNT the read lacks, and whether the kernel marked
  it as interrupted. The last step, its rows are not in what told says.
"""

import errno
import ipaddress
import json
import os
import socket
import struct
import subprocess
import sys
import time

REQUEST, ACK, DUMP = 1, 4, 0x300
REPLACE, EXCL, CREATE = 0x100, 0x200, 0x400
NEW, DEL, GET = 28, 29, 30
GET_TABLE = 66
NLMSG_ERROR, NLMSG_DONE = 2, 3
DUMP_INTR = 0x10
GROUP_NEIGH = 1 << 2
NDA_DST, NDA_LLADDR, NDA_PROTOCOL, NDA_FLAGS_EXT = 1, 2, 12, 15
NDTA_STATS = 7
NTF_EXT_LEARNED, NTF_ROUTER, NTF_EXT_EXT_VALIDATED = 0x10, 0x80, 4
STATES = {
    "NONE": 0,
    "INCOMPLETE": 1,
    "REACHABLE": 2,
    "STALE": 4,
    "DELAY": 8,
    "PROBE": 16,
    "FAILED": 32,
    "NOARP": 64,
    "PERMANENT": 128,
}
QUIET_S = 0.3
TIMEOUT_S = 5.0


def attr(kind, data):
    return struct.pack("HH", 4 + len(data), kind) + data + b"\0" * (-len(data) % 4)


def encode(ifindex, ip, row=None, kind=1):
    "The body of a message about ip on ifindex, with what row names."
    row = row or {}
    a = ipaddress.ip_address(ip)
    flags = (NTF_EXT_LEARNED if row.get("learned") else 0) | (
        NTF_ROUTER if row.get("router") else 0
    )
    family = socket.AF_INET if a.version == 4 else socket.AF_INET6
    state = STATES[row.get("state", "NONE")]
    out = struct.pack("BxxxiHBB", family, ifindex, state, flags, kind)
    out += attr(NDA_DST, a.packed)
    if row.get("mac"):
        out += attr(NDA_LLADDR, bytes.fromhex(row["mac"].replace(":", "")))
    if row.get("proto") is not None:
        out += attr(NDA_PROTOCOL, bytes([row["proto"]]))
    if row.get("valid") is not None:
        ext = NTF_EXT_EXT_VALIDATED if row["valid"] else 0
        out += attr(NDA_FLAGS_EXT, struct.pack("I", ext))
    return out


def decode(body):
    "(ifindex, row) of a neighbor message."
    _, ifindex, state, flags, _ = struct.unpack_from("BxxxiHBB", body)
    names = {v: k for k, v in STATES.items()}
    row = {
        "ip": None,
        "mac": None,
        "state": names.get(state, state),
        "learned": bool(flags & NTF_EXT_LEARNED),
        "valid": False,
        "router": bool(flags & NTF_ROUTER),
        "proto": 0,
    }
    off = 12
    while off + 4 <= len(body):
        length, kind = struct.unpack_from("HH", body, off)
        if length < 4:
            break
        value = body[off + 4 : off + length]
        if kind == NDA_DST:
            row["ip"] = str(ipaddress.ip_address(value))
        elif kind == NDA_LLADDR:
            row["mac"] = value.hex(":")
        elif kind == NDA_PROTOCOL:
            row["proto"] = value[0]
        elif kind == NDA_FLAGS_EXT:
            ext = struct.unpack("I", value)[0]
            row["valid"] = bool(ext & NTF_EXT_EXT_VALIDATED)
        off += (length + 3) & ~3
    return ifindex, row


def messages(data):
    "(type, sender, body) of each message of a datagram."
    while len(data) >= 16:
        length, kind, _, _, sender = struct.unpack_from("IHHII", data)
        yield kind, sender, data[16:length]
        data = data[(length + 3) & ~3 :]


def marked(data):
    "Whether the kernel says in a datagram that the dump it is part of was interrupted."
    while len(data) >= 16:
        length, _, flags = struct.unpack_from("IHH", data)
        if flags & DUMP_INTR:
            return True
        data = data[(length + 3) & ~3 :]
    return False


class Netlink:
    def __init__(self, groups=0):
        self.sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
        self.sock.bind((0, groups))
        self.sock.settimeout(TIMEOUT_S)
        self.port = self.sock.getsockname()[0]

    def ask(self, kind, flags, body):
        head = struct.pack("IHHII", 16 + len(body), kind, flags | REQUEST, 1, 0)
        self.sock.send(head + body)
        return self.sock.recv(1 << 20)

    def answer(self, kind, flags, body):
        "The errno's name (None: done), or the row a read answers with."
        for got, _, data in messages(self.ask(kind, flags, body)):
            if got == NLMSG_ERROR:
                err = -struct.unpack_from("i", data)[0]
                return errno.errorcode[err] if err else None
            return decode(data)[1]
        raise RuntimeError("no answer")

    def read_all(self, kind, body, heard=None):
        "The body of each message of a dump. heard is called with each datagram."
        data = self.ask(kind, DUMP, body)
        while True:
            if heard:
                heard(data)
            for got, _, part in messages(data):
                if got == NLMSG_DONE:
                    return
                if got == NLMSG_ERROR:
                    raise RuntimeError("the dump failed")
                yield part
            data = self.sock.recv(1 << 20)

    def dump(self, ifindex, heard=None):
        """Every row of the device. A table that grows gives each row another place, and
        a read that is under way passes over some, without a mark: then read again."""
        body = struct.pack("BxxxiHBB", 0, 0, 0, 0, 0)
        while True:
            grows = self.table_grows()
            found = [decode(part) for part in self.read_all(GET, body, heard)]
            if self.table_grows() == grows:
                return [row for idx, row in found if idx == ifindex]

    def table_grows(self):
        """{address family: how often its table of neighbors has grown}. Linux 7.0 has one
        table for all network namespaces, 7.4 has one for each."""
        grows = {}
        for body in self.read_all(GET_TABLE, struct.pack("Bxxx", 0)):
            off = 4
            while off + 4 <= len(body):
                length, kind = struct.unpack_from("HH", body, off)
                if length < 4:
                    break
                if kind & 0x3FFF == NDTA_STATS:
                    # allocs, destroys, hash_grows
                    grows[body[0]] = struct.unpack_from("QQQ", body, off + 4)[2]
                off += (length + 3) & ~3
        return grows


def shell(command):
    return subprocess.run(
        command, shell=True, check=False, capture_output=True, text=True
    )


class Steps:
    def __init__(self):
        for command in (
            "ip link set lo up",
            "ip link add br0 type bridge vlan_filtering 1 vlan_default_pvid 0",
            "ip link add p0 type veth peer name h0",
            "ip link set p0 master br0 up",
            "ip link set h0 up",
            "bridge vlan add dev br0 vid 10 self",
            "bridge vlan add dev p0 vid 10 pvid untagged",
            "ip link set br0 up",
            "ip link add link br0 name v10 type vlan id 10",
            "ip link set v10 up",
            "ip addr add 10.0.0.1/24 dev v10",
            "ip addr add fd00::1/64 dev v10 nodad",
        ):
            r = shell(command)
            if r.returncode:
                raise RuntimeError("%s: %s" % (command, r.stderr))
        self.wait_operstate(("up",))
        self.ifindex = socket.if_nametoindex("v10")
        self.request = Netlink()
        self.monitor = Netlink(GROUP_NEIGH)
        self.kept = []
        self.quiet()
        self.kept = []

    @staticmethod
    def wait_operstate(want):
        end = time.monotonic() + TIMEOUT_S
        while True:
            with open("/sys/class/net/v10/operstate", encoding="ascii") as f:
                state = f.read().strip()
            if state in want:
                return
            if time.monotonic() > end:
                raise RuntimeError("v10 is %s, not %s" % (state, want))
            time.sleep(0.01)

    def quiet(self):
        "Keep the messages about v10 until none came for QUIET_S."
        self.monitor.sock.settimeout(QUIET_S)
        while True:
            try:
                data = self.monitor.sock.recv(1 << 20)
            except socket.timeout:
                return
            for kind, sender, body in messages(data):
                if kind not in (NEW, DEL):
                    continue
                idx, row = decode(body)
                if idx != self.ifindex or not row["ip"]:
                    continue
                if ipaddress.ip_address(row["ip"]).is_multicast:
                    continue
                who = {self.request.port: "own", 0: None}.get(sender, "other")
                self.kept.append(["new" if kind == NEW else "del", row, who])

    def put(self, ip, row, how=None):
        flags = CREATE | (EXCL if how == "excl" else REPLACE)
        body = encode(self.ifindex, ip, row)
        return {"errno": self.request.answer(NEW, ACK | flags, body)}

    def delete(self, ip):
        return {"errno": self.request.answer(DEL, ACK, encode(self.ifindex, ip))}

    def get(self, ip, kind=0):
        got = self.request.answer(GET, 0, encode(self.ifindex, ip, kind=kind))
        return {"errno": got} if isinstance(got, str) else {"row": got}

    def send(self, ip):
        family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        with socket.socket(family, socket.SOCK_DGRAM) as s:
            s.sendto(b"x", (ip, 9))
        return {}

    @staticmethod
    def discovery(own, src, dst, kind, body):
        "A neighbor discovery message to the group dst, body without the MAC."
        body += own
        total = (
            src + dst + struct.pack("!II", len(body) + 4, 58) + bytes((kind, 0, 0, 0))
        )
        total = sum(
            struct.unpack("!%dH" % ((len(total) + len(body)) // 2), total + body)
        )
        while total >> 16:
            total = (total & 0xFFFF) + (total >> 16)
        body = struct.pack("!BBH", kind, 0, ~total & 0xFFFF) + body
        head = struct.pack("!IHBB", 6 << 28, len(body), 58, 255) + src + dst
        return b"\x33\x33" + dst[12:] + own + b"\x86\xdd" + head + body

    @staticmethod
    def advertises(ip, mac):
        src, own = ipaddress.ip_address(ip).packed, bytes.fromhex(mac.replace(":", ""))
        everybody = ipaddress.ip_address("ff02::1").packed
        body = b"\xa0\x00\x00\x00" + src + b"\x02\x01"
        with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as s:
            s.bind(("h0", 0))
            s.send(Steps.discovery(own, src, everybody, 136, body))
        return {}

    @staticmethod
    def says(ip, mac):
        src, own = ipaddress.ip_address(ip).packed, bytes.fromhex(mac.replace(":", ""))
        if len(src) == 4:
            dst = ipaddress.ip_address("10.0.0.1").packed
            body = struct.pack("!HHBBH", 1, 0x800, 6, 4, 1)
            body += own + src + bytes(6) + dst
            frame = b"\xff" * 6 + own + b"\x08\x06" + body
        else:
            target = ipaddress.ip_address("fd00::1").packed
            dst = ipaddress.ip_address("ff02::1:ff00:1").packed
            frame = Steps.discovery(own, src, dst, 135, bytes(4) + target + b"\x01\x01")
        with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as s:
            s.bind(("h0", 0))
            s.send(frame)
        return {}

    def cmd(self, command, carrier=None):
        r = shell(command)
        if carrier is not None:
            self.wait_operstate(("up",) if carrier else ("lowerlayerdown", "down"))
        self.quiet()
        return {"rc": r.returncode, "stderr": r.stderr}

    def asks(self, bits):
        body = encode(0x7FFFFFFF, "192.0.2.1", {"state": "STALE"})
        body += attr(NDA_FLAGS_EXT, struct.pack("I", bits))
        return {"errno": self.request.answer(NEW, ACK, body)}

    def grown(self, family, count):
        net, af = {
            "ipv4": ("10.%d.0.0", socket.AF_INET),
            "ipv6": ("fd00:%d::", socket.AF_INET6),
        }[family]
        other = Netlink()
        row = {"state": "PERMANENT", "mac": "02:00:00:00:00:bb"}

        def write(number, wanted):
            first = int(ipaddress.ip_address(net % number))
            for n in range(first + 1, first + 1 + wanted):
                ip = str(ipaddress.ip_address(n))
                body = encode(self.ifindex, ip, row)
                refused = other.answer(NEW, ACK | CREATE | REPLACE, body)
                if refused:
                    raise RuntimeError("%s: %s" % (ip, refused))
                yield ip

        marks, before = [], None

        def heard(data):
            nonlocal before
            marks.append(marked(data))
            if before is not None:
                return
            before = other.table_grows()[af]
            # a table grows once it has more rows than places
            for n, _ in enumerate(write(2, 1 << 17)):
                if n % 64 == 0 and other.table_grows()[af] != before:
                    return
            raise RuntimeError("the table does not grow")

        want = set(write(1, count))
        found = {r["ip"] for r in self.request.dump(self.ifindex, heard)}
        return {"lacks": len(want - found), "marked": any(marks)}

    def told(self):
        self.quiet()
        kept, self.kept = self.kept, []
        return {"told": kept}


def main():
    if sys.argv[1] == "show":
        print(json.dumps(Netlink().dump(socket.if_nametoindex(sys.argv[2]))))
        return
    if sys.argv[1] == "put":
        dev, ip, row = sys.argv[2:]
        body = encode(socket.if_nametoindex(dev), ip, json.loads(row))
        refused = Netlink().answer(NEW, ACK | CREATE | REPLACE, body)
        if refused:
            sys.exit("%s on %s: %s" % (ip, dev, refused))
        return
    steps = Steps()
    verbs = {
        "put": steps.put,
        "del": steps.delete,
        "get": steps.get,
        "send": steps.send,
        "says": steps.says,
        "advertises": steps.advertises,
        "cmd": steps.cmd,
        "asks": steps.asks,
        "told": steps.told,
        "grown": steps.grown,
    }
    out = [verbs[verb](*args) for verb, *args in json.loads(sys.argv[2])]
    print(json.dumps({"kernel": os.uname().release, "steps": out}))


if __name__ == "__main__":
    main()
