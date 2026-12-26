#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
One bridge FDB key and its VXLAN device key, daemon-free.

Run as root inside a fresh, empty network namespace:

    fdbx.py PROGRAM [DEVICE]

PROGRAM is a JSON list of steps, each a list [verb, arg...]. Output is one
JSON object: the kernel release and, per step, what the kernel did (the
errno of a request, the notifications of the key's MAC up to a barrier,
the rows of the MAC afterwards, the answer of a read).

DEVICE is what vxlan0 is: single (the default, an external device whose rows
name their VNI) or one (a device for VNI 100 alone), single6 or one6 for
the same with IPv6 VTEPs. With "-full" behind it the device has room for
one MAC.

Every request is the netlink message zebra's netlink_macfdb_update_ctx()
and netlink_neigh_update_msg_encode() build, plus NLM_F_ACK to read the
errno. Three request shapes:

- local: the bridge's own entry (on the bridge, NTF_SELF, NUD_PERMANENT).
- rem: both rows in one message (NTF_MASTER | NTF_SELF on the VXLAN port).
- br: the bridge row only (NTF_MASTER without NTF_SELF on the VXLAN port).
- dev: the VXLAN device row only (NTF_SELF without NTF_MASTER).

NDA_MASTER names the bridge unless a step names another interface, an
index, or none. A step may rename br0 or vxlan0: requests, reads and the
decoding of rows name them by the index they got at setup. A dev request with VLAN 0 and NDA_MASTER naming vxlan0 is
the bridge-less request: DPLANE_MAC_REMOTE | DPLANE_MAC_SELF_ONLY with the
VXLAN device passed as the bridge, which carries no NDA_VLAN and names the
device in NDA_MASTER.

The bridge read is netlink_request_specific_mac() as zebra sends it for a
bridge key (NDA_LLADDR, NDA_VLAN, NDA_MASTER). The device read is the
NTF_SELF read with NDA_VNI on the VXLAN device that zebra builds for the
zero MAC, here for a unicast MAC.

A command step names br0 or vxlan0 by the index setup gave it as {br0}
or {vxlan0}. A bread_then step sends the bridge read and runs a command
before it takes the read's answer.

A dev step sends a request for the VXLAN device's row alone that names no
VLAN and no bridge: put, create (create only) or delete, with a VTEP, a
group or no destination at all. The VTEP "W" has the other address family.

An ext step sends another writer's bridge-only write with
NDA_FDB_EXT_ATTRS. A gone step waits for the row's DELNEIGH.

A set step brings both rows of M to one wish, whatever is there: it reads
them by key, compares and writes what differs. It gives the writes with
their errnos. A wish is an object: "want" is none, own (the bridge's own
entry), access (a static row with activity tracking on "port"), vxlan
(both rows, to "dst") or learn (the kernel's own learning), with "sticky"
and "inactive", and "unlearn" where a row on an access port has to go. A
create step sends the one message for both rows, create only, without a
look. A wipe step deletes whatever rows are there. A frame step sends a
frame for M from an access port and tells where the VXLAN device sent it. A
came_in step lets one come in through the tunnel and tells who got it.

Notifications are collected up to a barrier: a write of a marker MAC on a
bridge of its own, so that a step may flush br0 or take it down, or
for frames the learn of a marker source address sent from the same CPU
after them, so that no step waits for a fixed time.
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

RTM_NEWNEIGH, RTM_DELNEIGH, RTM_GETNEIGH = 28, 29, 30
NLM_F_REQUEST, NLM_F_ACK = 1, 4
NLM_F_DUMP = 0x300
NLM_F_REPLACE, NLM_F_EXCL, NLM_F_CREATE = 0x100, 0x200, 0x400
NLMSG_ERROR, NLMSG_DONE = 2, 3
NLM_F_ACK_TLVS = 0x200
AF_BRIDGE = 7
SOL_NETLINK, NETLINK_CAP_ACK, NETLINK_EXT_ACK = 270, 10, 11
RTNLGRP_NEIGH = 3

NTF_SELF, NTF_MASTER, NTF_EXT_LEARNED, NTF_STICKY = 0x02, 0x04, 0x10, 0x40
NUD_REACHABLE, NUD_NOARP, NUD_PERMANENT = 0x02, 0x40, 0x80
NDA_DST, NDA_LLADDR, NDA_VLAN, NDA_VNI = 1, 2, 5, 7
NDA_PORT, NDA_IFINDEX = 6, 8
NDA_MASTER, NDA_SRC_VNI, NDA_PROTOCOL, NDA_NH_ID = 9, 11, 12, 13
NDA_FDB_EXT_ATTRS = 14
NFEA_ACTIVITY_NOTIFY = 1
FDB_NOTIFY_BIT, FDB_NOTIFY_INACTIVE_BIT = 1, 2
RTPROT_ZEBRA = 11

VLAN, VNI = 100, 100
DSTS = {"A": "10.0.0.2", "B": "10.0.0.3"}
DSTS6 = {"A": "2001:db8::2", "B": "2001:db8::3"}
M = "00:00:5e:00:02:02"
MARK = "00:00:5e:00:02:fe"
HOST = "02:00:00:00:aa:01"

TIMEOUT_S = 5.0


def macb(s):
    return bytes.fromhex(s.replace(":", ""))


def macs(b):
    return ":".join("%02x" % x for x in b)


def sh(cmd):
    p = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    return p.returncode, p.stderr.strip()


def ifindex(name):
    try:
        return socket.if_nametoindex(name)
    except OSError:
        return 0


# The indexes of br0 and vxlan0 as setup() made them: a step may rename them.
IDX = {}


def port(name):
    """The index of br0 or vxlan0 as made, of any other interface by its name."""
    return IDX.get(name) or ifindex(name)


def ifname(i):
    try:
        return socket.if_indextoname(i)
    except OSError:
        return "if%d" % i


def attr(t, data):
    ln = 4 + len(data)
    return struct.pack("HH", ln, t) + data + b"\0" * ((4 - ln % 4) % 4)


def parse_attrs(b):
    out = {}
    while len(b) >= 4:
        ln, t = struct.unpack_from("HH", b)
        if ln < 4:
            break
        out[t & 0x3FFF] = b[4:ln]
        b = b[(ln + 3) & ~3 :]
    return out


def ndmsg(ifi, state, flags):
    return struct.pack("BxxxiHBB", AF_BRIDGE, ifi, state, flags, 0)


class NL:
    def __init__(self, groups=0):
        self.s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
        self.s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 22)
        self.s.setsockopt(SOL_NETLINK, NETLINK_EXT_ACK, 1)
        self.s.setsockopt(SOL_NETLINK, NETLINK_CAP_ACK, 1)
        self.s.bind((0, groups))
        self.seq = 1000

    def send(self, typ, flags, body):
        self.seq += 1
        self.s.send(
            struct.pack("IHHII", 16 + len(body), typ, flags, self.seq, 0) + body
        )
        return self.seq

    def recv(self):
        """The messages of one datagram, waiting at most TIMEOUT_S."""
        self.s.settimeout(TIMEOUT_S)
        try:
            data = self.s.recv(1 << 20)
        except socket.timeout:
            raise RuntimeError("no netlink message within %.0f s" % TIMEOUT_S)
        out = []
        while len(data) >= 16:
            ln, typ, fl, seq, _ = struct.unpack_from("IHHII", data)
            out.append((typ, fl, seq, data[16:ln]))
            data = data[(ln + 3) & ~3 :]
        return out

    def answer(self, seq):
        """All messages of request seq up to its error or done message."""
        got = []
        while True:
            for typ, fl, s, body in self.recv():
                if s != seq:
                    continue
                got.append((typ, fl, body))
                if typ in (NLMSG_ERROR, NLMSG_DONE):
                    return got


def errof(fl, body):
    err = -struct.unpack_from("i", body)[0]
    msg = ""
    if fl & NLM_F_ACK_TLVS:
        msg = parse_attrs(body[20:]).get(1, b"").rstrip(b"\0").decode(errors="replace")
    return err, msg


def row(typ, body):
    """A neighbor message decoded as the owner decodes it."""
    _, ifi, state, flags, _ = struct.unpack_from("BxxxiHBB", body)
    a = parse_attrs(body[12:])
    r = {
        "msg": {RTM_NEWNEIGH: "NEW", RTM_DELNEIGH: "DEL"}.get(typ, str(typ)),
        "mac": macs(a[NDA_LLADDR]) if NDA_LLADDR in a else None,
        "dev": ifname(ifi),
        "local": bool(state & NUD_PERMANENT),
        "static": bool(state & NUD_NOARP),
        "sticky": bool(flags & NTF_STICKY),
        "ext": bool(flags & NTF_EXT_LEARNED),
    }
    if NDA_MASTER in a and not flags & NTF_SELF:
        r["kind"] = "bridge"
        r["vlan"] = struct.unpack("H", a[NDA_VLAN][:2])[0] if NDA_VLAN in a else 0
        act = parse_attrs(a.get(NDA_FDB_EXT_ATTRS, b"")).get(
            NFEA_ACTIVITY_NOTIFY, b"\0"
        )
        r["notify"] = bool(act[0] & FDB_NOTIFY_BIT)
        r["inactive"] = bool(act[0] & FDB_NOTIFY_INACTIVE_BIT)
    elif flags & NTF_SELF and ifi == IDX.get("vxlan0"):
        r["kind"] = "device"
        if NDA_DST in a:
            v = a[NDA_DST]
            r["dst"] = socket.inet_ntop(
                socket.AF_INET if len(v) == 4 else socket.AF_INET6, v
            )
        if NDA_NH_ID in a:
            r["nh"] = struct.unpack("I", a[NDA_NH_ID][:4])[0]
        if NDA_SRC_VNI in a:
            r["vni"] = struct.unpack("I", a[NDA_SRC_VNI][:4])[0]
        if NDA_PORT in a:
            r["port"] = struct.unpack("!H", a[NDA_PORT][:2])[0]
        if NDA_VNI in a:
            r["to_vni"] = struct.unpack("I", a[NDA_VNI][:4])[0]
        if NDA_IFINDEX in a:
            r["via"] = ifname(struct.unpack("I", a[NDA_IFINDEX][:4])[0])
    else:
        r["kind"] = "other"
    return r


MARKS = ("local", "static", "sticky", "ext")


def marks(r):
    return {m for m in MARKS if r[m]}


def bridge_steps(found, wish):
    """What brings the bridge row found (None without one) to wish: a list
    of put, delete (at the place where the row was found), clear (at the
    VXLAN port, where a put has just moved it) and age (a dynamic put on
    the port of the row). A dynamic put on the VXLAN port clears no mark of
    the row it finds, and no put clears "ext", so a row with a mark too many
    is deleted. A row on an access port makes no room for one on the VXLAN
    port by a delete: it is overwritten first."""
    want = wish["want"]
    wanted = {
        "own": {"local"},
        "access": {"static"},
        "vxlan": {"static"} if wish.get("sticky") else {"ext"},
    }.get(want)
    if wanted is not None and wish.get("sticky"):
        wanted.add("sticky")
    if found is None:
        return ["put"] if wanted else []
    dev = found["dev"]
    own, vx = dev == "br0", dev == "vxlan0"
    many = wanted is not None and bool(marks(found) - wanted)
    marked = own or (found["notify"] if not vx else found["sticky"] or found["ext"])
    if wanted is None:
        if own:
            return ["delete"] if want == "none" else []
        if not vx and wish.get("unlearn"):
            return ["delete"]
        if not marked:
            return []
        return ["delete"] if vx or want == "none" else ["age"]
    place = {"own": "br0", "access": wish.get("port"), "vxlan": "vxlan0"}[want]
    if dev == place and marks(found) == wanted:
        # inactive stays until a frame comes, a put does not clear it
        if found["notify"] == (want == "access") and (
            found["inactive"] or not wish.get("inactive")
        ):
            return []
    zebras = vx and marked
    if want == "access" and not zebras:
        return ["put"]
    if want == "vxlan" and not own and not zebras:
        return ["put", "clear", "put"] if many else ["put"]
    return ["delete", "put"] if many else ["put"]


class Harness:
    def __init__(self):
        self.mon = NL(groups=1 << (RTNLGRP_NEIGH - 1))
        self.req = NL()
        self.marks = 0

    # -- barriers -----------------------------------------------------------

    def collect(self, until):
        """Notifications of M up to the first one for which until() holds."""
        got = []
        while True:
            for typ, _, _, body in self.mon.recv():
                if typ not in (RTM_NEWNEIGH, RTM_DELNEIGH):
                    continue
                r = row(typ, body)
                if until(r):
                    return got
                if r["mac"] == M:
                    got.append(r)

    def barrier(self):
        """A marker written and deleted on the bridge brm: every
        notification before its own came first."""
        for typ, fl in (
            (RTM_NEWNEIGH, NLM_F_CREATE | NLM_F_REPLACE),
            (RTM_DELNEIGH, 0),
        ):
            body = ndmsg(ifindex("brm"), NUD_PERMANENT, NTF_SELF)
            body += attr(NDA_LLADDR, macb(MARK))
            err, msg = self.ack(
                self.req.send(typ, fl | NLM_F_REQUEST | NLM_F_ACK, body)
            )
            if err:
                raise RuntimeError("marker refused: %d %s" % (err, msg))
        return self.collect(lambda r: r["mac"] == MARK and r["msg"] == "DEL")

    # -- requests -----------------------------------------------------------

    def msg(self, op, mac=M, sticky=False, dst=None, vid=VLAN, vni=VNI, master="br0"):
        """(type, nlflags, body) of zebra's message for op."""
        br, vx = port("br0"), port("vxlan0")
        kind, _, what = op.partition("_")
        state = NUD_REACHABLE
        if kind == "local":
            ifi, flags, state, vni, dst = br, NTF_SELF, NUD_PERMANENT, 0, None
        else:
            ifi = vx
            flags = {"rem": NTF_MASTER | NTF_SELF, "br": NTF_MASTER, "dev": NTF_SELF}[
                kind
            ]
            if sticky:
                flags |= NTF_STICKY
                state |= NUD_NOARP
            else:
                flags |= NTF_EXT_LEARNED
        body = ndmsg(ifi, state, flags)
        body += attr(NDA_PROTOCOL, bytes([RTPROT_ZEBRA]))
        body += attr(NDA_LLADDR, macb(mac))
        if isinstance(dst, int):
            body += attr(NDA_NH_ID, struct.pack("I", dst))
        elif dst is None:
            body += attr(NDA_DST, b"\0" * 16)
        else:
            body += attr(NDA_DST, socket.inet_aton(DSTS.get(dst, dst)))
        if vid:
            body += attr(NDA_VLAN, struct.pack("H", vid))
        if vni:
            body += attr(NDA_SRC_VNI, struct.pack("I", vni))
        if master is not None:
            idx = master if isinstance(master, int) else port(master)
            body += attr(NDA_MASTER, struct.pack("I", idx))
        if what == "add":
            return (
                RTM_NEWNEIGH,
                NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
                body,
            )
        return RTM_DELNEIGH, NLM_F_REQUEST | NLM_F_ACK, body

    def ack(self, seq):
        for typ, fl, body in self.req.answer(seq):
            if typ == NLMSG_ERROR:
                return errof(fl, body)
        return None, "no ack"

    def write(self, op, sticky=False, dst=None, vid=VLAN, vni=VNI, master="br0"):
        typ, fl, body = self.msg(
            op, sticky=sticky, dst=dst, vid=vid, vni=vni, master=master
        )
        err, msg = self.ack(self.req.send(typ, fl, body))
        return {"errno": err, "extack": msg, "ntf": self.barrier()}

    def dev(self, op, dst=None, sticky=False, src_vni=True):
        """The device's row alone: no VLAN and no bridge in the request."""
        flags = NTF_SELF | (NTF_STICKY if sticky else NTF_EXT_LEARNED)
        body = ndmsg(
            port("vxlan0"), NUD_REACHABLE | (NUD_NOARP if sticky else 0), flags
        )
        body += attr(NDA_PROTOCOL, bytes([RTPROT_ZEBRA])) + attr(NDA_LLADDR, macb(M))
        if isinstance(dst, int):
            body += attr(NDA_NH_ID, struct.pack("I", dst))
        elif dst is not None:
            v = DSTS[dst]
            family = socket.AF_INET6 if ":" in v else socket.AF_INET
            body += attr(NDA_DST, socket.inet_pton(family, v))
        if src_vni:
            body += attr(NDA_SRC_VNI, struct.pack("I", VNI))
        typ, fl = {
            "put": (RTM_NEWNEIGH, NLM_F_CREATE | NLM_F_REPLACE),
            "create": (RTM_NEWNEIGH, NLM_F_CREATE | NLM_F_EXCL),
            "delete": (RTM_DELNEIGH, 0),
        }[op]
        err, msg = self.ack(self.req.send(typ, fl | NLM_F_REQUEST | NLM_F_ACK, body))
        return {"errno": err, "extack": msg, "ntf": self.barrier()}

    def ext(self, name, state, notify=None, norefresh=False):
        """A bridge row of M on a port by another writer, with the
        activity bits (1 notify, 2 inactive) and "do not refresh"."""
        nest = b"" if notify is None else attr(1, bytes([notify]))
        nest += attr(2, b"") if norefresh else b""
        body = ndmsg(port(name), state, NTF_MASTER) + attr(NDA_LLADDR, macb(M))
        body += attr(NDA_VLAN, struct.pack("H", VLAN))
        body += attr(NDA_FDB_EXT_ATTRS | 0x8000, nest)
        fl = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE
        err, msg = self.ack(self.req.send(RTM_NEWNEIGH, fl, body))
        return {"errno": err, "extack": msg, "ntf": self.barrier()}

    # -- reads --------------------------------------------------------------

    def read(self, body):
        seq = self.req.send(RTM_GETNEIGH, NLM_F_REQUEST, body)
        out = []
        for typ, fl, b in self.read_answer(seq):
            if typ == NLMSG_ERROR:
                err, msg = errof(fl, b)
                out.append({"errno": err, "extack": msg})
            else:
                out.append(row(typ, b))
        return out

    def read_answer(self, seq):
        """A targeted read answers with one message, or with an error."""
        while True:
            for typ, fl, s, b in self.req.recv():
                if s == seq:
                    return [(typ, fl, b)]

    def bread_body(self, vid=VLAN):
        body = ndmsg(0, 0, 0) + attr(NDA_LLADDR, macb(M))
        if vid:
            body += attr(NDA_VLAN, struct.pack("H", vid))
        body += attr(NDA_MASTER, struct.pack("I", port("br0")))
        return body

    def bread(self, vid=VLAN):
        return self.read(self.bread_body(vid))

    def bread_then(self, cmd):
        """The bridge read sent, then cmd run before its answer is taken:
        the answer, the command's result and the notifications after it."""
        seq = self.req.send(RTM_GETNEIGH, NLM_F_REQUEST, self.bread_body())
        rc, err = sh(cmd.format(**IDX))
        out = []
        for typ, fl, b in self.read_answer(seq):
            if typ == NLMSG_ERROR:
                e, msg = errof(fl, b)
                out.append({"errno": e, "extack": msg})
            else:
                out.append(row(typ, b))
        return {"answer": out, "rc": rc, "stderr": err, "ntf": self.barrier()}

    def vread(self, vni=VNI):
        body = ndmsg(port("vxlan0"), 0, NTF_SELF) + attr(NDA_LLADDR, macb(M))
        body += attr(NDA_VNI, struct.pack("I", vni))
        return self.read(body)

    def rows(self):
        """Every row of M, from an AF_BRIDGE dump, without duplicates."""
        seq = self.req.send(RTM_GETNEIGH, NLM_F_REQUEST | NLM_F_DUMP, ndmsg(0, 0, 0))
        out = []
        for typ, _, body in self.req.answer(seq):
            if typ != RTM_NEWNEIGH:
                continue
            r = row(typ, body)
            if r["mac"] == M and r not in out:
                out.append(r)
        return {
            "bridge": [r for r in out if r["kind"] == "bridge"],
            "device": [r for r in out if r["kind"] == "device"],
            "other": [r for r in out if r["kind"] == "other"],
        }

    # -- one wish for both rows ----------------------------------------------

    def look(self):
        """The bridge row and the device row, None where there is none."""
        got = []
        for r in (self.bread()[0], self.vread()[0]):
            if r.get("errno") not in (None, errno.ENOENT):
                raise RuntimeError("read: %s" % r)
            got.append(None if "errno" in r else r)
        return got

    def put(self, op, wish, excl=False):
        dst = wish.get("dst")
        typ, fl, body = self.msg(op, sticky=wish.get("sticky", False), dst=dst)
        if excl:
            fl = fl & ~NLM_F_REPLACE | NLM_F_EXCL
        return self.ack(self.req.send(typ, fl, body))[0]

    def put_access(self, name, sticky=False, static=True, inactive=False):
        """zebra's row for a host on an access port."""
        act = (FDB_NOTIFY_BIT if static else 0) | (
            FDB_NOTIFY_BIT | FDB_NOTIFY_INACTIVE_BIT if inactive else 0
        )
        body = ndmsg(
            port(name),
            NUD_REACHABLE | (NUD_NOARP if static else 0),
            NTF_MASTER | (NTF_STICKY if sticky else 0),
        )
        body += attr(NDA_PROTOCOL, bytes([RTPROT_ZEBRA])) + attr(NDA_LLADDR, macb(M))
        body += attr(NDA_VLAN, struct.pack("H", VLAN))
        body += attr(
            NDA_FDB_EXT_ATTRS | 0x8000, attr(NFEA_ACTIVITY_NOTIFY, bytes([act]))
        )
        fl = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE
        return self.ack(self.req.send(RTM_NEWNEIGH, fl, body))[0]

    def put_bridge(self, wish):
        if wish["want"] == "own":
            return self.put("local_add", wish)
        if wish["want"] == "vxlan":
            return self.put("br_add", wish)
        return self.put_access(
            wish["port"], wish.get("sticky", False), True, wish.get("inactive", False)
        )

    def del_bridge(self, name):
        body = ndmsg(port(name), 0, NTF_SELF if name == "br0" else NTF_MASTER)
        body += attr(NDA_LLADDR, macb(M)) + attr(NDA_VLAN, struct.pack("H", VLAN))
        return self.ack(self.req.send(RTM_DELNEIGH, NLM_F_REQUEST | NLM_F_ACK, body))[0]

    def del_device(self, found):
        typ, fl, body = self.msg("dev_del", dst=found.get("nh", found.get("dst")))
        return self.ack(self.req.send(typ, fl, body))[0]

    def writes(self, wish):
        """The writes of a set step, each with its errno."""
        sent = []

        def did(what, err):
            sent.append([what, err])
            return err

        bridge, device = self.look()
        if wish["want"] == "vxlan":
            if bridge is None:
                if not did("create both", self.put("rem_add", wish, excl=True)):
                    return sent
                bridge, device = self.look()
            nh = isinstance(wish["dst"], int)
            new = {
                "nh" if nh else "dst": DSTS.get(wish["dst"], wish["dst"]),
                "sticky": bool(wish.get("sticky")),
                "ext": not wish.get("sticky"),
            }
            old = (
                {k: device[k] for k in ("nh", "dst", "sticky", "ext") if k in device}
                if device
                else None
            )
            if old != new:
                # an address and a group do not replace each other, and a
                # dynamic put does not clear sticky
                other = old and (
                    ("nh" in old) != nh
                    or any(old[m] != new[m] for m in ("sticky", "ext"))
                )
                if other:
                    did("device delete", self.del_device(device))
                if did("device put", self.put("dev_add", wish)):
                    # neither row stays on the VXLAN device: it looks up a
                    # flooded frame in its own table
                    if bridge and bridge["dev"] == "vxlan0":
                        did("bridge delete vxlan0", self.del_bridge("vxlan0"))
                    if old and not other:
                        did("device delete", self.del_device(device))
                    return sent
        for s in bridge_steps(bridge, wish):
            if s == "put":
                did("bridge put", self.put_bridge(wish))
            elif s == "age":
                did("bridge age", self.put_access(bridge["dev"], static=False))
            else:
                at = bridge["dev"] if s == "delete" else "vxlan0"
                did("bridge delete %s" % at, self.del_bridge(at))
        if wish["want"] != "vxlan" and device and (device["sticky"] or device["ext"]):
            did("device delete", self.del_device(device))
        return sent

    def wipe(self):
        bridge, device = self.look()
        if bridge:
            self.del_bridge(bridge["dev"])
        if device:
            self.del_device(device)
        if self.look() != [None, None]:
            raise RuntimeError("a row stays: %s" % self.look())

    # -- frames -------------------------------------------------------------

    def learn(self, src, host="h1"):
        """A frame with source src from the host end of a port, then a
        marker frame from the same CPU: its learn ends the step."""
        self.marks += 1
        mark = "02:00:00:00:fe:%02x" % (self.marks & 0xFF)
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
        s.bind((host, 0))
        for a in (src, mark):
            s.send(macb("02:00:00:00:ff:ff") + macb(a) + b"\x88\xb5" + b"\0" * 50)
        s.close()
        return {"ntf": self.collect(lambda r: r["mac"] == mark)}

    def sent_to(self):
        """Where the VXLAN device sends a frame for M from the host end of
        p1: [outer destination, VNI] of each copy. A frame for a marker
        behind it ends the step, so a flood entry has to be there."""
        out = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
        out.bind(("und", 3))
        out.settimeout(TIMEOUT_S)
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
        s.bind(("h1", 0))
        mark = "02:00:00:00:fd:01"
        for a in (M, mark):
            s.send(macb(a) + macb(HOST) + b"\x88\xb5" + b"\0" * 50)
        s.close()
        got = []
        while True:
            try:
                f = out.recv(2048)
            except socket.timeout:
                raise RuntimeError("the marker frame was not sent")
            # Ethernet, IPv4 without options, UDP to the VXLAN port
            if f[12:14] != b"\x08\0" or f[23] != 17 or f[36:38] != b"\x12\xb5":
                continue
            inner = macs(f[50:56])
            if inner == mark:
                out.close()
                return got
            if inner == M:
                vni = int.from_bytes(f[46:49], "big")
                got.append([socket.inet_ntoa(f[30:34]), vni])

    def came_in(self):
        """Where a frame for M goes that came in through the tunnel: the host
        ends of the ports that get it, and where the VXLAN device sends it
        again. A frame for an unknown MAC behind it is flooded to the ports
        and ends the step."""
        ears = {}
        for name in ("h1", "h2", "und"):
            ears[name] = socket.socket(
                socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)
            )
            ears[name].bind((name, 3))
        mark = "02:00:00:00:fd:02"
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        for a in (M, mark):
            inner = macb(a) + macb(HOST) + b"\x88\xb5" + b"\0" * 50
            head = struct.pack("!II", 0x08000000, VNI << 8)
            s.sendto(head + inner, ("10.0.0.1", 4789))
        s.close()
        got = {"ports": [], "to": []}
        for name in ("h1", "h2"):
            ears[name].settimeout(TIMEOUT_S)
            while True:
                try:
                    f = ears[name].recv(2048)
                except socket.timeout:
                    raise RuntimeError("the marker frame did not reach %s" % name)
                if macs(f[:6]) == mark:
                    break
                if macs(f[:6]) == M:
                    got["ports"].append(name)
        # the marker is through, so the frame in front of it is too
        ears["und"].setblocking(False)
        while True:
            try:
                f = ears["und"].recv(2048)
            except BlockingIOError:
                break
            if f[12:14] != b"\x08\0" or f[23] != 17 or f[36:38] != b"\x12\xb5":
                continue
            # the kernel sends frames of its own through the tunnel, MLD reports of h1 and h2
            inner = macs(f[50:56])
            if inner in (M, mark):
                got["to"].append([socket.inet_ntoa(f[30:34]), inner])
        for ear in ears.values():
            ear.close()
        return got


def setup(device="single"):
    local, plen = "10.0.0.1", 24
    device, _, full = device.partition("-")
    if device.endswith("6"):
        DSTS.update(DSTS6)
        local, plen = "2001:db8::1", 64
    DSTS["W"] = "10.0.0.9" if ":" in local else "2001:db8::9"
    single = device.startswith("single")
    for c in [
        "ip link set lo up",
        "ip link add und type dummy",
        "ip addr add %s/%d dev und" % (local, plen),
        "ip link set und up",
        "ip link add br0 type bridge stp_state 0 vlan_filtering 1 vlan_default_pvid 0"
        " mcast_snooping 0 ageing_time 8640000",
        "ip link set br0 address 02:00:00:00:00:01",
        "ip link add vxlan0 type vxlan dstport 4789 local %s nolearning %s"
        % (local, "external" if single else "id %d" % VNI)
        + (" maxaddress 1" if full else ""),
        "ip link set vxlan0 master br0 addrgenmode none",
        "bridge link set dev vxlan0 vlan_tunnel %s" % ("on" if single else "off"),
        "bridge link set dev vxlan0 learning off",
        "ip link add h1 type veth peer name p1",
        "ip link add h2 type veth peer name p2",
        "ip link set p1 master br0",
        "ip link set p2 master br0",
        "bridge vlan add vid 100 dev vxlan0",
        "bridge vlan add vid 100 dev vxlan0 "
        + ("tunnel_info id 100" if single else "pvid untagged"),
        "bridge vlan add vid 100 dev br0 self",
        "bridge vlan add vid 100 dev p1 pvid untagged",
        "bridge vlan add vid 100 dev p2 pvid untagged",
        "ip link set p1 up",
        "ip link set p2 up",
        "ip link set h1 up",
        "ip link set h2 up",
        "ip link set br0 up",
        "ip link set vxlan0 up",
        "ip link add brm type bridge vlan_default_pvid 0",
        "ip link set brm up",
        "ip nexthop add id 1 via %s fdb" % DSTS["A"],
        "ip nexthop add id 2 via %s fdb" % DSTS["B"],
        "ip nexthop add id 10 group 1 fdb",
        "ip nexthop add id 11 group 2 fdb",
        "ip nexthop add id 20 via %s dev und" % DSTS["A"],
    ]:
        rc, err = sh(c)
        if rc:
            raise RuntimeError("setup: %s: %s" % (c, err))
    for name in ("br0", "vxlan0"):
        IDX[name] = ifindex(name)
    # a frame is learnt only once its port forwards
    end = time.monotonic() + TIMEOUT_S
    for name in ("p1", "p2"):
        while open("/sys/class/net/%s/brport/state" % name).read().strip() != "3":
            if time.monotonic() > end:
                raise RuntimeError("setup: %s does not forward" % name)
            select.select([], [], [], 0.01)


def step(h, verb, args):
    """One step: a request, a read, a command, frames or the rows."""
    if verb in ("local_add", "local_del"):
        out = h.write(verb, vid=args[0] if args else VLAN)
    elif verb in ("rem_add", "br_add", "dev_add"):
        sticky, dst = args[0], args[1]
        vid = args[2] if len(args) > 2 else VLAN
        master = args[3] if len(args) > 3 else "br0"
        out = h.write(verb, sticky=sticky, dst=dst, vid=vid, master=master)
    elif verb in ("rem_del", "br_del", "dev_del"):
        dst = args[0] if args else None
        vid = args[1] if len(args) > 1 else VLAN
        master = args[2] if len(args) > 2 else "br0"
        out = h.write(verb, dst=dst, vid=vid, master=master)
    elif verb == "dev":
        out = h.dev(*args)
    elif verb == "bread":
        out = {"answer": h.bread(*args)}
        out["ntf"] = h.barrier()
    elif verb == "bread_then":
        out = h.bread_then(args[0])
    elif verb == "vread":
        out = {"answer": h.vread(*args)}
        out["ntf"] = h.barrier()
    elif verb == "cmd":
        rc, err = sh(args[0].format(**IDX))
        out = {"rc": rc, "stderr": err, "ntf": h.barrier()}
    elif verb == "ext":
        out = h.ext(*args)
    elif verb == "gone":
        out = {"ntf": h.collect(lambda r: r["mac"] == M and r["msg"] == "DEL")}
    elif verb == "learn":
        out = h.learn(*args)
    elif verb == "set":
        out = {"found": h.look(), "sent": h.writes(args[0]), "ntf": h.barrier()}
    elif verb == "create":
        out = {"errno": h.put("rem_add", args[0], excl=True), "ntf": h.barrier()}
    elif verb == "access":
        out = {"errno": h.put_access(*args), "ntf": h.barrier()}
    elif verb == "frame":
        out = {"to": h.sent_to(), "ntf": h.barrier()}
    elif verb == "came_in":
        out = dict(h.came_in(), ntf=h.barrier())
    elif verb == "wipe":
        h.wipe()
        out = {"ntf": h.barrier()}
    elif verb == "rows":
        out = {}
    elif verb == "links":
        out = {"links": {n: ifindex(n) for n in sorted(os.listdir("/sys/class/net"))}}
    else:
        raise ValueError(verb)
    out["step"] = [verb] + list(args)
    out["rows"] = h.rows()
    return out


def main():
    prog = json.loads(sys.argv[1])
    # one CPU: a marker frame is learnt after the frames sent before it
    os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    h = Harness()
    setup(*sys.argv[2:])
    h.barrier()
    res = {"kernel": os.uname().release, "steps": [step(h, s[0], s[1:]) for s in prog]}
    print(json.dumps(res))
    return 0


if __name__ == "__main__":
    sys.exit(main())
