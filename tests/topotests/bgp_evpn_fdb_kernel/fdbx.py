#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
One bridge FDB key and its VXLAN device key, daemon-free.

Run as root inside a fresh, empty network namespace:

    fdbx.py PROGRAM

PROGRAM is a JSON list of steps, each a list [verb, arg...]. Output is one
JSON object: the kernel release and, per step, what the kernel did (the
errno of a request, the notifications of the key's MAC up to a barrier,
the rows of the MAC afterwards, the answer of a read).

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

An ext step sends another writer's bridge-only write with
NDA_FDB_EXT_ATTRS. A gone step waits for the row's DELNEIGH.

Notifications are collected up to a barrier: a write of a marker MAC on a
bridge of its own, so that a step may flush br0 or take it down, or
for frames the learn of a marker source address sent from the same CPU
after them, so that no step waits for a fixed time.
"""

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
NLM_F_REPLACE, NLM_F_CREATE = 0x100, 0x400
NLMSG_ERROR, NLMSG_DONE = 2, 3
NLM_F_ACK_TLVS = 0x200
AF_BRIDGE = 7
SOL_NETLINK, NETLINK_CAP_ACK, NETLINK_EXT_ACK = 270, 10, 11
RTNLGRP_NEIGH = 3

NTF_SELF, NTF_MASTER, NTF_EXT_LEARNED, NTF_STICKY = 0x02, 0x04, 0x10, 0x40
NUD_REACHABLE, NUD_NOARP, NUD_PERMANENT = 0x02, 0x40, 0x80
NDA_DST, NDA_LLADDR, NDA_VLAN, NDA_VNI = 1, 2, 5, 7
NDA_MASTER, NDA_SRC_VNI, NDA_PROTOCOL, NDA_NH_ID = 9, 11, 12, 13
NDA_FDB_EXT_ATTRS = 14
RTPROT_ZEBRA = 11

VLAN, VNI = 100, 100
DSTS = {"A": "10.0.0.2", "B": "10.0.0.3"}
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
    else:
        r["kind"] = "other"
    return r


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


def setup():
    for c in [
        "ip link set lo up",
        "ip link add und type dummy",
        "ip addr add 10.0.0.1/24 dev und",
        "ip link set und up",
        "ip link add br0 type bridge stp_state 0 vlan_filtering 1 vlan_default_pvid 0"
        " mcast_snooping 0 ageing_time 8640000",
        "ip link set br0 address 02:00:00:00:00:01",
        "ip link add vxlan0 type vxlan dstport 4789 local 10.0.0.1 nolearning external",
        "ip link set vxlan0 master br0 addrgenmode none",
        "bridge link set dev vxlan0 vlan_tunnel on",
        "bridge link set dev vxlan0 learning off",
        "ip link add h1 type veth peer name p1",
        "ip link add h2 type veth peer name p2",
        "ip link set p1 master br0",
        "ip link set p2 master br0",
        "bridge vlan add vid 100 dev vxlan0",
        "bridge vlan add vid 100 dev vxlan0 tunnel_info id 100",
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
        "ip nexthop add id 1 via 10.0.0.2 fdb",
        "ip nexthop add id 2 via 10.0.0.3 fdb",
        "ip nexthop add id 10 group 1 fdb",
        "ip nexthop add id 11 group 2 fdb",
        "ip nexthop add id 20 via 10.0.0.2 dev und",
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
    setup()
    h.barrier()
    res = {"kernel": os.uname().release, "steps": [step(h, s[0], s[1:]) for s in prog]}
    print(json.dumps(res))
    return 0


if __name__ == "__main__":
    sys.exit(main())
