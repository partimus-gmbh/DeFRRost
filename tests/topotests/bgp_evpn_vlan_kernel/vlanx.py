#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The VLANs of one bridge port as the kernel tells them, daemon-free.

Run as root inside a fresh, empty network namespace:

    vlanx.py PROGRAM

PROGRAM is a JSON list of steps, each a list [verb, arg...]. Output is one
JSON object: the kernel release and one record per step.

- sh CMD: runs a command. The record has its exit status and the messages
  the kernel sent for it on the link and the bridge VLAN group, up to a
  barrier. An error the kernel set on the listening socket is a message of
  its own ("ERROR").
- fill N [FIRST]: N VLANs from FIRST (2) on, each on a VNI that does not
  follow the one before, so that no two of them share a range entry. Its
  messages are not looked at.
- read PORT: RTM_GETVLAN for this one interface, a name or an index. The
  record has the rows, the number of messages, the error at the end and
  whether a message had NLM_F_DUMP_INTR. It keeps the answer itself in
  "bytes": each netlink message in base64, the end mark or the error too.
- read_plain PORT: the same request on a socket without strict checking.
- read_zebra PORT: the request as zebra sends it, without strict checking
  and with the attribute that asks for statistics.
- read_then PORT CMD...: the same request, but CMD runs after the first
  message of the answer was taken. The rest of the answer follows, then
  the messages CMD caused.
- tunnel VID ID [LAST LASTID]: maps a VLAN, or the VLANs VID to LAST, to a
  tunnel ID as it is given, whatever its size. The record has the errno.
- links PORT: the bridge family's link dump with VLANs, decoded for PORT.
- storm SEED BURSTS MOVES FULL: a second process changes the VLANs 2 to
  FULL + 1 of vx0, and with MOVES moves it between br0 and br1, while this
  one reads the port again as long as a message names it. The record
  counts what the answers were worth, see storm().
- pairs SEED BURSTS MOVES FULL: the same changes without a pause, and this
  process reads the port twice in a row as zebra does, see pairs().

The record of a read has the microseconds it took in "usec".

A row is [first VLAN, last VLAN, flags, state, first VNI or null].
"""

import base64
import json
import os
import random
import select
import socket
import struct
import subprocess
import sys
import time

RTM_NEWLINK, RTM_DELLINK, RTM_GETLINK, RTM_SETLINK = 16, 17, 18, 19
RTM_NEWVLAN, RTM_DELVLAN, RTM_GETVLAN = 112, 113, 114
NLM_F_REQUEST, NLM_F_ACK, NLM_F_DUMP_INTR, NLM_F_DUMP = 0x1, 0x4, 0x10, 0x300
NLMSG_ERROR, NLMSG_DONE = 2, 3
SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, NETLINK_EXT_ACK = 270, 1, 11
NETLINK_GET_STRICT_CHK = 12
SO_RCVBUFFORCE = 33
RTNLGRP_LINK, RTNLGRP_BRVLAN = 1, 33
AF_BRIDGE = 7
NLA_TYPE_MASK, NLA_F_NESTED = 0x3FFF, 0x8000

IFLA_MASTER, IFLA_TXQLEN, IFLA_AF_SPEC, IFLA_EXT_MASK = 10, 13, 26, 29
RTEXT_FILTER_BRVLAN = 2
IFLA_BRIDGE_VLAN_INFO, IFLA_BRIDGE_VLAN_TUNNEL_INFO = 2, 3
BRIDGE_VLANDB_ENTRY = 1
DUMP_FLAGS, DUMPF_STATS = 1, 1
ENTRY_INFO, ENTRY_RANGE, ENTRY_STATE, ENTRY_TUNNEL = 1, 2, 3, 4
TINFO_ID, TINFO_VID, TINFO_FLAGS = 1, 2, 3
VINFO_RANGE_BEGIN, VINFO_RANGE_END = 8, 16

NAMES = {
    RTM_NEWLINK: "NEWLINK",
    RTM_DELLINK: "DELLINK",
    RTM_NEWVLAN: "NEWVLAN",
    RTM_DELVLAN: "DELVLAN",
}
TIMEOUT_S = 20.0


def vni_of(vid):
    return 100000 + 7 * vid


def attr(t, data):
    ln = 4 + len(data)
    return struct.pack("HH", ln, t) + data + b"\0" * (-ln % 4)


def attrs(b):
    """(type, payload, length) of each attribute, up to the first bad one."""
    o = 0
    while o + 4 <= len(b):
        ln, t = struct.unpack_from("HH", b, o)
        if ln < 4 or o + ln > len(b):
            return
        yield t & NLA_TYPE_MASK, b[o + 4 : o + ln], ln
        o += (ln + 3) & ~3


def whole_messages(d):
    o = 0
    while o + 16 <= len(d):
        ln = struct.unpack_from("I", d, o)[0]
        yield d[o : o + ln]
        o += (ln + 3) & ~3


def messages(d):
    for m in whole_messages(d):
        _, t, fl, seq, _ = struct.unpack_from("IHHII", m)
        yield t, fl, seq, m[16:]


def sh(cmd, stdin=None):
    p = subprocess.run(cmd, shell=True, input=stdin, capture_output=True, text=True)
    return p.returncode, p.stderr.strip()


def index(port):
    return port if isinstance(port, int) else socket.if_nametoindex(port)


def ifname(i):
    try:
        return socket.if_indextoname(i)
    except OSError:
        return i


def vlan_rows(body):
    rows = []
    for t, v, _ in attrs(body[8:]):
        if t != BRIDGE_VLANDB_ENTRY:
            continue
        a = {k: x for k, x, _ in attrs(v)}
        flags, vid = struct.unpack_from("HH", a[ENTRY_INFO])
        end = struct.unpack_from("H", a[ENTRY_RANGE])[0] if ENTRY_RANGE in a else vid
        state = a[ENTRY_STATE][0] if ENTRY_STATE in a else None
        vni = None
        if ENTRY_TUNNEL in a:
            info = {k: x for k, x, _ in attrs(a[ENTRY_TUNNEL])}
            vni = struct.unpack_from("I", info[TINFO_ID])[0]
        rows.append([vid, end, flags, state, vni])
    return rows


def link_vlans(body):
    """What a reader of IFLA_AF_SPEC finds in a bridge family link message."""
    out = {
        "members": 0,
        "maps": 0,
        "spec": None,
        "master": None,
        "size": len(body) + 16,
    }
    for t, v, ln in attrs(body[16:]):
        if t == IFLA_MASTER:
            out["master"] = ifname(struct.unpack("I", v)[0])
        if t == IFLA_AF_SPEC:
            kinds = [k for k, _, _ in attrs(v)]
            out["spec"] = ln
            out["members"] = kinds.count(IFLA_BRIDGE_VLAN_INFO)
            out["maps"] = kinds.count(IFLA_BRIDGE_VLAN_TUNNEL_INFO)
    return out


class Request:
    """One request at a time, with its own sequence number."""

    def __init__(self, strict=True, stats=False):
        self.stats = stats
        self.s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
        if strict:
            self.s.setsockopt(SOL_NETLINK, NETLINK_GET_STRICT_CHK, 1)
        self.s.bind((0, 0))
        self.s.settimeout(TIMEOUT_S)
        self.seq = 0
        self.taken = []
        self.usec = 0

    def send(self, typ, flags, body):
        self.seq += 1
        n = 16 + len(body)
        self.s.send(
            struct.pack("IHHII", n, typ, NLM_F_REQUEST | flags, self.seq, 0) + body
        )

    def dump(self, typ, body, between=None):
        """The bodies of a dump, its error and its interrupted mark. What
        between does happens after the first message was taken. The
        datagrams are in taken, the time from the request to the end in usec."""
        out, intr = [], False
        self.taken = []
        began = time.monotonic_ns()
        self.send(typ, NLM_F_DUMP, body)
        while True:
            self.taken.append(self.s.recv(1 << 20))
            for t, fl, seq, b in messages(self.taken[-1]):
                if seq != self.seq:
                    continue
                intr = intr or bool(fl & NLM_F_DUMP_INTR)
                if t in (NLMSG_DONE, NLMSG_ERROR):
                    err = struct.unpack_from("i", b)[0] if len(b) >= 4 else 0
                    self.usec = (time.monotonic_ns() - began) // 1000
                    return out, -err, intr
                out.append(b)
            if between:
                between()
                between = None

    def port(self, ifindex, between=None):
        """RTM_GETVLAN for one interface."""
        body = struct.pack("BBHI", AF_BRIDGE, 0, 0, ifindex)
        if self.stats:
            body += attr(DUMP_FLAGS, struct.pack("I", DUMPF_STATS))
        msgs, err, intr = self.dump(RTM_GETVLAN, body, between)
        rows = [r for b in msgs for r in vlan_rows(b)]
        named = sorted({struct.unpack_from("I", b, 4)[0] for b in msgs})
        return {
            "rows": rows,
            "messages": len(msgs),
            "errno": err,
            "intr": intr,
            "named": [ifname(i) for i in named],
        }

    def port_bytes(self, ifindex, between=None):
        """The same, with the kernel's messages as they came and the time."""
        ans = self.port(ifindex, between)
        ans["usec"] = self.usec
        ans["bytes"] = [
            base64.b64encode(m).decode() for d in self.taken for m in whole_messages(d)
        ]
        return ans

    def tunnel(self, ifindex, vid, tid, last=None, last_tid=None):
        """Maps VLANs to tunnel IDs. bridge(8) checks an ID, this does not."""
        ends = [(vid, tid, 0)]
        if last is not None:
            ends = [(vid, tid, VINFO_RANGE_BEGIN), (last, last_tid, VINFO_RANGE_END)]
        spec = b""
        for v, i, flags in ends:
            info = attr(TINFO_ID, struct.pack("I", i))
            info += attr(TINFO_VID, struct.pack("H", v))
            info += attr(TINFO_FLAGS, struct.pack("H", flags))
            spec += attr(IFLA_BRIDGE_VLAN_TUNNEL_INFO | NLA_F_NESTED, info)
        body = struct.pack("BBHiII", AF_BRIDGE, 0, 0, ifindex, 0, 0)
        body += attr(IFLA_AF_SPEC | NLA_F_NESTED, spec)
        self.send(RTM_SETLINK, NLM_F_ACK, body)
        for t, _, seq, b in messages(self.s.recv(1 << 20)):
            if t == NLMSG_ERROR and seq == self.seq:
                return -struct.unpack_from("i", b)[0]
        raise RuntimeError("no answer to the mapping")

    def link(self, ifindex):
        body = struct.pack("BBHiII", AF_BRIDGE, 0, 0, 0, 0, 0)
        body += attr(IFLA_EXT_MASK, struct.pack("I", RTEXT_FILTER_BRVLAN))
        msgs, err, intr = self.dump(RTM_GETLINK, body)
        own = [b for b in msgs if struct.unpack_from("i", b, 4)[0] == ifindex]
        return {"errno": err, "intr": intr, "ports": [link_vlans(b) for b in own]}

    def mark(self, n):
        """Changes the marker interface: its link message is a barrier."""
        body = struct.pack("BBHiII", 0, 0, 0, index("mark"), 0, 0)
        body += attr(IFLA_TXQLEN, struct.pack("I", n))
        self.send(RTM_SETLINK, NLM_F_ACK, body)
        for _, _, _, b in messages(self.s.recv(1 << 20)):
            if struct.unpack_from("i", b)[0]:
                raise RuntimeError("the marker could not be set")


def as_zebra():
    return Request(strict=False, stats=True)


class Listener:
    """The link and the bridge VLAN group on one socket, as zebra has them."""

    def __init__(self, req):
        self.req = req
        self.marks = 10000
        self.s = None
        self.reopen()

    def reopen(self):
        """A new socket: what was sent before is not looked at."""
        if self.s:
            self.s.close()
        self.s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
        try:
            self.s.setsockopt(socket.SOL_SOCKET, SO_RCVBUFFORCE, 256 << 20)
        except PermissionError:  # a user namespace: good enough for small cases
            self.s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 256 << 20)
        self.s.bind((0, 0))
        for group in (RTNLGRP_LINK, RTNLGRP_BRVLAN):
            self.s.setsockopt(SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, group)
        self.s.settimeout(TIMEOUT_S)

    def take(self):
        """The next datagram, decoded: (what, interface index, detail)."""
        try:
            d = self.s.recv(1 << 22)
        except TimeoutError:
            raise
        except OSError as e:
            return [("ERROR", 0, os.strerror(e.errno))]
        out = []
        for t, _, _, b in messages(d):
            ifindex = struct.unpack_from("i", b, 4)[0]
            if t in (RTM_NEWVLAN, RTM_DELVLAN):
                out.append((NAMES[t], ifindex, vlan_rows(b)))
            elif b[0] == AF_BRIDGE:
                out.append((NAMES[t] + "/bridge", ifindex, link_vlans(b)))
            else:
                a = {k: v for k, v, _ in attrs(b[16:])}
                master = (
                    struct.unpack("I", a[IFLA_MASTER])[0] if IFLA_MASTER in a else 0
                )
                qlen = struct.unpack("I", a[IFLA_TXQLEN])[0] if IFLA_TXQLEN in a else 0
                detail = {"master": ifname(master) if master else None, "qlen": qlen}
                out.append((NAMES[t], ifindex, detail))
        return out

    def barrier(self):
        """Every message up to one this call causes itself."""
        self.marks += 1
        self.req.mark(self.marks)
        mark, out = index("mark"), []
        while True:
            for what, ifindex, detail in self.take():
                if ifindex == mark:
                    if detail.get("qlen") == self.marks:
                        return out
                    continue
                out.append([what, ifname(ifindex), detail])

    def pending(self):
        return bool(select.select([self.s], [], [], 0)[0])


def fill(n, first=2):
    lines = []
    for v in range(first, first + n):
        lines.append("vlan add dev vx0 vid %d" % v)
        lines.append("vlan add dev vx0 vid %d tunnel_info id %d" % (v, vni_of(v)))
    return sh("bridge -force -batch -", "\n".join(lines) + "\n")


def kept(vid):
    """A VLAN no storm touches."""
    return vid % 10 == 1


def burst(rng, moves, full):
    """One burst of changes of vx0, which has the VLANs 2 to full + 1."""
    lines = []
    for _ in range(rng.randint(1, 60)):
        v = rng.choice([x for x in range(2, full + 2) if not kept(x)])
        last = v
        while rng.random() < 0.5 and not kept(last + 1):
            last += 1
        kind = rng.random()
        if kind < 0.45:
            lines.append("vlan del dev vx0 vid %d-%d" % (v, last))
        elif kind < 0.85:
            lines.append("vlan add dev vx0 vid %d" % v)
            lines.append("vlan add dev vx0 vid %d tunnel_info id %d" % (v, vni_of(v)))
        elif kind < 0.92:
            state = rng.choice(("blocking", "forwarding"))
            lines.append("vlan set dev vx0 vid %d state %s" % (v, state))
        else:
            lines.append("vlan add dev vx0 vid %d pvid" % v)
    half = len(lines) // 2
    sh("bridge -force -batch -", "\n".join(lines[:half]) + "\n")
    if moves:
        sh("ip link set vx0 master %s" % rng.choice(("br0", "br1")))
        sh("bridge link set dev vx0 vlan_tunnel on")
        fill(full)
    sh("bridge -force -batch -", "\n".join(lines[half:]) + "\n")


def writer(seed, bursts, moves, full, go, done):
    """One burst per byte read from go."""
    rng = random.Random(seed)
    for _ in range(bursts):
        os.read(go, 1)
        burst(rng, moves, full)
        os.write(done, b"d")
    os._exit(0)


def storm(req, lis, seed, bursts, moves, full):
    """Reads vx0 again as long as a message names it.

    The messages are taken after each answer. An answer with no message
    about vx0 behind it is quiet. One whose messages tell no other master
    is of the bridge told last: br1 gives each port VLAN 1, br0 does not."""
    go_r, go_w = os.pipe()
    done_r, done_w = os.pipe()
    child = os.fork()
    if child == 0:
        writer(seed, bursts, moves, full, go_r, done_w)
    vx0 = index("vx0")
    keys = "reads bells intr failed torn torn_one quiet quiet_torn compared unequal"
    out = dict.fromkeys(keys.split() + ["same_master", "other_bridge", "errors"], 0)
    out["wrong_at_rest"] = []
    told = {"master": "br0", "moves": 0}

    def rang():
        """The messages about vx0 that wait."""
        n = 0
        while lis.pending():
            for what, ifindex, detail in lis.take():
                out["errors"] += what == "ERROR"
                n += ifindex == vx0
                if ifindex == vx0 and what == "NEWLINK":
                    told["moves"] += detail["master"] != told["master"]
                    told["master"] = detail["master"]
        out["bells"] += n
        return n

    def read():
        """An answer, whether it is torn and whether a message is behind it."""
        before = told["moves"]
        ans = req.port(vx0)
        vids = [v for r in ans["rows"] for v in range(r[0], r[1] + 1)]
        rung = bool(rang())
        # a VLAN nobody touches is missing, or a VLAN stands twice
        want = {v for v in range(2, full + 2) if kept(v)}
        bad = len(vids) != len(set(vids)) or (not moves and not want <= set(vids))
        out["reads"] += 1
        out["intr"] += ans["intr"]
        out["failed"] += ans["errno"] != 0
        out["torn"] += bad
        out["torn_one"] += bad and ans["messages"] == 1
        if told["moves"] == before and (ans["messages"] == 1 or not rung):
            out["same_master"] += 1
            out["other_bridge"] += (1 in vids) != (told["master"] == "br1")
        return ans, bad, rung

    last = None
    for n in range(bursts):
        os.write(go_w, b"g")
        running, due = True, False
        while running or due:
            if running and select.select([done_r], [], [], 0)[0]:
                os.read(done_r, 1)
                running = False
            due = bool(rang()) or due
            if not due:
                continue
            ans, bad, due = read()
            if due:
                continue
            last = ans
            out["quiet"] += 1
            out["quiet_torn"] += bad
            again, _, due = read()
            if not due:
                out["compared"] += 1
                out["unequal"] += again != ans
        if read()[0] != last:
            out["wrong_at_rest"].append(n)
    if os.waitpid(child, 0)[1]:
        raise RuntimeError("the writer failed")
    return out


def pairs(req, seed, bursts, moves, full):
    """Reads vx0 twice in a row, again and again, while a writer changes it
    without a pause. A pair is equal if both answers say the same of each
    VLAN, however the kernel cut the ranges. The last pair is read at rest."""
    go_r, go_w = os.pipe()
    done_r, done_w = os.pipe()
    child = os.fork()
    if child == 0:
        writer(seed, bursts, moves, full, go_r, done_w)
    os.write(go_w, b"g" * bursts)
    vx0 = index("vx0")
    want = {v for v in range(2, full + 2) if kept(v)}
    out = dict.fromkeys("pairs equal torn equal_torn failed intr".split(), 0)
    left = bursts

    def facts(ans):
        return [
            (v, r[2] & 2, r[3], None if r[4] is None else r[4] + v - r[0])
            for r in ans["rows"]
            for v in range(r[0], r[1] + 1)
        ]

    def read():
        """Whether both answers say the same, and the second one's VLANs."""
        two = [req.port(vx0), req.port(vx0)]
        said = [facts(a) for a in two]
        torn = []
        for rows in said:
            vids = [r[0] for r in rows]
            missing = not moves and not want <= set(vids)
            torn.append(missing or len(vids) != len(set(vids)))
        failed = any(a["errno"] for a in two)
        same = said[0] == said[1] and not failed
        out["pairs"] += 1
        out["equal"] += same
        out["torn"] += any(torn)
        out["equal_torn"] += same and torn[0]
        out["failed"] += failed
        out["intr"] += any(a["intr"] for a in two)
        return same, said[1]

    while left:
        while left and select.select([done_r], [], [], 0)[0]:
            left -= len(os.read(done_r, left))
        read()
    if os.waitpid(child, 0)[1]:
        raise RuntimeError("the writer failed")
    first, second = read(), read()
    out["right_at_rest"] = first[0] and first == second
    return out


def setup():
    for c in [
        "ip link add mark type dummy",
        "ip link add br0 type bridge vlan_filtering 1 vlan_default_pvid 0",
        "ip link add br1 type bridge vlan_filtering 1 vlan_default_pvid 1",
        "ip link add vx0 type vxlan external dstport 4789 nolearning",
        "ip link set vx0 master br0",
        "bridge link set dev vx0 vlan_tunnel on",
        "ip link add d0 type dummy",
        "ip link set d0 master br0",
        "ip link set br0 up",
        "ip link set br1 up",
        "ip link set d0 up",
        "ip link set vx0 up",
    ]:
        rc, err = sh(c)
        if rc:
            raise RuntimeError("setup: %s: %s" % (c, err))


def step(req, lis, verb, args):
    if verb == "sh":
        rc, err = sh(args[0])
        return {"rc": rc, "stderr": err, "ntf": lis.barrier()}
    if verb == "fill":
        rc, err = fill(*args)
        lis.reopen()
        return {"rc": rc, "stderr": err[:200]}
    if verb == "read":
        return req.port_bytes(index(args[0]))
    if verb == "read_plain":
        return Request(strict=False).port_bytes(index(args[0]))
    if verb == "read_zebra":
        return as_zebra().port_bytes(index(args[0]))
    if verb == "tunnel":
        return {"errno": req.tunnel(index("vx0"), *args)}
    if verb == "read_then":
        rcs = []
        ans = req.port_bytes(
            index(args[0]), lambda: rcs.extend(sh(c)[0] for c in args[1:])
        )
        ans.update({"rcs": rcs, "ntf": lis.barrier()})
        return ans
    if verb == "links":
        return req.link(index(args[0]))
    if verb == "storm":
        return storm(req, lis, *args)
    if verb == "pairs":
        ans = pairs(as_zebra(), *args)
        lis.reopen()
        return ans
    raise ValueError(verb)


def main():
    prog = json.loads(sys.argv[1])
    req = Request()
    setup()
    lis = Listener(req)
    lis.barrier()
    steps = []
    for s in prog:
        rec = step(req, lis, s[0], s[1:])
        rec["step"] = s
        steps.append(rec)
    print(json.dumps({"kernel": os.uname().release, "steps": steps}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
