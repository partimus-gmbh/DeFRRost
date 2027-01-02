#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What the kernel answers to the tc messages themselves: exclusive puts,
deletes, dumps, notifications and qdiscs, as errno values and decoded
attributes. Daemon-free, no frame is sent.

Run as root inside a fresh, empty network namespace:

    mhtc.py CASE PARAMS

Arguments and output are those of mhkx.py. A step holds the answers of
its requests by name: 0 or the errno, with the kernel's own words beside
it in "why".
"""

import errno
import json
import mmap
import multiprocessing
import os
import socket
import struct
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))

# pylint: disable=C0413
from mhkx import (
    CHAIN_DROP,
    FIELD,
    FROM_VXLAN,
    H_CLEAR,
    H_JUMP,
    H_MARK,
    H_PEER,
    PREF_BIAS,
    PREF_CLEAR,
    PREF_JUMP,
    PREF_MARK,
    PREF_NONDF,
    PREF_PEER4,
    PREF_PEER6,
    macb,
    macs,
    bum_from,
    must,
    topology,
    peer_ip,
    peer_mark,
    run_case,
    sh,
)

NEWLINK, DELLINK = 16, 17
NEWQDISC, DELQDISC, GETQDISC = 36, 37, 38
NEWTFILTER, DELTFILTER, GETTFILTER = 44, 45, 46
NEWACTION = 48
NAMES = {36: "newq", 37: "delq", 44: "newf", 45: "delf", 100: "newc", 101: "delc"}
F_REQUEST, F_ACK, F_ECHO, F_DUMP, F_DUMP_INTR = 1, 4, 8, 0x300, 0x10
F_REPLACE, F_EXCL, F_CREATE = 0x100, 0x200, 0x400
CLSACT, INGRESS, EGRESS = 0xFFFFFFF1, 0xFFFFFFF2, 0xFFFFFFF3
PARENT = {CLSACT: "clsact", INGRESS: "ingress", EGRESS: "egress"}
# run_case() keeps this process on one of them
ALL_CPUS = sorted(os.sched_getaffinity(0))
ETH_ALL = 0x0003
CONTINUE, DROP, GOTO = 0xFFFFFFFF, 2, 0x20000000


# -- messages -------------------------------------------------------------


def attr(t, data):
    if isinstance(data, int):
        data = struct.pack("=I", data)
    elif isinstance(data, str):
        data = data.encode() + b"\0"
    elif isinstance(data, list):
        data = b"".join(data)
        t |= 0x8000
    n = 4 + len(data)
    return struct.pack("=HH", n, t) + data + b"\0" * (-n % 4)


def attrs(b):
    """The attributes of b as {type: bytes}."""
    r = {}
    while len(b) >= 4:
        n, t = struct.unpack("=HH", b[:4])
        if n < 4:
            break
        r[t & 0x3FFF] = b[4:n]
        b = b[(n + 3) & ~3 :]
    return r


def u32(b):
    return struct.unpack("=I", b)[0]


class Nl:
    """A route netlink socket: requests with their answer, and dumps."""

    def __init__(self, groups=0):
        self.s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
        self.s.setsockopt(270, 11, 1)  # SOL_NETLINK, NETLINK_EXT_ACK
        self.s.bind((0, groups))
        self.s.settimeout(5)
        self.seq = 0

    def messages(self):
        b = self.s.recv(1 << 18)
        while len(b) >= 16:
            n, typ, flags, seq, _ = struct.unpack("=IHHII", b[:16])
            yield typ, flags, seq, b[16:n]
            b = b[(n + 3) & ~3 :]

    def send(self, typ, flags, body):
        self.seq += 1
        self.s.send(
            struct.pack("=IHHII", 16 + len(body), typ, flags | F_REQUEST, self.seq, 0)
            + body
        )

    def ask(self, typ, flags, body):
        """(errno, the kernel's words, the messages answered)."""
        self.send(typ, flags | F_ACK, body)
        got = []
        while True:
            for typ_, flags_, seq, b in self.messages():
                if seq != self.seq:
                    continue
                if typ_ != 2:
                    got.append((typ_, b))
                    continue
                err = -struct.unpack("=i", b[:4])[0]
                at = 4 + (16 if flags_ & 0x100 else (u32(b[4:8]) + 3) & ~3)
                why = attrs(b[at:]) if flags_ & 0x200 else {}
                return err, why.get(1, b"").rstrip(b"\0").decode(), got

    def dump(self, typ, body):
        """(errno, whether the dump was interrupted, the messages)."""
        self.send(typ, F_DUMP, body)
        got, intr = [], False
        while True:
            for typ_, flags, seq, b in self.messages():
                if seq != self.seq:
                    continue
                intr |= bool(flags & F_DUMP_INTR)
                if typ_ == 2:
                    return -struct.unpack("=i", b[:4])[0], intr, got
                if typ_ == 3:
                    return 0, intr, got
                got.append((typ_, b))


def tcmsg(ifindex, parent, pref=0, handle=0, proto=ETH_ALL, opts=b""):
    info = pref << 16 | (socket.htons(proto) if proto else 0)
    return struct.pack("=BxxxiIII", 0, ifindex, handle, parent, info) + opts


def action(kind, control, mark=None):
    parms = struct.pack("=IIIii", 0, 0, control, 0, 0)
    opts = [attr(2, parms)]
    if mark is not None:
        opts += [attr(5, mark[0]), attr(8, mark[1])]
    return attr(1, [attr(1, kind), attr(2, opts)])


def flower(act, *keys):
    return attr(1, "flower") + attr(2, [*keys, attr(3, [act])])


def fw(act, mask):
    return attr(1, "fw") + attr(2, [attr(5, mask), attr(4, [act])])


GROUP_BIT = (attr(4, macb("01:00:00:00:00:00")), attr(5, macb("01:00:00:00:00:00")))


def rows():
    """The filters of an ES by name: hook, chain, preference, handle, the
    options of the put, and another content for the same key."""
    mark = lambda m, c=CONTINUE: action("skbedit", c, (m, FIELD))
    src = (
        attr(27, socket.inet_aton(peer_ip(4, 1))),
        attr(28, b"\xff" * 4),
    )
    drop, go = action("gact", DROP), action("gact", GOTO | CHAIN_DROP)
    ok = action("gact", 0)
    m1 = peer_mark(1)
    return {
        "marker": (
            INGRESS,
            0,
            PREF_MARK,
            H_MARK,
            flower(mark(FROM_VXLAN)),
            flower(mark(m1)),
        ),
        "peer": (
            INGRESS,
            0,
            PREF_PEER4,
            H_PEER | 1,
            flower(mark(m1), *src),
            flower(mark(peer_mark(2)), *src),
        ),
        "clear": (
            INGRESS,
            0,
            PREF_CLEAR,
            H_CLEAR,
            flower(mark(0)),
            flower(mark(FROM_VXLAN)),
        ),
        "jump": (
            EGRESS,
            0,
            PREF_JUMP,
            H_JUMP,
            flower(go, *GROUP_BIT),
            flower(ok, *GROUP_BIT),
        ),
        "bias": (EGRESS, CHAIN_DROP, PREF_BIAS, m1, fw(drop, FIELD), fw(ok, FIELD)),
        "nondf": (
            EGRESS,
            CHAIN_DROP,
            PREF_NONDF,
            FROM_VXLAN,
            fw(drop, FROM_VXLAN),
            fw(ok, FROM_VXLAN),
        ),
    }


def beside(row, handle=None):
    """A filter that somebody else put at the preference of a row."""
    hook, chain, pref, own, opts, _ = row
    o = flower(
        action("gact", 0), attr(6, macb("02:00:00:00:99:01")), attr(7, b"\xff" * 6)
    )
    if attrs(opts)[1].startswith(b"fw"):
        # fw filters of one preference share one mask
        o = fw(action("gact", 0), u32(attrs(attrs(opts)[2])[5]))
    return (hook, chain, pref, handle or own + 2, o, None)


def content(b):
    """A decoded filter message, or the bare head of its preference."""
    ifi, handle, parent, info = struct.unpack("=iIII", b[4:20])
    a = attrs(b[20:])
    r = {
        "ifindex": ifi,
        "hook": PARENT.get(parent, "0x%x" % parent),
        "chain": u32(a[11]) if 11 in a else None,
        "pref": info >> 16,
        "protocol": socket.ntohs(info & 0xFFFF),
        "kind": a.get(1, b"").rstrip(b"\0").decode(),
        "handle": "0x%x" % handle,
    }
    r["head"] = 2 not in a
    if r["head"]:
        return r
    o, act = attrs(a[2]), None
    if r["kind"] == "fw":
        r["mask"] = "0x%x" % u32(o[5]) if 5 in o else None
        act = o.get(4)
    elif r["kind"] == "flower":
        r["keys"] = sorted(t for t in o if t not in (3, 22, 86))
        if 4 in o:
            r["dst_mac"] = macs(o[4]) + "/" + macs(o[5])
        if 27 in o:
            r["enc_src"] = [socket.inet_ntoa(o[27]), socket.inet_ntoa(o[28])]
        if 31 in o:
            r["enc_src"] = [
                socket.inet_ntop(socket.AF_INET6, o[31]),
                socket.inet_ntop(socket.AF_INET6, o[32]),
            ]
        act = o.get(3)
    if act is None:
        return r
    r["actions"] = []
    for one in attrs(act).values():
        x = attrs(one)
        p = attrs(x[2])
        d = {"kind": x[1].rstrip(b"\0").decode()}
        d["control"] = "0x%x" % struct.unpack("=I", p[2][8:12])[0]
        if 5 in p:
            d["mark"] = "0x%x/0x%x" % (u32(p[5]), u32(p[8]) if 8 in p else 0xFFFFFFFF)
        r["actions"].append(d)
    return r


class Dev:
    """The hooks of one device by the raw messages. Every answer is kept
    under its name in the open step."""

    def __init__(self, name, ifindex=None):
        self.nl = Nl()
        self.ifi = ifindex or socket.if_nametoindex(name)
        self.st = {"why": {}}

    def note(self, name, err, why=""):
        self.st[name] = errno.errorcode.get(err, err) if err else 0
        if why:
            self.st["why"][name] = why
        return err

    def qdisc(self, name, kind="clsact", flags=F_CREATE | F_EXCL):
        handle = 0xFFFF0000
        body = tcmsg(self.ifi, CLSACT, handle=handle, proto=0) + attr(1, kind)
        return self.note(name, *self.nl.ask(NEWQDISC, flags, body)[:2])

    def put(self, name, row, other=False, flags=F_CREATE | F_EXCL, **kw):
        hook, chain, pref, handle, opts, opts2 = row
        o = (opts2 if other else opts) + attr(11, chain)
        body = tcmsg(self.ifi, kw.get("hook", hook), pref, handle, opts=o)
        return self.note(name, *self.nl.ask(NEWTFILTER, flags, body)[:2])

    def delete(self, name, row, kind=None, **kw):
        hook, chain, pref, handle = row[:4]
        o = attr(11, kw.get("chain", chain))
        if kind:
            o += attr(1, kind)
        body = tcmsg(
            self.ifi,
            kw.get("hook", hook),
            kw.get("pref", pref),
            kw.get("handle", handle),
            kw.get("proto", ETH_ALL),
            o,
        )
        return self.note(name, *self.nl.ask(DELTFILTER, 0, body)[:2])

    def read(self, hook, chain=None):
        """Every filter message of a dump of a hook."""
        o = b"" if chain is None else attr(11, chain)
        err, intr, got = self.nl.dump(
            GETTFILTER, tcmsg(self.ifi, hook, proto=0, opts=o)
        )
        if err or intr:
            return {"error": errno.errorcode.get(err, err), "interrupted": intr}
        return [content(b) for _, b in got]

    def held(self, hook, chain=None):
        """The filters of a hook without the heads of the preferences."""
        r = self.read(hook, chain)
        return r if isinstance(r, dict) else [f for f in r if not f["head"]]


def aside(cpus, fn, *args):
    """A child process of ours that runs fn on cpus until it is killed."""

    def run():
        os.sched_setaffinity(0, cpus)
        fn(*args)

    p = multiprocessing.get_context("fork").Process(target=run, daemon=True)
    p.start()
    return p


def dummy(*names):
    for n in names:
        must("ip link add %s type dummy" % n, "ip link set %s up" % n)


# -- cases ----------------------------------------------------------------


def case_put():
    """Exclusive puts of each row at a free key, at a taken one with the
    same and with another content, and again after its delete; the same
    put without NLM_F_EXCL; and another handle at the same preference."""
    out = []
    for name, row in rows().items():
        dummy("t0")
        d = Dev("t0")
        d.qdisc("qdisc")
        d.put("free", row)
        first = d.held(row[0])
        d.put("taken", row)
        d.put("taken_other", row, other=True)
        d.st["unchanged"] = d.held(row[0]) == first
        d.st["held"] = first
        d.put("overwrite", row, other=True, flags=F_CREATE)
        d.st["overwritten"] = d.held(row[0])
        d.delete("delete", row)
        d.st["after_delete"] = d.read(row[0])
        d.put("again", row)
        # another handle at the same preference, with the match of the row
        # and with a match of its own
        d.put("same_match", row[:3] + (row[3] + 1,) + row[4:])
        d.delete("delete_again", row)
        d.put("beside", beside(row))
        d.put("again_beside", row)
        d.st["handles"] = sorted(f["handle"] for f in d.held(row[0]))
        d.st["row"] = name
        out.append(d.st)
        must("ip link del t0")
    return out


def case_delete():
    """Deletes that name something else than the filter that is there: what
    each takes away. The jump's key holds flower, the bias drop's fw."""
    out = []
    r = rows()
    for name, other_kind in (("jump", "matchall"), ("bias", "flower")):
        row = r[name]
        dummy("t0")
        d = Dev("t0")
        d.qdisc("qdisc")
        d.st["row"] = name
        tries = {
            "no_filter_at_hook": {},
            "wrong_kind": {"kind": other_kind},
            "wrong_handle": {"handle": row[3] + 1},
            "wrong_protocol": {"proto": 0x0800},
            "no_protocol": {"proto": 0},
            "wrong_pref": {"pref": row[2] + 1},
            "wrong_chain": {"chain": 99},
            "right_kind": {"kind": "flower" if name == "jump" else "fw"},
            "no_kind": {},
            "no_handle": {"handle": 0},
            "no_pref": {"handle": 0, "pref": 0, "proto": 0},
        }
        left = {}
        for t, kw in tries.items():
            if t != "no_filter_at_hook":
                d.put("put", row, flags=F_CREATE)
                d.put("put_beside", beside(row), flags=F_CREATE)
            d.delete(t, row, **kw)
            left[t] = [f["handle"] for f in d.held(row[0])]
        d.st["left"] = left
        out.append(d.st)
        must("ip link del t0")
    # a key whose content another writer changed: same handle, other mask
    dummy("t0")
    d = Dev("t0")
    d.qdisc("qdisc")
    d.put("put", r["bias"][:4] + (fw(action("gact", DROP), 0xFFFFFFFF), None))
    d.st["held"] = d.held(EGRESS)
    d.delete("delete", r["bias"])
    d.st["left"] = d.held(EGRESS)
    out.append(d.st)
    return out


def whole(d):
    """All six rows of an ES, and peers 1 to 127 of both families."""
    for name, row in rows().items():
        d.put(name, row)
    errs = set()
    for i in range(1, 128):
        for pref, key, addr, n in (
            (PREF_PEER4, 27, socket.inet_aton(peer_ip(4, i)), 4),
            (PREF_PEER6, 31, socket.inet_pton(socket.AF_INET6, peer_ip(6, i)), 16),
        ):
            if (pref, i) == (PREF_PEER4, 1):
                continue
            keys = attr(key, addr), attr(key + 1, b"\xff" * n)
            o = flower(action("skbedit", CONTINUE, (peer_mark(i), FIELD)), *keys)
            errs.add(d.put("peer_n", (INGRESS, 0, pref, H_PEER | i, o, None)))
    d.st["peers_refused"] = sorted(errs - {0})


def case_dump():
    """A read of each hook that holds every row of zebra's with 127 peers
    of both address families, a filter of another kind and one in a chain
    of somebody else."""
    dummy("t0", "t1")
    d = Dev("t0")
    d.qdisc("qdisc")
    whole(d)
    must(
        "tc filter add dev t0 egress pref 5 protocol ip matchall action ok",
        "tc filter add dev t0 egress chain 3 pref 5 protocol all matchall action ok",
    )
    ing = d.read(INGRESS)
    d.st["ingress_peers"] = sum(
        not f["head"] and f["pref"] in (PREF_PEER4, PREF_PEER6) for f in ing
    )
    d.st["ingress_heads"] = [
        (f["chain"], f["pref"], f["kind"]) for f in ing if f["head"]
    ]
    d.st["ingress"] = [
        f
        for f in ing
        if not f["head"]
        and int(f["handle"], 16) in (H_MARK, H_CLEAR, H_PEER | 1, H_PEER | 127)
    ]
    egr = d.read(EGRESS)
    d.st["egress"] = [f for f in egr if not f["head"]]
    d.st["egress_heads"] = [
        (f["chain"], f["pref"], f["kind"], f["handle"]) for f in egr if f["head"]
    ]
    for name, hook, chain in (
        ("chain_0", EGRESS, 0),
        ("chain_17", EGRESS, CHAIN_DROP),
        ("chain_missing", EGRESS, 99),
        ("parent_clsact", CLSACT, None),
    ):
        r = d.held(hook, chain)
        d.st[name] = r if isinstance(r, dict) else [(f["chain"], f["pref"]) for f in r]
    return [d.st]


def qdiscs(d, name):
    """The qdisc of a device's hooks: one get by its parent, and what a
    dump that names the device holds for this and for other devices."""

    def show(b):
        ifi, handle, parent, _ = struct.unpack("=iIII", b[4:20])
        a = attrs(b[20:])
        return {
            "ifindex": ifi,
            "kind": a[1].rstrip(b"\0").decode(),
            "handle": "0x%x" % handle,
            "parent": "0x%x" % parent,
            "blocks": [u32(a[t]) if t in a else None for t in (13, 14)],
        }

    for how, flags in (("_get", F_ECHO), ("_get_no_echo", 0)):
        err, why, got = d.nl.ask(GETQDISC, flags, tcmsg(d.ifi, CLSACT, proto=0))
        d.note(name + how, err, why)
        d.st[name + how + "_answer"] = [show(b) for _, b in got]
    err, intr, got = d.nl.dump(GETQDISC, tcmsg(d.ifi, 0, proto=0))
    all_ = [show(b) for _, b in got]
    d.st[name + "_dump"] = {
        "answer": [err, intr],
        "own": [q for q in all_ if q["ifindex"] == d.ifi],
        "other_devices": len({q["ifindex"] for q in all_} - {d.ifi}),
    }


def case_qdisc():
    """The qdisc of a device without one, with a clsact, a plain ingress
    qdisc and a clsact on shared blocks; and a create where one is."""
    out = []
    for name, cmd in (
        ("none", None),
        ("clsact", "tc qdisc add dev t0 clsact"),
        ("ingress", "tc qdisc add dev t0 ingress"),
        ("shared", "tc qdisc add dev t0 ingress_block 7 egress_block 8 clsact"),
    ):
        dummy("t0", "t1")
        must("tc qdisc add dev t1 clsact", *([cmd] if cmd else []))
        d = Dev("t0")
        d.st["step"] = name
        qdiscs(d, "found")
        d.qdisc("create")
        d.qdisc("create_not_excl", flags=F_CREATE)
        qdiscs(d, "then")
        if name == "shared":
            must("tc filter add block 8 pref 5 protocol all matchall action ok")
        d.put("put_jump", rows()["jump"])
        d.st["egress"] = [(f["ifindex"], f["hook"], f["pref"]) for f in d.held(EGRESS)]
        d.delete("delete_jump", rows()["jump"])
        out.append(d.st)
        must("ip link del t0", "ip link del t1")
    return out


def case_gone():
    """The ingress place of a device that never had a qdisc, of one whose
    clsact or plain ingress qdisc was deleted, and of a new device at the
    index of such a one: the answer to a get, what another socket hears of
    the delete and of the get, the filters, and an exclusive create."""
    out = []

    def look(step, d, ev):
        d.st["step"] = step
        d.st["heard_before"] = ev.since()
        qdiscs(d, "gone")
        d.st["heard_get"] = ev.since()
        d.st["filters"] = [d.read(INGRESS), d.read(EGRESS)]
        d.qdisc("create")
        qdiscs(d, "then")
        out.append(d.st)

    for kind in (None, "clsact", "ingress"):
        dummy("t0")
        d = Dev("t0")
        ev = Events({d.ifi: "t0"})
        if kind:
            d.qdisc("made", kind)
            d.put("put", rows()["marker"])
            ev.since()
            must("tc qdisc del dev t0 " + kind)
        look(kind or "never", d, ev)
        if kind:
            # the device goes without a qdisc, as after the delete above
            must("tc qdisc del dev t0 clsact", "ip link del t0")
            must("ip link add t0 index %d type dummy" % d.ifi)
            ev.since()
            look(kind + "_new_device", Dev("t0"), ev)
        must("ip link del t0", "ip link del bell")
    return out


def case_missing():
    """Reads, puts and deletes at a device without a clsact, and at an
    index that no device has."""
    out = []
    r = rows()
    dummy("t0")
    for step, d in (("no_clsact", Dev("t0")), ("no_device", Dev("t0", 4242))):
        d.st["step"] = step
        for hook, name in ((INGRESS, "marker"), (EGRESS, "bias"), (EGRESS, "jump")):
            d.put("put_" + name, r[name])
            d.delete("delete_" + name, r[name])
            d.st["read_" + PARENT[hook]] = d.read(hook)
        if step == "no_device":
            d.qdisc("create")
        qdiscs(d, "found")
        out.append(d.st)
    return out


def case_plain_ingress():
    """Puts of the rows on a device with a plain ingress qdisc."""
    dummy("t0")
    must("tc qdisc add dev t0 ingress")
    d = Dev("t0")
    r = rows()
    for name in ("marker", "jump", "bias"):
        d.put(name, r[name])
        d.st["ingress_after_" + name] = d.held(INGRESS)
        d.st["egress_after_" + name] = d.held(EGRESS)
    return [d.st]


class Events(Nl):
    """The notifications of tc up to a barrier: a filter put on a device
    of its own and deleted."""

    def __init__(self, names):
        dummy("bell")
        must("tc qdisc add dev bell clsact")
        super().__init__(groups=1 << 3)
        self.bell = Dev("bell")
        self.names = names

    def since(self):
        row = rows()["marker"]
        self.bell.put("put", row)
        self.bell.delete("delete", row)
        res = []
        while True:
            for typ, _, _, b in self.messages():
                f = content(b)
                if f["ifindex"] == self.bell.ifi:
                    if typ == DELTFILTER:
                        return res
                    continue
                ev = {
                    "event": NAMES.get(typ, typ),
                    "dev": self.names.get(f["ifindex"], f["ifindex"]),
                    "parent": f["hook"],
                }
                if typ in (NEWTFILTER, DELTFILTER):
                    ev.update({k: f[k] for k in ("chain", "pref", "kind", "handle")})
                    ev["content"] = not f["head"]
                res.append(ev)


def case_events():
    """What another socket hears of puts, deletes and a refused put at
    both hooks, of a clsact that goes with its filters, of a get of a
    qdisc, of a filter of a shared block and of a device that goes; and
    what a device made at the index of that one holds."""
    dummy("t0", "s1")
    d = Dev("t0")
    ev = Events({d.ifi: "t0", socket.if_nametoindex("s1"): "s1"})
    st, r = d.st, rows()
    st["events"] = {}

    def heard(name):
        st["events"][name] = ev.since()

    d.qdisc("qdisc")
    heard("clsact_made")
    for n in ("marker", "jump", "bias"):
        d.put("put_" + n, r[n])
        heard("put_" + n)
    d.put("put_taken", r["jump"])
    heard("put_taken")
    d.put("overwrite", r["jump"], other=True, flags=F_CREATE)
    heard("overwrite")
    d.delete("delete_jump", r["jump"])
    heard("delete_jump")
    d.delete("delete_missing", r["jump"])
    heard("delete_missing")
    d.put("put_bias_2", r["bias"][:3] + (peer_mark(2),) + r["bias"][4:])
    ev.since()
    d.delete("delete_no_handle", r["bias"], handle=0)
    heard("delete_no_handle")
    d.nl.ask(GETQDISC, 0, tcmsg(d.ifi, CLSACT, proto=0))
    heard("get_qdisc")
    d.put("put_again", r["bias"])
    ev.since()
    must("tc qdisc del dev t0 clsact")
    heard("clsact_deleted")
    d.qdisc("qdisc_again")
    st["after_new_clsact"] = [d.read(INGRESS), d.read(EGRESS)]
    must("tc qdisc add dev s1 ingress_block 7 egress_block 8 clsact")
    ev.since()
    must("tc filter add block 8 pref 5 protocol all matchall action ok")
    heard("block_filter")
    d.put("put_last_marker", r["marker"])
    d.put("put_last_bias", r["bias"])
    ev.since()
    must("ip link del t0")
    heard("device_deleted")
    must("ip link add t9 index %d type dummy" % d.ifi)
    qdiscs(d, "new_device")
    d.qdisc("qdisc_new_device")
    st["new_device_filters"] = [d.read(INGRESS), d.read(EGRESS)]
    return [st]


def case_shared_clsact():
    """A clsact that another writer made, with that writer's drop at
    preference 16 of the ingress beside the clear."""
    dummy("t0")
    must(
        "tc qdisc add dev t0 clsact",
        "tc filter add dev t0 ingress pref 16 handle 0x5e000164 protocol all flower"
        " dst_mac 00:00:5e:00:01:64 action drop",
    )
    d = Dev("t0")
    r = rows()
    d.qdisc("qdisc")
    d.put("put", r["clear"])
    d.put("put_egress", (EGRESS,) + r["clear"][1:])
    d.st["both"] = [(f["pref"], f["handle"]) for f in d.held(INGRESS)]
    d.delete("delete", r["clear"])
    d.delete("delete_egress", (EGRESS,) + r["clear"][1:])
    d.st["after"] = [(f["pref"], f["handle"]) for f in d.held(INGRESS)]
    must("tc filter del dev t0 ingress pref 16")
    qdiscs(d, "emptied")
    return [d.st]


# a mark that goes on this long after the delete's answer, ns: the round ends
STAYS = 1000000000


def case_delay(rounds=30):
    """A stream of BUM of peer 1 from another CPU while its peer marker is
    put and deleted: when the last frame with its mark left for bond0,
    against the answer to the delete, in microseconds. A round follows the
    stream until the mark has been gone for 50 ms."""
    topology("ext", 4)
    d, port = Dev("vxlan0"), Dev("bond0")
    r = rows()
    d.qdisc("qdisc")
    port.qdisc("qdisc")
    d.put("marker", r["marker"])

    def tap():
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
        s.setsockopt(socket.SOL_SOCKET, 75, 1)  # SO_RCVMARK
        s.setsockopt(socket.SOL_SOCKET, 35, 1)  # SO_TIMESTAMPNS
        # SO_RCVBUFFORCE: a queue for seconds of the stream, its reader can be
        # kept from its CPU for that long
        s.setsockopt(socket.SOL_SOCKET, 33, 1 << 26)
        s.settimeout(5)
        s.bind(("bond0", 3))
        return s

    def frame(s):
        """(time in ns, mark) of the next frame of the stream at bond0."""
        while True:
            b, anc, _, _ = s.recvmsg(2048, 256)
            if b[12:14] != b"\x88\xb5":
                continue
            got = {t: v for level, t, v in anc if level == socket.SOL_SOCKET}
            sec, ns = struct.unpack("=qq", got[35])
            return sec * 1000000000 + ns, u32(got[36])

    cpus = sorted(os.sched_getaffinity(0))

    def stream():
        out = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
        out.bind(("uph", 0))
        b = bum_from(4, peer_ip(4, 1), "stream")
        # one frame each 50 us, not as many as fit
        due = time.monotonic_ns()
        while True:
            out.send(b)
            due = max(due + 50000, time.monotonic_ns())
            while time.monotonic_ns() < due:
                pass

    sender = aside({ALL_CPUS[-1]}, stream)
    late, marked, lost = [], [], []
    try:
        for _ in range(rounds):
            d.put("put", r["peer"])
            # the stream can be faster than its reader: with the queue of the
            # round before, a late frame could find it full
            s = tap()
            n = 0
            while n < 100:
                last, mark = frame(s)
                n += mark == peer_mark(1)
            d.delete("delete", r["peer"])
            done = time.time_ns()
            # the last of the 100 may be the last of all: the stream can pause
            # for longer than the delete takes. 50 ms of it behind the answer
            # and behind the last mark
            n = 0
            while True:
                at, mark = frame(s)
                if mark == peer_mark(1):
                    last, n = at, n + (at > done)
                if at > max(last, done) + 50000000 or at > done + STAYS:
                    break
            late.append((last - done) // 1000)
            marked.append(n)
            # PACKET_STATISTICS: received, dropped
            lost.append(struct.unpack("=II", s.getsockopt(263, 6, 8))[1])
            s.close()
    finally:
        sender.kill()
        sender.join()
    d.st.update({"late_us": late, "marked_after": marked, "lost": lost})
    d.st["cpus"] = [cpus, ALL_CPUS]
    return [d.st]


def case_look(rounds=300):
    """Right behind a write, a dump of the hook on another socket and on
    the writing one: once the answer is read, and once the send returned
    with its answer unread. One filter by one message, then twenty by one
    send. Two other processes put and delete at the same hook and at
    another device all the time. Counts the dumps that miss the write."""
    dummy("t0", "t1")
    d, other = Dev("t0"), Dev("t1")
    d.qdisc("qdisc")
    other.qdisc("qdisc")
    r = rows()
    d.put("jump", r["jump"])
    done = mmap.mmap(-1, 16)

    def rival(n, ifindex, row):
        dev, i = Dev("t0", ifindex), 0
        while True:
            dev.put("put", row)
            dev.delete("delete", row)
            i += 1
            struct.pack_into("=Q", done, 8 * n, i)

    rivals = [
        aside(set(ALL_CPUS), rival, 0, d.ifi, (EGRESS, 0, 30) + r["peer"][3:]),
        aside(set(ALL_CPUS), rival, 1, other.ifi, (EGRESS, 17, 30) + r["bias"][3:]),
    ]
    reader = Dev("t0")

    def held(dev):
        # the rival's preference is not looked at
        got = dev.held(EGRESS)
        if isinstance(got, dict):
            return got
        return {f["handle"] for f in got if f["chain"] == CHAIN_DROP}

    def message(row, typ, flags):
        hook, chain, pref, handle, opts, _ = row
        o = attr(11, chain) + (opts if typ == NEWTFILTER else b"")
        body = tcmsg(d.ifi, hook, pref, handle, opts=o)
        d.nl.seq += 1
        head = struct.pack("=IHHII", 16 + len(body), typ, flags | 5, d.nl.seq, 0)
        return head + body + b"\0" * (-len(body) % 4)

    def answers(first):
        """The errno of each message from first on, in their order."""
        errs = {}
        while len(errs) <= d.nl.seq - first:
            for typ, _, seq, b in d.nl.messages():
                if typ == 2 and seq >= first:
                    errs[seq] = -struct.unpack("=i", b[:4])[0]
        return [errs[k] for k in sorted(errs)]

    out = []
    try:
        for step, size, wait in (
            ("answered", 1, True),
            ("sent", 1, False),
            ("batch_answered", 20, True),
            ("batch_sent", 20, False),
        ):
            batch = [
                r["bias"][:3] + (peer_mark(i),) + r["bias"][4:] for i in range(size)
            ]
            keys = {"0x%x" % row[3] for row in batch}
            missed = {"put": 0, "delete": 0}
            errs, failed = set(), 0
            for _ in range(rounds):
                for what, typ, flags, want in (
                    ("put", NEWTFILTER, F_CREATE | F_EXCL, keys),
                    ("delete", DELTFILTER, 0, set()),
                ):
                    first = d.nl.seq + 1
                    d.nl.s.send(b"".join(message(row, typ, flags) for row in batch))
                    if wait:
                        errs |= set(answers(first))
                    got = held(reader)
                    if not wait:
                        errs |= set(answers(first))
                    again = held(d)
                    failed += isinstance(got, dict) + isinstance(again, dict)
                    missed[what] += got != want or again != want
            st = {"step": step, "missed": missed, "errno": sorted(errs)}
            st["failed"] = failed
            st["rivals"] = struct.unpack("=QQ", done[:16])
            out.append(st)
    finally:
        for p in rivals:
            p.kill()
            p.join()
    return out


def case_no_chain():
    """Deletes of chain 17's rows that do not carry the chain: with the
    jump alone in chain 0, and with a filter of somebody else there at the
    row's own preference and handle."""
    out = []
    r = rows()
    for name in ("bias", "nondf"):
        dummy("t0")
        d = Dev("t0")
        d.qdisc("qdisc")
        d.st["row"] = name
        row = r[name]

        def delete(what, handle=row[3]):
            body = tcmsg(d.ifi, EGRESS, row[2], handle)
            d.note(what, *d.nl.ask(DELTFILTER, 0, body)[:2])
            d.st[what + "_left"] = [
                (f["chain"], f["pref"], f["handle"]) for f in d.held(EGRESS)
            ]

        d.put("put_jump", r["jump"])
        d.put("put_row", row)
        delete("delete")
        d.delete("delete_jump", r["jump"])
        d.put("put_other", (EGRESS, 0) + row[2:])
        delete("delete_other")
        d.put("put_jump_again", r["jump"])
        delete("delete_no_handle", 0)
        out.append(d.st)
        must("ip link del t0")
    return out


def groups(messages):
    """[chain, pref, kind, heads, filters, head in front] of each group of a
    dump, in the order of the dump."""
    out = []
    for f in messages:
        key = [f["chain"], f["pref"], f["kind"]]
        if not out or out[-1][:3] != key:
            out.append(key + [0, 0, f["head"]])
        out[-1][3 if f["head"] else 4] += 1
    return out


def case_heads():
    """The head that a dump has for each chain and preference: with one
    filter and with many, with the filters taken out again, and for a fw
    group that somebody made without a filter."""
    dummy("t0")
    d = Dev("t0")
    d.qdisc("qdisc")
    whole(d)
    full = d.read(INGRESS)
    d.st["ingress"] = groups(full)
    d.st["head"] = [f for f in full if f["head"]][0]
    d.st["egress"] = groups(d.read(EGRESS))
    for name, row in rows().items():
        d.delete("delete_" + name, row, kind=attrs(row[4])[1].rstrip(b"\0"))
    d.st["egress_after"] = groups(d.read(EGRESS))
    d.st["ingress_after"] = groups(d.read(INGRESS))
    # fw without a filter takes the frame's mark for a class
    must("tc filter add dev t0 egress pref 20 protocol all fw")
    d.st["empty"] = d.read(EGRESS)
    d.put("put_jump", rows()["jump"])
    d.delete("delete_jump", rows()["jump"], kind="flower")
    d.st["empty_after"] = d.read(EGRESS)
    return [d.st]


def case_replaced():
    """Each row of zebra's is read, then somebody else puts a filter of
    another kind in its place, with the same handle, and zebra's delete and
    put come after it. free: the same without the kind in the delete."""
    out = []
    for name, row in rows().items():
        hook, chain, pref, handle = row[:4]
        kind = attrs(row[4])[1].rstrip(b"\0").decode()
        where = "dev t0 %s chain %d pref %d protocol all" % (PARENT[hook], chain, pref)
        dummy("t0")
        d = Dev("t0")
        d.qdisc("qdisc")
        d.st["row"] = name
        d.put("put", row)
        must(
            "tc filter del " + where,
            "tc filter add %s handle 0x%x matchall action ok" % (where, handle),
        )
        key = lambda f: [f["chain"], f["pref"], f["kind"], f["handle"]]
        d.st["there"] = [key(f) for f in d.held(hook)]
        d.delete("delete", row, kind=kind)
        d.put("put_again", row)
        d.st["left"] = [key(f) for f in d.held(hook)]
        d.delete("free", row)
        d.st["left_free"] = [key(f) for f in d.held(hook)]
        out.append(d.st)
        must("ip link del t0")
    return out


def case_u32():
    """u32 at the keys of zebra's rows. A u32 handle is a table, a bucket
    and a number, and its tables are entries of the dump with a handle too.
    The first table of a preference is 800, which is the handle 0x80000000."""
    out = []
    for name, row in rows().items():
        hook, chain, pref, handle = row[:4]
        kind = attrs(row[4])[1].rstrip(b"\0").decode()
        where = "dev t0 %s chain %d pref %d protocol all" % (PARENT[hook], chain, pref)
        table, bucket, node = handle >> 20, handle >> 12 & 0xFF, handle & 0xFFF
        dummy("t0")
        d = Dev("t0")
        d.qdisc("qdisc")
        d.st["row"] = name
        if node:
            must(
                "tc filter add %s handle %x: u32 divisor 256" % (where, table),
                "tc filter add %s handle %x:%x:%x u32 ht %x:%x: match u32 0 0 action ok"
                % (where, table, bucket, node, table, bucket),
            )
        elif table == 0x800:
            must("tc filter add %s u32 match u32 0 0 action ok" % where)
        else:
            must("tc filter add %s handle %x: u32 divisor 1" % (where, table))
        key = lambda f: [f["kind"], f["handle"]]
        d.st["there"] = [key(f) for f in d.held(hook)]
        d.delete("delete", row, kind=kind)
        d.put("put", row)
        d.st["left"] = [key(f) for f in d.held(hook)]
        d.delete("free", row)
        d.st["left_free"] = [key(f) for f in d.held(hook)]
        out.append(d.st)
        must("ip link del t0")
    return out


def case_action():
    """The action of a row changed and deleted by its own index, by the
    kind and index alone: what the dump shows and what is heard."""
    out = []
    for name, change in (
        ("peer", "skbedit mark 0x7/0xf continue"),
        ("jump", "gact ok"),
        ("bias", "gact pass"),
    ):
        dummy("t0")
        d = Dev("t0")
        ev = Nl(groups=1 << 3)
        row = rows()[name]
        d.qdisc("qdisc")
        d.put("put", row)
        err, _, got = d.nl.dump(GETTFILTER, tcmsg(d.ifi, row[0], proto=0))
        opts = [attrs(attrs(b[20:])[2]) for _, b in got if 2 in attrs(b[20:])][0]
        act = attrs(attrs(opts[4 if name == "bias" else 3])[1])
        kind = act[1].rstrip(b"\0").decode()
        index = u32(attrs(act[2])[2][:4])
        # what came so far is over with a message of this socket's own
        ev.dump(GETQDISC, tcmsg(d.ifi, 0, proto=0))
        d.st["before"] = d.held(row[0])
        rc, _, err = sh("tc actions change action %s index %d" % (change, index))
        d.st["change"] = [rc, err]
        d.st["after"] = d.held(row[0])
        ev.send(GETQDISC, F_DUMP, tcmsg(d.ifi, 0, proto=0))
        heard, done = [], False
        while not done:
            for typ, _, seq, _ in ev.messages():
                done |= typ == 3 and seq == ev.seq
                if seq != ev.seq:
                    heard.append(typ)
        d.st["heard"] = heard
        rc, _, err = sh("tc actions del action %s index %d" % (kind, index))
        d.st["delete"] = [rc, err]
        d.st["after_delete"] = d.held(row[0])
        d.st["row"] = name
        out.append(d.st)
        must("ip link del t0")
    return out


def case_time(devices=100, rows_each=True):
    """The time of one look at each of many devices: a get of the qdisc
    and a dump of each hook, with the parsing of this script and without
    it. rows_each: six filters on each device, else a bare clsact."""
    names = ["t%d" % i for i in range(devices)]
    for tool, lines in (
        ("ip", ["link add %s type dummy" % n for n in names]),
        ("tc", ["qdisc add dev %s clsact" % n for n in names]),
    ):
        p = subprocess.run([tool, "-batch", "-"], input="\n".join(lines), text=True)
        if p.returncode:
            raise RuntimeError("setup: %s -batch" % tool)
    r = rows()
    devs = [Dev(n) for n in names[:1]]
    nl = devs[0].nl
    for n in names[1:]:
        d = Dev.__new__(Dev)
        d.nl, d.ifi, d.st = nl, socket.if_nametoindex(n), {"why": {}}
        devs.append(d)
    if rows_each:
        for d in devs:
            for name, row in r.items():
                if d.put(name, row):
                    raise RuntimeError("setup: %s" % d.st)

    def parsed(d):
        nl.ask(GETQDISC, F_ECHO, tcmsg(d.ifi, CLSACT, proto=0))
        return sum(len(d.held(hook)) for hook in (INGRESS, EGRESS))

    def bare(d):
        # the answers are taken up to the last message and not decoded
        for typ, flags, parent in (
            (GETQDISC, F_ECHO | F_ACK, CLSACT),
            (GETTFILTER, F_DUMP, INGRESS),
            (GETTFILTER, F_DUMP, EGRESS),
        ):
            nl.send(typ, flags, tcmsg(d.ifi, parent, proto=0))
            end = 2 if typ == GETQDISC else 3
            while struct.unpack("=H", nl.s.recv(1 << 18)[4:6])[0] != end:
                pass

    st = {"devices": devices}
    for name, look in (("parsed", parsed), ("bare", bare)):
        ms, found = [], 0
        for _ in range(5):
            t = time.perf_counter()
            found = sum(look(d) or 0 for d in devs)
            ms.append(round((time.perf_counter() - t) * 1000, 2))
        st[name + "_ms"] = ms
        st[name + "_found"] = found
    t = time.perf_counter()
    _, _, got = nl.dump(GETQDISC, tcmsg(0, 0, proto=0))
    st["qdisc_dump_ms"] = round((time.perf_counter() - t) * 1000, 2)
    st["qdiscs"] = len(got)
    return [st]


CASES = {
    "look": case_look,
    "no-chain": case_no_chain,
    "heads": case_heads,
    "replaced": case_replaced,
    "u32": case_u32,
    "action": case_action,
    "time": case_time,
    "delay": case_delay,
    "events": case_events,
    "shared-clsact": case_shared_clsact,
    "dump": case_dump,
    "qdisc": case_qdisc,
    "gone": case_gone,
    "missing": case_missing,
    "plain-ingress": case_plain_ingress,
    "put": case_put,
    "delete": case_delete,
}

if __name__ == "__main__":
    sys.exit(run_case(CASES))
