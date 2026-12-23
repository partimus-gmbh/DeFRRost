#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
One filter per VLAN at a port of a VLAN-aware bridge. Daemon-free.

Run as root inside a fresh, empty network namespace:

    mhvlan.py CASE PARAMS

Arguments and output are those of mhkx.py, but a case returns an object
of named results and not a list of steps.

The topology (trunk): the bridge br0 has the ports es0, a bond with the
member bm, and p1, whose far end is h1. The member's far end e0 is the
member of a host's bond h0, both bonds run LACP. The VLANs 1, 10 and 20
are on both ports, tagged but for the native VLAN 1 of es0. Frames are
sent and captured at e0 below the host's bond, and at h1.

The rows of a port that is closed unless opened, at each hook: preference
17 for 802.1Q accepts one VLAN per filter, 18 drops all other 802.1Q
frames, 19 drops the rest unless the native VLAN is open.
"""

import errno
import json
import os
import select
import socket
import struct
import sys
import time
from multiprocessing import Pipe

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))

# pylint: disable=C0413
from mhkx import (
    BCAST,
    CHAIN_DROP,
    END as MEND,
    ETH_TEST,
    FROM_VXLAN,
    HOST,
    OTHER,
    PACKET_OUTGOING,
    PREF_NONDF,
    TC,
    VLAN,
    VNI,
    filters,
    macb,
    must,
    no6,
    peer_ip,
    run_case,
    send as mhkx_send,
    sh,
    tagged,
    topology,
    until,
    vxlan,
)
from mhtc import (
    DROP,
    EGRESS,
    ETH_ALL,
    F_CREATE,
    F_EXCL,
    INGRESS,
    DELTFILTER,
    GETTFILTER,
    NEWACTION,
    NEWTFILTER,
    F_ACK,
    F_DUMP,
    F_REQUEST,
    ALL_CPUS,
    Nl,
    aside,
    action,
    attr,
    flower,
    tcmsg,
)

ETH_8021Q, ETH_8021AD, ETH_LLDP = 0x8100, 0x88A8, 0x88CC
PREF_OPEN, PREF_TAGGED, PREF_REST = 17, 18, 19
H_VLAN = 0x60030001
NATIVE, OPEN, SHUT = 1, 10, 20
# of VLAN devices on the port, whose frames never reach the bridge
DEV_OPEN, DEV_SHUT, DEV_AD = 11, 21, 12
VLANS = (NATIVE, OPEN, SHUT)
HOOKS = {"ingress": INGRESS, "egress": EGRESS}
# held at the port es0 and at the port p1, in every VLAN
END = {"e0": "02:00:00:00:e0:0e", "h1": "02:00:00:00:e0:01"}
LLDP_MAC = "01:80:c2:00:00:0e"
SOL_SOCKET, SO_SNDBUFFORCE, SO_RCVBUFFORCE = socket.SOL_SOCKET, 32, 33
PACKET_AUXDATA, SOL_PACKET, VLAN_VALID = 8, 263, 0x10


# -- frames with tags --------------------------------------------------------


def frame(dst, src, name, *tags):
    """A frame with these tags in its data, the outer one first."""
    b = tagged(dst, src, name)
    put = b"".join(
        struct.pack("!HH", *(t if isinstance(t, tuple) else (ETH_8021Q, t)))
        for t in tags
    )
    return b[:12] + put + b[12:]


class Tap:
    """A raw socket on a device: sends frames, and gives those that came
    in as {name: [tags, the outer one first]}."""

    def __init__(self, dev):
        self.s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
        self.s.bind((dev, 3))
        self.s.setsockopt(SOL_PACKET, PACKET_AUXDATA, 1)
        self.s.setblocking(False)
        self.got = {}

    def put(self, b):
        """0, or the errno of a frame that a filter dropped."""
        try:
            self.s.send(b)
        except OSError as e:
            if e.errno != errno.ENOBUFS:
                raise
            return e.errno
        return 0

    def take(self):
        while True:
            try:
                b, aux, _, a = self.s.recvmsg(2048, 256)
            except BlockingIOError:
                return self.got
            if a[2] == PACKET_OUTGOING:
                continue
            tags, at = [], 12
            for _, _, d in aux:
                status, _, _, _, _, tci, tpid = struct.unpack("=IIIHHHH", d[:20])
                if status & VLAN_VALID:
                    tags.append([tpid, tci & 0xFFF])
            while struct.unpack("!H", b[at : at + 2])[0] in (ETH_8021Q, ETH_8021AD):
                tpid, tci = struct.unpack("!HH", b[at : at + 4])
                tags.append([tpid, tci & 0xFFF])
                at += 4
            etype = struct.unpack("!H", b[at : at + 2])[0]
            if etype == ETH_LLDP:
                self.got["lldp"] = tags
            elif etype == ETH_TEST:
                name = b[at + 2 : at + 18].rstrip(b"\0").decode(errors="replace")
                self.got[name] = tags

    def until(self, name, timeout=2.0):
        """Whether the frame came."""
        end = time.monotonic() + timeout
        while name not in self.take():
            left = end - time.monotonic()
            if left <= 0:
                return False
            select.select([self.s], [], [], left)
        return True


# -- the rows ----------------------------------------------------------------


def vlan_key(vid):
    """The match of an 802.1Q frame's outer tag. The kernel looks at the
    VLAN ID only beside the type."""
    return (
        attr(8, struct.pack("!H", ETH_8021Q)),
        attr(23, struct.pack("=H", vid)),
    )


SHARED = 0x60030001


def accept(kind="own"):
    """The action of an accepting row: its own, one without a counter per
    CPU, one that all rows share, or none at all."""
    if kind == "none":
        return []
    parms = struct.pack("=IIIii", SHARED if kind == "shared" else 0, 0, 0, 0, 0)
    one = [attr(1, "gact"), attr(2, [attr(2, parms)])]
    if kind == "small":
        one.append(attr(7, struct.pack("=II", 1, 1)))
    return [attr(3, [attr(1, one)])]


def row_open(hook, vid, kind="own"):
    """Accept one VLAN."""
    opts = attr(1, "flower") + attr(2, [*vlan_key(vid), *accept(kind)])
    return tcmsg(0, HOOKS[hook], PREF_OPEN, H_VLAN + vid, ETH_8021Q, opts)


def row_drop(hook, pref, proto):
    opts = flower(action("gact", DROP))
    return tcmsg(0, HOOKS[hook], pref, H_VLAN, proto, opts)


def closed_rows(hook, open_vlans, native_open, kind="own"):
    """The rows of a hook. A priority tag goes with the native VLAN."""
    vids = open_vlans + ([NATIVE, 0] if native_open else [])
    rows = [row_open(hook, v, kind) for v in vids]
    rows.append(row_drop(hook, PREF_TAGGED, ETH_8021Q))
    if not native_open:
        rows.append(row_drop(hook, PREF_REST, ETH_ALL))
    return rows


def at_dev(ifindex, body):
    """A tc message made for no device, for this one."""
    return body[:4] + struct.pack("=i", ifindex) + body[8:]


def put_rows(dev, rows):
    nl, ifi = Nl(), socket.if_nametoindex(dev)
    for r in rows:
        err, why, _ = nl.ask(NEWTFILTER, F_CREATE | F_EXCL, at_dev(ifi, r))
        if err:
            raise RuntimeError("%s: %s %s" % (dev, errno.errorcode[err], why))


# -- the port of a trunk -----------------------------------------------------


def trunk():
    lacp = "bond mode 802.3ad miimon 100 lacp_rate fast"
    must(
        "ip link set lo up",
        "ip link add br0 type bridge stp_state 0 vlan_filtering 1"
        " vlan_default_pvid 0 mcast_snooping 0",
        "ip link add es0 type %s" % lacp,
        "ip link add h0 type %s" % lacp,
        "ip link add bm type veth peer name e0",
        "ip link add p1 type veth peer name h1",
    )
    no6("br0", "es0", "h0", "bm", "e0", "p1", "h1")
    must("ip link set bm master es0", "ip link set e0 master h0")
    for port in ("es0", "p1"):
        must("ip link set %s master br0" % port)
        for vid in VLANS:
            flags = "pvid untagged" if (port, vid) == ("es0", NATIVE) else ""
            must("bridge vlan add vid %d dev %s %s" % (vid, port, flags))
    for port, end in (("es0", "e0"), ("p1", "h1")):
        for vid in VLANS:
            must(
                "bridge fdb add %s dev %s master static vlan %d" % (END[end], port, vid)
            )
    must(*["ip link set %s up" % d for d in ("br0", "es0", "h0", "p1", "h1")])
    if not until(lambda: bundle("es0") and bundle("h0"), 10):
        raise RuntimeError("setup: no LACP partner")


def bundle(bond):
    """Whether a bond's only member is in a bundle with the other side."""
    row = json.loads(sh("ip -d -j link show master %s" % bond)[1])[0]
    data = row["linkinfo"]["info_slave_data"]
    # collecting and distributing, here and at the partner
    return (
        data.get("ad_actor_oper_port_state", 0) & 0x30 == 0x30
        and data.get("ad_partner_oper_port_state", 0) & 0x30 == 0x30
    )


FROM_PORT = {
    "untagged": (),
    "priority": ((ETH_8021Q, 5 << 13),),
    "open": (OPEN,),
    "shut": (SHUT,),
    "native-tagged": (NATIVE,),
    "open-shut": (OPEN, SHUT),
    "shut-open": (SHUT, OPEN),
    "ad-open": ((ETH_8021AD, OPEN),),
    "unknown": (30,),
    "dev-open": (DEV_OPEN,),
    "dev-shut": (DEV_SHUT,),
    "dev-ad": ((ETH_8021AD, DEV_AD),),
}
TO_PORT = {
    "native": (NATIVE,),
    "open": (OPEN,),
    "shut": (SHUT,),
    "open-shut": (OPEN, SHUT),
    "shut-open": (SHUT, OPEN),
}


def case_closed_vlans(native_open=False, offload=True, rows=True, kind="own"):
    """What passes a port whose VLAN 10 is open, and 20 not: from the wire
    into the bridge and to VLAN devices on the port, and out from the
    bridge, from VLAN devices and from a socket on the port."""
    trunk()
    res = {"refused": []}
    if not offload:
        for dev in ("es0", "bm", "e0", "h1", "p1"):
            for what in ("rxvlan", "txvlan"):
                rc, _, err = sh("ethtool -K %s %s off" % (dev, what))
                if rc:
                    res["refused"].append([dev, what, err])
    for vid, proto in ((DEV_OPEN, "Q"), (DEV_SHUT, "Q"), (DEV_AD, "ad")):
        must(
            "ip link add link es0 name v%d type vlan proto 802.1%s id %d"
            % (vid, proto, vid),
            "ip link set v%d up" % vid,
        )
    must("tc qdisc add dev es0 clsact")
    if rows:
        for hook in HOOKS:
            put_rows("es0", closed_rows(hook, [OPEN, DEV_OPEN], native_open, kind))
    taps = {d: Tap(d) for d in ("e0", "h1", "es0", "v11", "v21", "v12")}

    def send(tap, frames):
        return {n: e for n, e in ((n, taps[tap].put(b)) for n, b in frames) if e}

    def seen(tap, last):
        if not taps[tap].until(last):
            raise RuntimeError("%s did not come to %s" % (last, tap))
        got, taps[tap].got = taps[tap].got, {}
        got.pop(last)
        return got

    # into the bridge: each frame has its own source address
    frames, src = [], {}
    for i, (name, tags) in enumerate(FROM_PORT.items()):
        src["02:00:00:00:aa:%02x" % i] = name
        for kind, dst in (("bc", BCAST), ("uc", END["h1"])):
            frames.append(
                (kind + " " + name, frame(dst, list(src)[i], kind + " " + name, *tags))
            )
    frames.append(
        ("lldp", macb(LLDP_MAC) + macb("02:00:00:00:aa:e0") + b"\x88\xcc" + b"\0" * 46)
    )
    lldp = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_LLDP))
    lldp.bind(("es0", ETH_LLDP))
    lldp.setblocking(False)
    send("e0", frames + [("end", frame(BCAST, "02:00:00:00:aa:ff", "end", OPEN))])
    res["in"] = seen("h1", "end")
    try:
        res["lldp_in"] = len(lldp.recv(2048)) > 0
    except BlockingIOError:
        res["lldp_in"] = False
    for dev in ("v11", "v21", "v12"):
        res["in_" + dev] = sorted(taps[dev].take())
        taps[dev].got = {}
    rows_ = json.loads(sh("bridge -j fdb show br br0 brport es0")[1])
    res["learned"] = sorted(
        [src[r["mac"]], r["vlan"]] for r in rows_ if r["mac"] in src and "vlan" in r
    )

    # out of the bridge
    frames = []
    for name, tags in TO_PORT.items():
        for kind, dst in (("bc", BCAST), ("uc", END["e0"])):
            frames.append(
                (kind + " " + name, frame(dst, END["h1"], kind + " " + name, *tags))
            )
    send("h1", frames + [("end", frame(BCAST, END["h1"], "end", OPEN))])
    res["out"] = seen("e0", "end")

    # out of VLAN devices, with the tag beside the frame or in it
    res["errno"] = {}
    for reorder in ("on", "off"):
        for vid in (DEV_OPEN, DEV_SHUT):
            must("ip link set v%d type vlan reorder_hdr %s" % (vid, reorder))
            name = "dev%d %s" % (vid, reorder)
            # the device writes the header, as for a packet of the host
            s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, 0)
            to = ("v%d" % vid, ETH_TEST, 0, 0, macb(BCAST))
            try:
                s.sendto(name.encode().ljust(46, b"\0"), to)
            except OSError as e:
                res["errno"][name] = e.errno
    res["errno"].update(
        send(
            "es0",
            [
                ("sock " + n, frame(BCAST, END["h1"], "sock " + n, *t))
                for n, t in FROM_PORT.items()
            ]
            + [("lldp", macb(LLDP_MAC) + macb(END["h1"]) + b"\x88\xcc" + b"\0" * 46)],
        )
    )
    must("ip link set v%d type vlan reorder_hdr on" % DEV_OPEN)
    send("v%d" % DEV_OPEN, [("end", frame(BCAST, END["h1"], "end"))])
    res["out_own"] = seen("e0", "end")
    res["rows"] = {
        hook: [[f["pref"], f["handle"], f["pkts"][0]] for f in filters("es0", hook)]
        for hook in HOOKS
    }
    # four of LACP's fast periods
    select.select([], [], [], 4.0)
    res["lacp"] = bundle("es0") and bundle("h0")
    return res


def case_typeless():
    """What a match of a VLAN ID needs beside it: the answer to the put,
    and the VLAN ID the kernel holds."""
    must("ip link add d0 type dummy", "tc qdisc add dev d0 clsact")
    res, nl, ifi = {}, Nl(), socket.if_nametoindex("d0")
    for name, keys in (("with", vlan_key(OPEN)), ("without", vlan_key(OPEN)[1:])):
        opts = flower(action("gact", 0), *keys)
        body = tcmsg(ifi, INGRESS, PREF_OPEN, H_VLAN, ETH_8021Q, opts)
        err = nl.ask(NEWTFILTER, F_CREATE | F_EXCL, body)[0]
        rows = json.loads(sh("tc -j filter show dev d0 ingress")[1])
        held = [r["options"]["keys"] for r in rows if "options" in r]
        res[name] = [err, held[0].get("vlan_id") if held else None]
        must("tc filter del dev d0 ingress")
    return res


# -- many rows ---------------------------------------------------------------


class Bulk(Nl):
    """Many requests in one send."""

    def __init__(self):
        super().__init__()
        self.s.setsockopt(SOL_SOCKET, SO_RCVBUFFORCE, 1 << 24)
        self.s.setsockopt(SOL_SOCKET, SO_SNDBUFFORCE, 1 << 24)

    def many(self, typ, flags, bodies, batch=100, every=False):
        """Send the requests, some at a time, with an answer to each or to
        the last one of a send. Returns the errors, {errno: how many}."""
        errs = {}
        for at in range(0, len(bodies), batch):
            some, out = bodies[at : at + batch], []
            for i, b in enumerate(some):
                self.seq += 1
                ack = F_ACK if every or i == len(some) - 1 else 0
                out.append(
                    struct.pack(
                        "=IHHII", 16 + len(b), typ, flags | F_REQUEST | ack, self.seq, 0
                    )
                    + b
                )
            self.s.send(b"".join(out))
            last = False
            while not last:
                for typ_, _, seq, b in self.messages():
                    if typ_ != 2:
                        continue
                    err = -struct.unpack("=i", b[:4])[0]
                    if err:
                        errs[err] = errs.get(err, 0) + 1
                    last |= seq == self.seq
        return errs

    def handles(self, ifi, hook):
        """The dump of a hook, only looked at as far as {(pref, handle)}."""
        self.send(GETTFILTER, F_DUMP, tcmsg(ifi, HOOKS[hook], proto=0))
        got, size = set(), 0
        while True:
            for typ, _, _, b in self.messages():
                size += len(b) + 16
                if typ in (2, 3):
                    return got, size
                handle, _, info = struct.unpack("=III", b[8:20])
                if handle:
                    got.add((info >> 16, handle))


def rtnl_waits(pipe):
    """How long each request for the lock of the links took."""
    nl, ifi, worst = Nl(), socket.if_nametoindex("lo"), 0.0
    while True:
        t = time.monotonic()
        nl.ask(16, 0, struct.pack("=BxHiII", 0, 0, ifi, 0, 0) + attr(13, 1000))
        worst = max(worst, time.monotonic() - t)
        if pipe.poll():
            pipe.recv()
            pipe.send(worst)
            worst = 0.0
        select.select([], [], [], 0.001)


def memory():
    """What the kernel holds, in KiB."""
    with open("/proc/meminfo") as f:
        m = {r.split(":")[0]: int(r.split()[1]) for r in f}
    return {"slab": m["Slab"], "percpu": m["Percpu"], "free": m["MemFree"]}


def case_many(vlans=4000, ports=10, kind="own", batch=100, every=False):
    """Rows for many VLANs at both hooks of many ports: written, changed,
    read and deleted. Milliseconds. "one" is one port with both hooks."""
    names = ["d%d" % i for i in range(ports)]
    for d in names:
        must("ip link add %s type dummy" % d, "tc qdisc add dev %s clsact" % d)
    ifis = [socket.if_nametoindex(d) for d in names]
    nl, near = Bulk(), Pipe()
    child = aside(set(ALL_CPUS[1:]) or set(ALL_CPUS), rtnl_waits, near[1])
    res = {"errors": {}, "rtnl_wait": {}}
    put = F_CREATE | F_EXCL
    if kind == "shared":
        # held by a name of its own, so it stays without a filter
        parms = struct.pack("=IIIii", SHARED, 0, 0, 0, 0)
        one = attr(1, [attr(1, "gact"), attr(2, [attr(2, parms)])])
        err = nl.ask(NEWACTION, put, b"\0" * 4 + attr(1, [one]))[0]
        if err:
            raise RuntimeError("action: %s" % errno.errorcode[err])

    def bodies(typ, ifi, vids):
        if typ == DELTFILTER:
            return [
                tcmsg(ifi, HOOKS[h], PREF_OPEN, H_VLAN + v, ETH_8021Q)
                for h in HOOKS
                for v in vids
            ]
        return [at_dev(ifi, row_open(h, v, kind)) for h in HOOKS for v in vids]

    def step(name, fn):
        near[0].send(0)
        near[0].recv()
        t = time.monotonic()
        errs = fn()
        res[name] = round((time.monotonic() - t) * 1000, 1)
        near[0].send(0)
        res["rtnl_wait"][name] = round(near[0].recv() * 1000, 1)
        if errs:
            res["errors"][name] = {errno.errorcode[e]: n for e, n in errs.items()}

    def write(typ, some, vids):
        # made before the clock starts
        made = [b for i in some for b in bodies(typ, i, vids)]
        flags = put if typ == NEWTFILTER else 0
        return lambda: nl.many(typ, flags, made, batch, every)

    def read(some):
        def go():
            for i in some:
                for h in HOOKS:
                    got, size = nl.handles(i, h)
                    res["rows_read"] = len(got)
                    res["dump_bytes"] = size

        return go

    every_vlan = list(range(2, 2 + vlans))
    half, other = every_vlan[::2], every_vlan[1::2]
    for i in ifis:
        for h in HOOKS:
            for r in closed_rows(h, [], False):
                nl.ask(NEWTFILTER, put, at_dev(i, r))
    before = memory()
    step("write_one", write(NEWTFILTER, ifis[:1], every_vlan))
    step("write_rest", write(NEWTFILTER, ifis[1:], every_vlan))
    after = memory()
    res["memory"] = {k: abs(after[k] - before[k]) for k in after}
    res["bytes_per_row"] = round(
        (before["free"] - after["free"]) * 1024 / (2 * vlans * ports)
    )
    step("read_one", read(ifis[:1]))
    step("read_all", read(ifis))
    step("close_half_one", write(DELTFILTER, ifis[:1], half))
    step("open_half_one", write(NEWTFILTER, ifis[:1], half))
    step("close_half_rest", write(DELTFILTER, ifis[1:], half))
    # one half closes and the other opens, on a port that holds the first
    step("prepare", write(DELTFILTER, ifis[:1], other))
    step("swap_close", write(DELTFILTER, ifis[:1], half))
    step("swap_open", write(NEWTFILTER, ifis[:1], other))
    step("half_back", write(NEWTFILTER, ifis[:1], half))
    step(
        "close_all_at_once",
        lambda: nl.many(
            DELTFILTER,
            0,
            [tcmsg(ifis[0], HOOKS[h], PREF_OPEN, 0, ETH_8021Q) for h in HOOKS],
        ),
    )
    res["left"] = [sorted(nl.handles(ifis[0], h)[0]) for h in HOOKS]
    child.kill()
    return res


def case_port_down(vlans=4000):
    """Rows for many VLANs at both hooks of a bond, written and read while
    it is up, without a carrier and taken down, and all rows of a
    preference taken by one delete for each hook: by a message, and by a
    command. Milliseconds. A row of somebody else stands before them."""
    must(
        "ip link add es0 type bond mode 802.3ad miimon 100",
        "ip link add bm type veth peer name e0",
    )
    no6("es0", "bm", "e0")
    must("ip link set bm master es0")
    must(*["ip link set %s up" % d for d in ("es0", "e0")])
    must("tc qdisc add dev es0 clsact")
    for h in HOOKS:
        must("tc filter add dev es0 %s pref 5 protocol ip matchall action ok" % h)
    ifi, nl, out = socket.if_nametoindex("es0"), Bulk(), {}
    fixed = [at_dev(ifi, r) for h in HOOKS for r in closed_rows(h, [], False)]
    for r in fixed:
        nl.ask(NEWTFILTER, F_CREATE | F_EXCL, r)
    vids = range(2, 2 + vlans)
    puts = [at_dev(ifi, row_open(h, v)) for h in HOOKS for v in vids]

    def carrier():
        return json.loads(sh("ip -j link show es0")[1])[0]["operstate"]

    def write():
        return nl.many(NEWTFILTER, F_CREATE | F_EXCL, puts)

    def held():
        got = [nl.handles(ifi, h)[0] for h in HOOKS]
        prefs = [sorted({p for p, _ in g}) for g in got]
        return [len(g) for g in got], prefs

    def message():
        dels = [tcmsg(ifi, HOOKS[h], PREF_OPEN, 0, ETH_8021Q) for h in HOOKS]
        return [nl.ask(DELTFILTER, 0, d)[0] for d in dels]

    def command():
        run = "tc filter del dev es0 %s pref %d"
        return [sh(run % (h, PREF_OPEN))[0] for h in HOOKS]

    def clock(st, name, fn):
        t = time.monotonic()
        res = fn()
        st[name + "_ms"] = round((time.monotonic() - t) * 1000, 1)
        return res

    for state, cmd in (
        ("UP", None),
        ("DOWN", "ip link set e0 down"),
        ("off", "ip link set es0 down"),
    ):
        if cmd:
            # written before the port goes: they are there all the same
            write()
            must(cmd)
        st = out[state] = {}
        st["seen"] = until(lambda: carrier() == (state if cmd is None else "DOWN"), 10)
        st["kept"] = held()
        if cmd:
            st["ended"] = message()
        st["put"] = clock(st, "put", write)
        st["held"] = clock(st, "read", held)
        st["message"] = clock(st, "message", message)
        st["after_message"] = held()
        write()
        st["command"] = clock(st, "command", command)
        st["after_command"] = held()
        # nothing is left of the preference
        st["again"] = [errno.errorcode.get(e, e) for e in message()]
    must("ip link set es0 up", "ip link set e0 up")
    out["back"] = {"seen": until(lambda: carrier() == "UP", 10), "held": held()}
    return out


# -- behind the mark -----------------------------------------------------------

CHAIN_VLAN = 18


def case_marked(native="forwarder"):
    """The port bond0 of an all-active segment, which this node serves for
    VLAN 10 and not for VLAN 20, and is or is not the forwarder of the
    native VLAN 100. Peer 1 is a member of the segment, peer 2 is not."""
    topology()
    vni = {VLAN: VNI, OPEN: 1010, SHUT: 1020}
    for vid in (OPEN, SHUT):
        for dev in ("vxlan0", "bond0", "p1"):
            must("bridge vlan add vid %d dev %s" % (vid, dev))
        must(
            "bridge vlan add vid %d dev vxlan0 tunnel_info id %d" % (vid, vni[vid]),
            "bridge fdb add %s dev bond0 master static vlan %d" % (HOST, vid),
            "bridge fdb add %s dev bond0 master static vlan %d" % (MEND["bh1"], vid),
        )
    tc = TC()
    tc.clsact("vxlan0")
    tc.clsact("bond0")
    tc.marker("vxlan0")
    tc.peers("vxlan0", 4, (1, 2))
    tc.bias("bond0", 1)
    tc.jump("bond0")
    add = "tc filter add dev bond0 egress "
    tc.run(
        add
        + "chain %d pref %d protocol all handle 0x%x/0x%x fw action goto chain %d"
        % (CHAIN_DROP, PREF_NONDF, FROM_VXLAN, FROM_VXLAN, CHAIN_VLAN)
    )
    last = add + "chain %d pref %%d protocol %%s flower %%s action %%s" % CHAIN_VLAN
    tc.run(last % (PREF_OPEN, "802.1Q", "vlan_id %d" % SHUT, "drop"))
    if native != "forwarder":
        # an untagged frame has no VLAN to match: everything that is left
        tc.run(last % (PREF_TAGGED, "802.1Q", "", "pass"))
        tc.run(last % (PREF_REST, "all", "", "drop"))
    tap, sent = Tap("bh1"), []
    for vid, id_ in vni.items():
        for peer, src in (
            ("p1", peer_ip(4, 1)),
            ("p2", peer_ip(4, 2)),
            ("o", OTHER[4]),
        ):
            for kind, dst in (("bc", BCAST), ("uc", HOST)):
                name = "%s %s %d" % (kind, peer, vid)
                inner = tagged(dst, "02:00:00:00:c0:01", name)
                sent.append(vxlan(src, inner, 4, id_))
    mhkx_send("uph", *sent)
    h1 = Tap("h1")
    for vid in vni:
        name = "bc local %d" % vid
        tags = () if vid == VLAN else (vid,)
        h1.put(frame(BCAST, "02:00:00:00:a1:01", name, *tags))
    h1.put(frame(MEND["bh1"], "02:00:00:00:a1:01", "end", OPEN))
    if not tap.until("end"):
        raise RuntimeError("the last frame did not come")
    tap.got.pop("end")
    return {
        "refused": [(c["cmd"], c["err"]) for c in tc.cmds if c["rc"]],
        "came": {n: [t[1] for t in tags] for n, tags in sorted(tap.got.items())},
        "rows": [
            [f["chain"], f["pref"], f["pkts"][0]] for f in filters("bond0", "egress")
        ],
    }


CASES = {
    "typeless": case_typeless,
    "many": case_many,
    "port-down": case_port_down,
    "marked": case_marked,
    "closed-vlans": case_closed_vlans,
}


if __name__ == "__main__":
    sys.exit(run_case(CASES))
