#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A plain Linux bridge as the switch below two leaves, and what makes it
send to another leaf. Daemon-free.

Run as root inside a fresh, empty network namespace:

    mhswitch.py CASE PARAMS

Arguments and output are those of mhkx.py, but a case returns an object
of named results and not a list of steps.

The topology (switch): the bridge sw without spanning tree has the trunk
ports t1 and t2, whose far ends old and new stand for the leaves' ports,
and the ports a1 and a2 with the hosts h1 and h2 in VLAN 10. The leaves'
ends are sockets: a frame of a remote host is one that a leaf sends with
that host's source address.
"""

import json
import os
import select
import socket
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))

# pylint: disable=C0413
from mhkx import BCAST, macb, macs, must, no6, run_case, sh, tagged, until
from mhport import Port, carrier
from mhvlan import (
    OPEN,
    SHUT,
    SOL_PACKET,
    Tap,
    closed_rows,
    frame,
    put_rows,
    trunk,
)

SO_RCVBUFFORCE, PACKET_QDISC_BYPASS = 33, 20
UNKNOWN = "02:00:00:00:ff:01"


def mac(n):
    """The address of remote host n. The first one is the gateway's."""
    return "02:00:00:aa:%02x:%02x" % (n >> 8, n & 0xFF)


def switch():
    must(
        "ip link set lo up",
        "ip link add sw type bridge stp_state 0 vlan_filtering 1"
        " vlan_default_pvid 0 mcast_snooping 0",
    )
    no6("sw")
    for port, end in (("t1", "old"), ("t2", "new"), ("a1", "h1"), ("a2", "h2")):
        must("ip link add %s type veth peer name %s" % (port, end))
        no6(port, end)
        must("ip link set %s master sw" % port)
        for vid in (OPEN, SHUT):
            if port[0] == "t":
                must("bridge vlan add vid %d dev %s" % (vid, port))
        if port[0] == "a":
            must("bridge vlan add vid %d dev %s pvid untagged" % (OPEN, port))
        must("ip link set %s up" % port, "ip link set %s up" % end)
    must("ip link set sw up")
    if not until(lambda: all(carrier(p) for p in ("t1", "t2", "a1", "a2"))):
        raise RuntimeError("setup: a port has no carrier")
    taps = {d: Tap(d) for d in ("old", "new", "h1", "h2")}
    for t in taps.values():
        t.s.setsockopt(socket.SOL_SOCKET, SO_RCVBUFFORCE, 1 << 27)
    return taps


def at_port(port, vid=OPEN):
    """The remote hosts that the switch has at a port."""
    rows = json.loads(sh("bridge -j fdb show br sw brport %s" % port)[1] or "[]")
    return {
        r["mac"] for r in rows if r.get("vlan") == vid and "02:00:00:aa" in r["mac"]
    }


def clear(taps):
    for t in taps.values():
        t.take()
        t.got = {}


def reach(taps, hosts):
    """Where frames of h1 to these remote hosts come out, {leaf: how many}."""
    clear(taps)
    for n in hosts:
        taps["h1"].put(tagged(mac(n), "02:00:00:00:a1:01", "to %d" % n))
    return {d: len(taps[d].take()) for d in ("old", "new", "h2")}


def case_announce(hosts=1000, rate=10000, first="broadcast", to="first"):
    """The switch has all remote hosts at the old leaf. The new one sends
    a frame of each, the first to the group address and the others to the
    first one's address, some thousand frames a second (0: no limit).

    first: "lost" leaves the first frame out, "lost-unknown" does so on a
    switch that does not know its address. to: "own" sends each frame to
    its own source."""
    taps = switch()
    skip = 1 if first == "lost-unknown" else 0
    for n in range(skip, hosts):
        taps["old"].put(frame(BCAST, mac(n), "old", OPEN))
    if len(at_port("t1")) != hosts - skip:
        raise RuntimeError("the switch did not learn")
    sample = range(1, hosts, max(1, hosts // 50))
    res = {"before": reach(taps, sample)}
    clear(taps)
    out = []
    for n in range(hosts):
        dst = BCAST if n == 0 else mac(n if to == "own" else 0)
        if n or first == "broadcast":
            out.append(frame(dst, mac(n), "m%d" % n, OPEN))
    step = max(1, rate // 1000)
    start = time.monotonic()
    for i in range(0, len(out), step):
        for b in out[i : i + step]:
            taps["new"].put(b)
        if rate:
            due = start + (i + step) / rate
            select.select([], [], [], max(0, due - time.monotonic()))
    res["sent_ms"] = round((time.monotonic() - start) * 1000, 1)
    res["moved"] = len(at_port("t2"))
    res["checked_ms"] = round((time.monotonic() - start) * 1000, 1)
    res["left"] = len(at_port("t1"))
    res["seen"] = {}
    for d in ("h1", "h2", "old"):
        got = taps[d].take()
        res["seen"][d] = [len(got), "m0" in got]
    res["after"] = reach(taps, sample)
    return res


# -- what a switch without the protocols does with their frames ----------------

MVRP_MAC, STP_MAC = "01:80:c2:00:00:21", "01:80:c2:00:00:00"
LEAF = "02:00:00:00:ee:02"
BRIDGE_ID = struct.pack("!H", 0x1000) + macb(LEAF)


def bpdu(body):
    llc = b"\x42\x42\x03" + body
    return (
        macb(STP_MAC) + macb(LEAF) + struct.pack("!H", len(llc)) + llc.ljust(46, b"\0")
    )


def config_bpdu(version, kind, flags):
    return bpdu(
        struct.pack("!HBBB", 0, version, kind, flags)
        + BRIDGE_ID
        + struct.pack("!I", 0)
        + BRIDGE_ID
        + struct.pack("!HHHHH", 0x8001, 0, 20 << 8, 2 << 8, 15 << 8)
        + (b"\0" if version == 2 else b"")
    )


SIGNS = {
    # attribute "VID", one value, the event "new"
    "mvrp": macb(MVRP_MAC)
    + macb(LEAF)
    + struct.pack("!HBBBHHB", 0x88F5, 0, 1, 2, 1, OPEN, 0)
    + b"\0" * 40,
    "stp topology change": config_bpdu(0, 0, 0x01),
    "stp notification": bpdu(struct.pack("!HBB", 0, 0, 0x80)),
    "rstp topology change": config_bpdu(2, 2, 0x3D),
}


def case_signs(hosts=100):
    """The frames of MVRP and of a spanning tree from the new leaf, and
    the old port's link: what stays of the remote hosts at the old port."""
    taps, res = switch(), {}
    must("bridge vlan add vid 1 dev t2 pvid untagged")
    for port in ("t1", "a1"):
        must("bridge vlan add vid 1 dev %s%s" % (port, " untagged"))
    for n in range(hosts):
        for vid in (OPEN, SHUT):
            taps["old"].put(frame(BCAST, mac(n), "old", vid))
    ends = {d: Port(d) for d in ("old", "h1")}
    for name, b in SIGNS.items():
        for p in ends.values():
            p.take()
        taps["new"].put(b)
        res[name] = {
            "left": [len(at_port("t1", vid)) for vid in (OPEN, SHUT)],
            "forwarded": {
                d: sum(macs(f[:6]) == macs(b[:6]) for f in p.take())
                for d, p in ends.items()
            },
        }
    must("ip link set old down")
    until(lambda: not carrier("t1"))
    gone = until(lambda: not at_port("t1") and not at_port("t1", SHUT), 1)
    res["link"] = {"left": [0, 0] if gone else [len(at_port("t1"))]}
    return res


# -- how a leaf gets such a frame through its own rows -------------------------


def case_send():
    """A leaf's port with a row for each open VLAN, VLAN 10 is open and 20
    is not. The ways to send a tagged frame out of it alone: which one
    passes, and does a closed VLAN hold it."""
    trunk()
    must("tc qdisc add dev es0 clsact")
    put_rows("es0", closed_rows("egress", [OPEN], False))
    must(
        "ip link add in0 type veth peer name in1",
        "ip link set in0 up",
        "ip link set in1 up",
        "tc qdisc add dev in1 clsact",
        "tc filter add dev in1 ingress matchall"
        " action mirred egress redirect dev es0",
    )
    no6("in0", "in1")
    if not until(lambda: carrier("in1")):
        raise RuntimeError("setup: in1 has no carrier")
    far = Tap("e0")
    ways = {"socket": Tap("es0"), "bypass": Tap("es0"), "redirect": Tap("in0")}
    ways["bypass"].s.setsockopt(SOL_PACKET, PACKET_QDISC_BYPASS, 1)
    res = {}
    for way, tap in ways.items():
        for vid in (OPEN, SHUT):
            name = "%s %d" % (way, vid)
            tap.put(frame(BCAST, mac(0), name, vid))
            res[name] = far.until(name, 0.5) and [t[1] for t in far.got[name]]
    return res


SO_MARK = 36


def case_pair(ports=200, frames=10000):
    """One pair of virtual devices for all ports of a leaf. A frame that is sent
    into one end leaves by the port that its mark names, through the port's own
    rows and without the mark."""
    must(
        "ip link set lo up",
        "ip link add in0 type veth peer name in1",
        "ip link set in0 up",
        "ip link set in1 up",
        "tc qdisc add dev in1 clsact",
        "tc filter add dev in1 ingress pref 2 protocol all matchall action drop",
    )
    no6("in0", "in1")
    far, number = {}, {}
    for n in range(ports):
        dev = "p%d" % n
        must("ip link add %s type veth peer name q%d" % (dev, n))
        no6(dev, "q%d" % n)
        must("ip link set %s up" % dev, "ip link set q%d up" % n)
        number[n] = socket.if_nametoindex(dev)
        must(
            "tc filter add dev in1 ingress pref 1 protocol all handle %d fw"
            " action skbedit mark 0 pipe action mirred egress redirect dev %s"
            % (number[n], dev)
        )
        if n < 3:
            far[n] = Tap("q%d" % n)
            must(
                "tc qdisc add dev %s clsact" % dev,
                "tc filter add dev %s egress pref 1 protocol all handle %d fw"
                " action drop" % (dev, number[n]),
            )
            put_rows(dev, closed_rows("egress", [OPEN], False))
    if not until(lambda: carrier("in1") and carrier("p%d" % (ports - 1))):
        raise RuntimeError("setup: a device has no carrier")
    into = Tap("in0")

    def came(name, mark, vid):
        into.s.setsockopt(socket.SOL_SOCKET, SO_MARK, mark)
        into.put(frame(BCAST, mac(0), name, *([vid] if vid else [])))
        until(lambda: any(name in tap.take() for tap in far.values()), 0.3)
        return {
            str(n): [t[1] for t in tap.got[name]]
            for n, tap in far.items()
            if name in tap.got
        }

    res = {}
    for n in far:
        res["open %d" % n] = came("open %d" % n, number[n], OPEN)
        res["shut %d" % n] = came("shut %d" % n, number[n], SHUT)
        res["bare %d" % n] = came("bare %d" % n, number[n], None)
    res["no mark"] = came("no mark", 0, OPEN)
    res["no filter"] = came("no filter", max(number.values()) + 100, OPEN)
    must("ip link del p1")
    del far[1]
    res["port is gone"] = came("port is gone", number[1], OPEN)
    res["another port"] = came("another port", number[2], OPEN)
    into.s.setsockopt(socket.SOL_SOCKET, SO_MARK, number[ports - 1])
    body = frame(BCAST, mac(0), "many", OPEN)
    began = time.monotonic()
    for _ in range(frames):
        into.put(body)
    res["ms"] = int((time.monotonic() - began) * 1000)
    return res


CASES = {
    "announce": case_announce,
    "signs": case_signs,
    "send": case_send,
    "pair": case_pair,
}


if __name__ == "__main__":
    sys.exit(run_case(CASES))
