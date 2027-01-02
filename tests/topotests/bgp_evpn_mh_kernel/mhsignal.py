#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Two leaves that share a host's bond, of which one takes the host's
frames at a time, and the ways to tell the host which. Daemon-free.

Run as root inside a fresh, empty network namespace:

    mhsignal.py CASE PARAMS

Arguments and output are those of mhkx.py, but a case returns an object
of named results and not a list of steps. Times are in milliseconds.

The topology (Site): the host's bond h0 has one or two links to each of
two leaves. Leaf N ends them in its bond bN, a LACP one with the same
system id on both leaves. The member mNa of a leaf is linked to eNa of
the host, mNb to eNb. The signals of a leaf that is not to be used:

- "sync": its links stay up, and a filter at the egress of each member
  clears the bits synchronized, collecting and distributing in the LACP
  frames that leave.
- "down": each member is set down.

With "short" a filter at the ingress of each member sets the bit for the
short timeout in the host's LACP frames, whatever the host asked for.

With "rows" the filters are those that zebra writes, by preference, handle,
kind and what they do (zebra_tc_ident.c). Else they are matchall.

Every 10 ms the host sends one frame of each of 64 source addresses, and
each leaf 8. All links are veth pairs, which have carrier at once.
"""

import json
import os
import select
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))

# pylint: disable=C0413
from mhkx import BCAST, ETH_TEST, listed, must, run_case, sh, tagged, until
from mhport import SYS_ID, Port, carrier, link, ms

FLOWS, BACK = 64, 8
TICK_S = 0.01
HOST_MAC, LEAF_MAC = "02:00:00:00:cc:%02x", "02:00:00:00:d%d:%02x"
# the LACP state of the sender, counted from the frame's network header
STATE = "matchall action pedit munge offset 18 u8 set %d retain %d"
OUT_OF_SYNC, SHORT = STATE % (0, 0x38), STATE % (2, 2)
ROW = "pref 24 handle 0x60050001 protocol 0x8809 flower%s continue"
ROW_OUT_OF_SYNC, ROW_SHORT = (ROW % s[len("matchall") :] for s in (OUT_OF_SYNC, SHORT))
# defaulted or expired: the host has not heard this partner of late
UNHEARD, IN_SYNC = 0xC0, 0x38


class Site:
    def __init__(
        self,
        host="802.3ad",
        rate="fast",
        signal="sync",
        short=False,
        links=2,
        rows=False,
    ):
        """host: 802.3ad or active-backup. rate: LACP's, on both sides.
        Leaf 1 is used from the start."""
        self.signal, self.lacp, self.rows = signal, host == "802.3ad", rows
        lacp = "bond mode 802.3ad miimon 50 lacp_rate %s" % rate
        must(
            "ip link set lo up",
            "sysctl -qw net.ipv6.conf.default.disable_ipv6=1",
            "ip link add h0 type %s"
            % (lacp if self.lacp else "bond mode %s miimon 50" % host),
        )
        self.members = {n: ["m%d%s" % (n, x) for x in "ab"[:links]] for n in (1, 2)}
        for n, members in self.members.items():
            must("ip link add b%d type %s ad_actor_system %s" % (n, lacp, SYS_ID))
            for m in members:
                must(
                    "ip link add %s type veth peer name e%s" % (m, m[1:]),
                    "ip link set %s master b%d" % (m, n),
                    "ip link set e%s master h0" % m[1:],
                    "tc qdisc add dev %s clsact" % m,
                )
                if short:
                    must(self.short(m))
        must(*self.leave(2))
        must("ip link set b1 up", "ip link set b2 up", "ip link set h0 up")
        for members in self.members.values():
            must(*["ip link set e%s up" % m[1:] for m in members])
        self.out = {d: Port(d, 0) for d in ("h0", "b1", "b2")}
        self.rx = {d: Port(d, ETH_TEST) for d in ("h0", "b1", "b2")}
        self.n = 0
        self.ticks = []

    def short(self, m):
        if self.rows:
            return "tc filter add dev %s ingress %s" % (m, ROW_SHORT)
        return "tc filter add dev %s ingress protocol 0x8809 %s" % (m, SHORT)

    def out_of_sync(self, m):
        if self.rows:
            return "tc filter add dev %s egress %s" % (m, ROW_OUT_OF_SYNC)
        return "tc filter add dev %s egress pref 1 protocol 0x8809 %s" % (
            m,
            OUT_OF_SYNC,
        )

    def leave(self, n):
        """The commands that give the signal of leaf n."""
        if self.signal == "down":
            return ["ip link set %s down" % m for m in self.members[n]]
        return [self.out_of_sync(m) for m in self.members[n]]

    def join(self, n):
        """The commands that take it back."""
        if self.signal == "down":
            return ["ip link set %s up" % m for m in self.members[n]]
        return [
            "tc filter del dev %s egress pref %d" % (m, 24 if self.rows else 1)
            for m in self.members[n]
        ]

    def cut(self, n, up=False):
        """The links of leaf n go, or come back."""
        return [
            "ip link set %s %s" % (m, "up" if up else "down") for m in self.members[n]
        ]

    def tick(self):
        k, self.n = self.n, self.n + 1
        t = {"at": time.monotonic(), "up": {1: set(), 2: set()}, "down": {1: 0, 2: 0}}
        for f in range(FLOWS):
            self.out["h0"].put(tagged(BCAST, HOST_MAC % f, "u%d.%d" % (k, f)))
        for n in (1, 2):
            for f in range(BACK):
                self.out["b%d" % n].put(
                    tagged(BCAST, LEAF_MAC % (n, f), "d%d.%d" % (k, n))
                )
        for d, p in self.rx.items():
            for b in p.take():
                what, x = b[14:30].rstrip(b"\0").decode().split(".")
                if what == "u%d" % k and d != "h0":
                    t["up"][int(d[1])].add(int(x))
                elif what == "d%d" % k and d == "h0":
                    t["down"][int(x)] += 1
        self.ticks.append(t)
        select.select([], [], [], max(0, t["at"] + TICK_S - time.monotonic()))

    def there(self, t, leaf):
        """All flows go to this leaf, and only to it."""
        return len(t["up"][leaf]) == FLOWS and not t["up"][3 - leaf]

    def watch(self, leaf, *cmds, steady=1.0, limit=90.0):
        """Run the commands under traffic, go on until everything has gone
        to the leaf and come from it for some time, and say since when."""
        self.ticks = []

        def good(t):
            return self.there(t, leaf) and t["down"][leaf] == BACK

        start = time.monotonic()
        must(*cmds)
        ran = time.monotonic() - start
        while True:
            self.tick()
            now = time.monotonic() - start
            bad = [t["at"] - start for t in self.ticks if not good(t)]
            if now - (bad[-1] if bad else 0) >= steady or now > limit:
                break

        def since(ok):
            if not ok(self.ticks[-1]):
                return None
            bad = [i for i, t in enumerate(self.ticks) if not ok(t)]
            return ms(self.ticks[bad[-1] + 1]["at"] - start) if bad else ms(ran)

        both = [t for t in self.ticks if t["up"][1] and t["up"][2]]
        lost = sum(FLOWS - len(t["up"][1] | t["up"][2]) for t in self.ticks)
        return {
            # everything of the host arrives at the leaf, and the leaf's at the host
            "host_ms": since(lambda t: self.there(t, leaf)),
            "leaf_ms": since(lambda t: t["down"][leaf] == BACK),
            # of that, how long a flow on average came to no leaf, not
            # to the old one either, and how long both had some
            "nowhere_ms": ms(lost / FLOWS * TICK_S),
            "both_ms": ms(len(both) * TICK_S),
            "commands_ms": ms(ran),
            "leaves_up": [carrier("b1"), carrier("b2")],
        }

    def settled(self, leaf):
        """The links of a leaf that is not used are seen by the host as
        they will be until it is."""
        rows = json.loads(sh("ip -d -j link show master h0")[1])
        ends = ["e" + m[1:] for m in self.members[leaf]]
        for r in rows:
            if r["ifname"] not in ends:
                continue
            data = r["linkinfo"]["info_slave_data"]
            if self.signal == "down":
                if data["mii_status"] != "DOWN":
                    return False
            else:
                # a partner that has spoken, and is out of sync
                if (
                    data["mii_status"] != "UP"
                    or data.get("ad_actor_oper_port_state", UNHEARD) & UNHEARD
                    or data.get("ad_partner_oper_port_state", IN_SYNC) & IN_SYNC
                ):
                    return False
        return True

    def settle(self, leaf, limit=100.0):
        start = time.monotonic()
        if not until(lambda: self.settled(leaf), limit):
            raise RuntimeError("leaf %d's links do not settle" % leaf)
        return ms(time.monotonic() - start)


def case_change(rounds=1, **kind):
    """The host's flows move from leaf to leaf: planned, when the one in
    use gives the signal and the other takes it back, and at a failure,
    when all links of the one in use go."""
    site = Site(**kind)
    res = {"start": site.watch(1), "planned": [], "failure": [], "back": []}
    use = 1
    site.settle(2)
    for _ in range(rounds):
        old, use = use, 3 - use
        res["planned"].append(site.watch(use, *site.leave(old), *site.join(use)))
        site.settle(old)
    for _ in range(rounds):
        old, use = use, 3 - use
        res["failure"].append(site.watch(use, *site.cut(old), *site.join(use)))
        # the failed leaf comes back and is not to be used
        if site.signal == "sync":
            res["back"].append(site.watch(use, *site.leave(old), *site.cut(old, True)))
        site.settle(old)
    return res


def went(site, leaf, *cmds, seconds=5.0, after=0, later=()):
    """The frames of the host that came to a leaf from the commands on. More
    commands come later."""
    site.ticks = []
    must(*cmds)
    start = time.monotonic()
    while time.monotonic() < start + seconds:
        site.tick()
        if later and time.monotonic() > start + after:
            must(*later)
            later = ()
    return sum(len(t["up"][leaf]) for t in site.ticks)


def case_member(rows="first"):
    """Leaf 2 gives the sign. One of its links goes and comes back, leaves the
    bond and joins it again, and a new one joins. rows: that one has them "first",
    or a time after it joined, in seconds, or None: it gets none."""
    site = Site(short=True, rows=True)
    site.watch(1)
    site.settle(2)

    def has(m):
        return [len(listed(m, h)) for h in ("ingress", "egress")]

    res = {}
    res["down"] = went(site, 2, "ip link set m2b down"), has("m2b")
    res["up"] = went(site, 2, "ip link set m2b up"), has("m2b")
    res["left"] = went(site, 2, "ip link set m2b nomaster"), has("m2b")
    res["back"] = went(site, 2, "ip link set m2b master b2"), has("m2b")
    must(
        "ip link add m2c type veth peer name e2c",
        "ip link set e2c master h0",
        "tc qdisc add dev m2c clsact",
    )
    both = [site.short("m2c"), site.out_of_sync("m2c")]
    join = ["ip link set m2c master b2", "ip link set e2c up"]
    if rows == "first":
        res["new"] = went(site, 2, *both, *join)
    elif rows is None:
        # the host needs some seconds until it uses the link
        res["new"] = went(site, 2, *join, seconds=15.0)
    else:
        res["new"] = went(site, 2, *join, after=rows, later=both)
    return res


def partner(dev):
    """What the kernel says of who answers at a member of a bond with LACP."""
    slave = link(dev)["linkinfo"]["info_slave_data"]
    return {
        "actor": slave["ad_actor_oper_port_state"] & UNHEARD,
        "partner": slave["ad_partner_oper_port_state"] & 0x3F,
    }


def case_silent():
    """Leaf 2 gives the sign with LACP. Who answers there: a host with LACP, the
    same once its frames are lost, and one with active-backup. Where the frames of
    that one go, and when leaf 2 sets its link down."""
    site = Site(host="active-backup", links=1, short=True, rows=True)
    res = {"host without LACP": partner("m2a")}
    must("ip link set h0 type bond active_slave e2a")
    res["out of sync"] = went(site, 2, seconds=3.0) > 0
    res["down"] = site.watch(1, "ip link set m2a down")["host_ms"] is not None

    must(
        "ip link add b3 type bond mode 802.3ad miimon 50 lacp_rate fast",
        "ip link add h3 type bond mode 802.3ad miimon 50 lacp_rate fast",
        "ip link add m3a type veth peer name e3a",
        "ip link set m3a master b3",
        "ip link set e3a master h3",
        "tc qdisc add dev m3a clsact",
        "tc qdisc add dev e3a clsact",
        site.short("m3a"),
        site.out_of_sync("m3a"),
        "ip link set b3 up",
        "ip link set h3 up",
    )
    if not until(lambda: not partner("m3a")["actor"], 10):
        raise RuntimeError("the host with LACP is not heard")
    res["host with LACP"] = partner("m3a")
    start = time.monotonic()
    must("tc filter add dev e3a egress pref 1 protocol 0x8809 matchall action drop")
    gone = until(lambda: partner("m3a")["actor"], 100)
    res["it goes silent"] = partner("m3a"), gone and ms(time.monotonic() - start)
    return res


def case_others():
    """What the sign changes in the frames that leave a member: the slow
    protocols, which are LACP, marker frames and Ethernet OAM, and LLDP."""
    must(
        "ip link add m0 type veth peer name e0",
        "ip link set m0 up",
        "ip link set e0 up",
        "tc qdisc add dev m0 clsact",
        "tc filter add dev m0 egress %s" % ROW_OUT_OF_SYNC,
    )
    if not until(lambda: carrier("m0") and carrier("e0")):
        raise RuntimeError("no carrier")
    ends = {d: Port(d) for d in ("m0", "e0")}
    res = {}
    for name, etype, kind in (
        ("lacp", 0x8809, 1),
        ("marker", 0x8809, 2),
        ("oam", 0x8809, 3),
        ("lldp", 0x88CC, 1),
    ):
        head = b"\x01\x80\xc2\0\0\x02" + b"\x02\0\0\0\0\x01"
        data = bytes([kind]) + b"\xff" * 109
        ends["e0"].take()
        ends["m0"].put(head + struct.pack("!H", etype) + data)
        got = []
        until(lambda: got.extend(ends["e0"].take()) or got, 2)
        res[name] = [[i, b] for i, b in enumerate(got[0][14:]) if b != data[i]]
    return res


CASES = {
    "change": case_change,
    "member": case_member,
    "silent": case_silent,
    "others": case_others,
}


if __name__ == "__main__":
    sys.exit(run_case(CASES))
