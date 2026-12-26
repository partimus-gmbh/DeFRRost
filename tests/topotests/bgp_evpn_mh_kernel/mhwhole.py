#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
When a bond stays without a carrier though its members are up, and which
messages of the kernel tell of it. Daemon-free.

Run as root inside a fresh, empty network namespace:

    mhwhole.py CASE PARAMS

Arguments and output are those of mhkx.py, but a case returns an object of
named results. The bond b0 has the members m1 and, if there are two, m2, the
other ends e1 and e2 are in the host's bond h0 of the same mode. Links are set
by netlink from this process, so two writes are some 10 us apart.
"""

import os
import select
import socket
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))

# pylint: disable=C0413
from mhkx import must, run_case, until

NEWLINK, GETLINK, SETLINK, ERROR = 16, 18, 19, 2
REQUEST, ACK = 1, 4
UP, LOWER_UP = 1, 0x10000
IFLA_IFNAME, IFLA_LINKINFO, IFLA_CARRIER = 3, 18, 33
INFO_DATA, INFO_SLAVE_DATA = 2, 5
BOND_AD_INFO, BOND_ACTIVE = 23, 2
SLAVE_MII, SLAVE_FAILURES = 2, 3
# as long as the bond gets before it counts as one that stays so
STAYS_S = 5.0


def attrs(b):
    out = {}
    while len(b) >= 4:
        n, t = struct.unpack("=HH", b[:4])
        if n < 4:
            break
        out[t & 0x3FFF] = b[4:n]
        b = b[(n + 3) & ~3 :]
    return out


class Links:
    """The links of this namespace, written and read, and what is told of them."""

    def __init__(self):
        self.cmd = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
        self.mon = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
        self.mon.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 22)
        self.mon.bind((0, 1))
        self.mon.setblocking(False)

    def ask(self, kind, dev, flags=0, change=0):
        body = struct.pack("=BxHiII", 0, 0, socket.if_nametoindex(dev), flags, change)
        self.cmd.send(
            struct.pack("=IHHII", 16 + len(body), kind, REQUEST | ACK, 1, 0) + body
        )
        got = None
        while True:
            b = self.cmd.recv(65536)
            while b:
                n, t = struct.unpack("=IH", b[:6])
                if t == ERROR:
                    err = struct.unpack("=i", b[16:20])[0]
                    if err:
                        raise RuntimeError("%s: errno %d" % (dev, -err))
                    return got
                got = self.parse(b[:n])
                b = b[(n + 3) & ~3 :]

    @staticmethod
    def parse(b):
        flags = struct.unpack("=I", b[24:28])[0]
        a = attrs(b[32:])
        info = attrs(a.get(IFLA_LINKINFO, b""))
        slave = attrs(info.get(INFO_SLAVE_DATA, b""))
        r = {
            "dev": a[IFLA_IFNAME].rstrip(b"\0").decode(),
            "up": bool(flags & UP),
            "carrier": bool(flags & LOWER_UP),
        }
        if r["dev"].startswith("m"):
            # up, going down, down, coming back
            r["mii"] = slave[SLAVE_MII][0] if SLAVE_MII in slave else None
            r["lost"] = struct.unpack("=I", slave.get(SLAVE_FAILURES, b"\0" * 4))[0]
        elif r["dev"] == "b0":
            data = attrs(info.get(INFO_DATA, b""))
            r["aggregator"] = BOND_AD_INFO in data
            r["active"] = BOND_ACTIVE in data
        return r

    def set(self, dev, up):
        self.ask(SETLINK, dev, UP if up else 0, UP)

    def get(self, dev):
        return self.ask(GETLINK, dev)

    def told(self):
        """The messages since the last call."""
        out = []
        while select.select([self.mon], [], [], 0)[0]:
            b = self.mon.recv(1 << 20)
            while b:
                n, t = struct.unpack("=IH", b[:6])
                if t == NEWLINK:
                    out.append(self.parse(b[:n]))
                b = b[(n + 3) & ~3 :]
        return [r for r in out if r["dev"][0] in "mb"]


def nap(ms):
    end = time.monotonic() + ms / 1000
    # shorter than a wait of select() can be: spin
    while time.monotonic() < end:
        left = end - time.monotonic()
        if left > 0.002:
            select.select([], [], [], left - 0.001)


class Bond:
    def __init__(self, mode, members, miimon):
        self.lacp = mode == "802.3ad"
        kind = "type bond mode %s miimon %d" % (mode, miimon)
        if self.lacp:
            kind += " lacp_rate fast"
        must(
            "sysctl -qw net.ipv6.conf.all.disable_ipv6=1",
            "sysctl -qw net.ipv6.conf.default.disable_ipv6=1",
            "ip link add b0 %s" % kind,
            "ip link add h0 type bond mode %s miimon 100%s"
            % (mode, " lacp_rate fast" if self.lacp else ""),
        )
        self.members = ["m%d" % n for n in range(1, members + 1)]
        for m in self.members:
            must(
                "ip link add %s type veth peer name e%s" % (m, m[1:]),
                "ip link set %s master b0" % m,
                "ip link set e%s master h0" % m[1:],
                "ip link set e%s up" % m[1:],
            )
        must("ip link set b0 up", "ip link set h0 up")
        self.links = Links()

    def state(self):
        b = self.links.get("b0")
        return {
            "carrier": b["carrier"],
            "aggregator": b["aggregator"],
            "members": [self.links.get(m) for m in self.members],
        }

    def whole(self):
        s = self.state()
        return (
            s["carrier"]
            and (s["aggregator"] or not self.lacp)
            and all(m["mii"] == 0 for m in s["members"])
        )

    def settled(self, limit):
        """Whole, and 250 ms later still: the driver looks every 100 ms."""

        def steady():
            if not self.whole():
                return False
            nap(250)
            return self.whole()

        return until(steady, limit)

    def member(self, gap):
        """What the owner of a hold does: the members alone, down and up."""
        for m in self.members:
            self.links.set(m, False)
        nap(gap)
        for m in self.members:
            self.links.set(m, True)

    def held(self, gap):
        """The members are held, somebody sets the bond down and up, and gap ms
        later the hold ends. The driver saw the loss before."""
        for m in self.members:
            self.links.set(m, False)
        # not a time: the driver looks later when the host is busy
        if not until(lambda: all(self.links.get(m)["mii"] == 2 for m in self.members)):
            raise RuntimeError("the driver does not look: %s" % self.state())
        self.links.set("b0", False)
        self.links.set("b0", True)
        nap(gap)
        for m in self.members:
            self.links.set(m, True)

    def under(self, gap):
        """The hold comes and goes around the bond's down and up."""
        for m in self.members:
            self.links.set(m, False)
        self.links.set("b0", False)
        self.links.set("b0", True)
        nap(gap)
        for m in self.members:
            self.links.set(m, True)


def case_opened(ends="m", gap=60, upto=4000, step=50, driver=False):
    """LACP: the bond is set up, and late ms later its one member's link is gone
    for gap ms. When does it stay without a carrier? driver: the end of the gap
    waits until the bond has seen the loss."""
    b = Bond("802.3ad", 1, 100)
    res = {"stays": [], "tried": 0}
    b.settled(20)
    for late in range(0, upto, step):
        b.links.set("b0", False)
        nap(150)
        b.links.set("b0", True)
        nap(late)
        b.links.told()
        dev = ends + "1"
        b.links.set(dev, False)
        nap(gap)
        if driver:
            until(lambda: b.links.get("m1")["mii"] == 2, 3)
        b.links.set(dev, True)
        res["tried"] += 1
        if not b.settled(STAYS_S):
            res["stays"].append(late)
            res["told"] = [short(r) for r in b.links.told()]
            # what brings it back: nothing for 5 s more, then a loss that is seen
            res["later"] = res.get("later", 0) + b.settled(5)
            b.member(250)
            res["healed"] = res.get("healed", 0) + b.settled(10)
    return res


def case_stays(mode, members, miimon=100, how="member", gap=0, rounds=20):
    """How often the bond stays without a carrier or an aggregator, how often the
    driver did not see the loss, and the messages of one round of each kind."""
    b = Bond(mode, members, miimon)
    res = {"stays": 0, "unseen": 0, "carrier_all_the_time": 0, "told": {}}
    if not b.settled(20):
        raise RuntimeError("setup: %s" % b.state())
    for _ in range(rounds):
        b.links.told()
        before = [m["lost"] for m in b.state()["members"]]
        getattr(b, how)(gap)
        ok = b.settled(STAYS_S)
        told = b.links.told()
        after = b.state()
        seen = [m["lost"] - n for m, n in zip(after["members"], before)]
        kind = "back" if ok else "stays"
        if not all(seen):
            res["unseen"] += 1
            kind += "-unseen"
        if all(r["carrier"] for r in told if r["dev"] == "b0"):
            res["carrier_all_the_time"] += 1
        res["told"].setdefault(kind, [short(r) for r in told])
        if ok:
            continue
        res["stays"] += 1
        res["state"] = after
        # nothing comes later either
        nap(3000)
        res["later"] = [short(r) for r in b.links.told()]
        for m in b.members:
            b.links.set(m, False)
        nap(300)
        for m in b.members:
            b.links.set(m, True)
        res["healed"] = b.settled(10)
        if not res["healed"]:
            break
    return res


def short(r):
    """dev, then up or down, carrier or none, and what the driver says."""
    out = "%s %s %s" % (
        r["dev"],
        "up" if r["up"] else "down",
        "carrier" if r["carrier"] else "none",
    )
    if "mii" in r:
        return out + " mii=%s lost=%d" % (r["mii"], r["lost"])
    return out + " aggregator=%d" % r.get("aggregator", 0)


def case_down(mode, members, miimon):
    """What a bond shows while all of its members are down."""
    b = Bond(mode, members, miimon)
    if not b.settled(20):
        raise RuntimeError("setup: %s" % b.state())
    b.links.told()
    for m in b.members:
        b.links.set(m, False)
    nap(3000)
    s = b.state()
    return {
        "carrier": s["carrier"],
        "mii": [m["mii"] for m in s["members"]],
        "told": [short(r) for r in b.links.told()],
    }


CASES = {"stays": case_stays, "opened": case_opened, "down": case_down}

if __name__ == "__main__":
    sys.exit(run_case(CASES))
