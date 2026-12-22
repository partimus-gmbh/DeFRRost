#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A port that is taken down on one of two leaves, and what the
host attached to both does then. Daemon-free.

Run as root inside a fresh, empty network namespace:

    mhport.py CASE PARAMS

Arguments and output are those of mhkx.py, but a case returns an object
of named results and not a list of steps. Times are in milliseconds.

The topology (Pair): the host's bond h0 has the members e1 and e2. Their
far ends bm1 and bm2 are the leaves' ends of the two links. Leaf N has
the bridge brN with an access port (far end hN) and the port bN to the
host: a bond with the one member bmN, or bmN itself. Both leaves and the
host share the namespace, no frame passes between the leaves.

Every 10 ms the host sends one broadcast frame of each of 8 source
addresses, which its hash spreads over the links of a bundle, and each
leaf's access side sends one. A frame counts by the time it was sent. A
link of a veth pair has carrier at once: a port of a network card needs
the time of its link on top.
"""

import errno
import json
import os
import select
import socket
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))

# pylint: disable=C0413
from mhkx import (
    BCAST,
    PACKET_OUTGOING,
    Cap,
    must,
    run_case,
    sh,
    tagged,
    until,
)

FLOWS = 8
TICK_S = 0.01
# LACP may move a port again some seconds after its link came up
SETTLE_S = 6.0
HOST_MAC = "02:00:00:00:cc:%02x"
ETH_SLOW = 0x8809
ETH_ARP = 0x0806
SYS_ID = "02:00:00:00:00:aa"


def ms(seconds):
    return int(round(seconds * 1000))


def sysfs(dev, name):
    try:
        with open("/sys/class/net/%s/%s" % (dev, name)) as f:
            return f.read().strip()
    except OSError:
        return None


def carrier(dev):
    """1 or 0. A device set down has none."""
    return 1 if sysfs(dev, "carrier") == "1" else 0


def link(dev):
    return json.loads(sh("ip -d -j link show dev %s" % dev)[1])[0]


def etype(frame):
    return struct.unpack("!H", frame[12:14])[0]


class Port:
    """A raw socket on a device, for one type of frame or for all."""

    def __init__(self, dev, proto=3):
        self.s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(proto))
        self.s.bind((dev, proto))
        self.s.setblocking(False)

    def put(self, frame):
        """0, or the errno: a frame that a bond without a link or a
        filter drops is refused."""
        try:
            self.s.send(frame)
        except OSError as e:
            if e.errno not in (errno.ENOBUFS, errno.ENETDOWN):
                raise
            return e.errno
        return 0

    def take(self, sent=False):
        """What arrived since the last call, or what was sent."""
        got = []
        while True:
            try:
                b, a = self.s.recvfrom(65535)
            except BlockingIOError:
                return got
            except OSError as e:
                if e.errno != errno.ENETDOWN:
                    raise
                continue
            if (a[2] == PACKET_OUTGOING) == sent:
                got.append(b)


class Pair:
    def __init__(self, host, leaf="bond", rate="fast", one_id=False, held=()):
        """host: active-backup or 802.3ad. leaf: a bond, or the plain
        port. one_id: both leaves have one LACP system id. held: the
        leaves whose link is down before the host's end is up."""
        lacp = "bond mode 802.3ad miimon 100 lacp_rate %s" % rate
        must(
            "sysctl -qw net.ipv6.conf.all.disable_ipv6=1",
            "sysctl -qw net.ipv6.conf.default.disable_ipv6=1",
            "ip link set lo up",
            "ip link add h0 type %s"
            % (lacp if host == "802.3ad" else "bond mode %s miimon 100" % host),
        )
        for n in (1, 2):
            must(
                "ip link add bm%d type veth peer name e%d" % (n, n),
                "ip link add p%d type veth peer name h%d" % (n, n),
                "ip link add br%d type bridge" % n,
                "ip link set e%d master h0" % n,
            )
            if leaf == "bond":
                must("ip link add b%d type %s" % (n, lacp))
                if one_id:
                    must("ip link set b%d type bond ad_actor_system %s" % (n, SYS_ID))
                must("ip link set bm%d master b%d" % (n, n))
            else:
                must("ip link set bm%d name b%d" % (n, n))
            must(
                "ip link set b%d master br%d" % (n, n),
                "ip link set p%d master br%d" % (n, n),
            )
            for dev in ("p%d", "h%d", "br%d", "b%d"):
                must("ip link set %s up" % (dev % n))
            if n in held:
                must("ip link set %s%d down" % ("bm" if leaf == "bond" else "b", n))
            must("ip link set e%d up" % n)
        must("ip link set h0 up", "ip addr add 192.0.2.10/24 dev h0")
        self.member = "bm%d" if leaf == "bond" else "b%d"
        self.lacp = host == "802.3ad"
        self.hmac = sysfs("h0", "address")
        # what arrives at the host's ends, and what the host sends there
        self.rx = {n: Port("e%d" % n) for n in (1, 2)}
        self.tx = {n: Port("e%d" % n) for n in (1, 2)}
        self.lacpdus = {}
        self.arp_sent = {}
        self.cap = Cap(["h0", "h1", "h2"])
        self.out = {n: Port(n, 0) for n in ("h0", "h1", "h2")}
        self.n = 0
        self.ticks = []
        self.arp = []

    def hold(self, n, down=True):
        return "ip link set %s %s" % (self.member % n, "down" if down else "up")

    def tick(self):
        """One round of frames, and where they arrived."""
        k, self.n = self.n, self.n + 1
        t = {"at": time.monotonic(), "up": {}, "down": set()}
        for f in range(FLOWS):
            self.out["h0"].put(tagged(BCAST, HOST_MAC % f, "u%d.%d" % (k, f)))
        for n in (1, 2):
            self.out["h%d" % n].put(
                tagged(BCAST, "02:00:00:00:dd:%02x" % n, "d%d.%d" % (k, n))
            )
        self.cap.drain()
        for leaf in (1, 2):
            for r in self.cap.got["h%d" % leaf]:
                if r.get("tag", "").startswith("u%d." % k):
                    t["up"][int(r["tag"].split(".")[1])] = leaf
                elif "arp" in r and r["src"] == self.hmac:
                    self.arp.append((time.monotonic(), leaf))
        for r in self.cap.got["h0"]:
            if r.get("tag", "").startswith("d%d." % k):
                t["down"].add(int(r["tag"].split(".")[1]))
        for got in self.cap.got.values():
            got.clear()
        for n in (1, 2):
            self.lacpdus[n] += sum(etype(b) == ETH_SLOW for b in self.rx[n].take())
            self.arp_sent[n] += sum(
                etype(b) == ETH_ARP for b in self.tx[n].take(sent=True)
            )
        t["carrier"] = {d: carrier(d) for d in ("e1", "e2", "b1", "b2", "h0")}
        self.ticks.append(t)
        select.select([], [], [], max(0, t["at"] + TICK_S - time.monotonic()))

    def watch(self, *cmds, atleast=1.5, steady=1.0, limit=40.0, want=None):
        """Run the commands under traffic, go on until no frame of the
        host was lost for some time (or want() holds), and say what
        happened since the first command."""
        want = want or (lambda t: len(t["up"]) == FLOWS)
        self.ticks, self.arp = [], []
        self.lacpdus, self.arp_sent = {1: 0, 2: 0}, {1: 0, 2: 0}
        start = time.monotonic()
        must(*cmds)
        while True:
            self.tick()
            now = time.monotonic() - start
            bad = [t["at"] - start for t in self.ticks if not want(t)]
            if now >= atleast and now - (bad[-1] if bad else 0) >= steady:
                break
            if now > limit:
                break
        return self.report(start)

    def report(self, start):
        def since(rows, good):
            """How long until good() held for the rest of the time."""
            if not good(rows[-1]):
                return None
            bad = [i for i, t in enumerate(rows) if not good(t)]
            return ms(rows[bad[-1] + 1]["at"] - start) if bad else 0

        def lost(good):
            """The first and the last loss, and how many rounds had one."""
            bad = [t["at"] - start for t in rows if not good(t)]
            return [ms(bad[0]), ms(bad[-1]), len(bad)] if bad else []

        rows, last = self.ticks, self.ticks[-1]
        leaves = [last["up"].get(f) for f in range(FLOWS)]
        res = {
            "watched": ms(last["at"] - start),
            # the host's frames all arrive at a leaf again
            "host_ms": since(rows, lambda t: len(t["up"]) == FLOWS),
            # the frames of a leaf arrive at the host again
            "leaf_ms": since(rows, lambda t: bool(t["down"])),
            "host_lost": lost(lambda t: len(t["up"]) == FLOWS),
            "host_lost_all": lost(lambda t: bool(t["up"])),
            "leaf_lost": lost(lambda t: bool(t["down"])),
            "rounds": len(rows),
            "carrier_ms": {
                d: since(rows, lambda t, d=d: t["carrier"][d] == last["carrier"][d])
                for d in last["carrier"]
            },
            "carrier": last["carrier"],
            "host_flows": {n: leaves.count(n) for n in (1, 2)},
            "seen_from": sorted(last["down"]),
            "arp_ms": {
                n: ms(min(at for at, leaf in self.arp if leaf == n) - start)
                for n in {leaf for _, leaf in self.arp}
            },
            "arp_sent": dict(self.arp_sent),
        }
        if self.lacp:
            res["bundle"] = int(sysfs("h0", "bonding/ad_num_ports") or 0)
            res["lacpdus"] = dict(self.lacpdus)
        return res


# -- the host at a takeover ------------------------------------------------


def case_takeover(**kind):
    """Leaf 2's port is down from the start. It takes over when leaf 1's
    goes down, leaf 1's comes back beside it, leaf 2's goes down again, and
    leaf 2 takes over once more, now with a host that has heard it before."""
    p = Pair(held=(2,), **kind)
    res = {"start": p.watch(atleast=5.0)}
    res["takeover"] = p.watch(p.hold(1), p.hold(2, False), atleast=SETTLE_S)
    res["back"] = p.watch(p.hold(1, False), atleast=SETTLE_S)
    res["return"] = p.watch(p.hold(2), atleast=SETTLE_S)
    res["takeover_again"] = p.watch(p.hold(1), p.hold(2, False), atleast=SETTLE_S)
    return res


def case_held():
    """What keeps a member down and what brings it up behind one's back."""
    p = Pair("802.3ad", one_id=True)
    p.watch()
    res = {}

    def step(name, *cmds):
        must(*cmds)
        res[name] = {
            "up": "UP" in link("bm2")["flags"],
            "far_carrier": carrier("e2"),
        }

    step("bond_down", "ip link set b2 down")
    step("bond_up", "ip link set b2 up")
    step("held", p.hold(2))
    step("bond_flap", "ip link set b2 down", "ip link set b2 up")
    step("bridge_flap", "ip link set br2 down", "ip link set br2 up")
    step("released", "ip link set bm2 nomaster")
    step("enslaved", "ip link set bm2 master b2")
    return res


# -- the bridge's state of the port ------------------------------------------


def port_state(dev):
    return link(dev)["linkinfo"]["info_slave_data"]["state"]


def case_blocking(state, leaf="bond"):
    """The bridge's state of a port, set by hand, and the port's link."""
    p = Pair("802.3ad" if leaf == "bond" else "active-backup", leaf=leaf)
    p.watch()
    res = {}

    def step(name, *cmds, up=None):
        """The errors of the commands and the port's state behind them,
        once the port has carrier (or none)."""
        errs = [e for rc, _, e in map(sh, cmds) if rc]
        if up is not None:
            until(lambda: carrier("b2") == up and port_state("b2") != "disabled", 3)
        res[name] = {"state": port_state("b2"), "refused": errs}

    put = "bridge link set dev b2 state %s" % state
    step("set", put)
    step("link_down", p.hold(2), up=0)
    step("set_without_link", put)
    step("link_up", p.hold(2, False), up=1)
    step("set_again", put)
    step("far_down", "ip link set e2 down", up=0)
    step("far_up", "ip link set e2 up", up=1)
    step("set_third", put)
    step("port_down", "ip link set b2 down", up=0)
    step("port_up", "ip link set b2 up", up=1)
    must("ip link set br2 type bridge stp_state 1")
    step("set_under_stp", put)
    return res


# -- protodown ---------------------------------------------------------------

KINDS = {
    "veth": "ip link add %s type veth peer name far0",
    "dummy": "ip link add %s type dummy",
    "bridge": "ip link add %s type bridge",
    "bond": "ip link add %s type bond mode 802.3ad",
    "vlan": "ip link add link low0 name %s type vlan id 5",
    "macvlan": "ip link add link low0 name %s type macvlan mode bridge",
    "macvtap": "ip link add link low0 name %s type macvtap",
    "ipvlan": "ip link add link low1 name %s type ipvlan",
    "vxlan": "ip link add %s type vxlan id 7 local 192.0.2.1 dstport 4789",
    "vxlan-external": "ip link add %s type vxlan external dstport 4790",
    "gretap": "ip link add %s type gretap local 192.0.2.1 remote 192.0.2.2",
    "tap": "ip tuntap add dev %s mode tap",
    "ifb": "ip link add %s type ifb",
    "team": "ip link add %s type team",
}


def pd_state(dev):
    row = link(dev)
    return {
        "protodown": bool(row.get("proto_down")),
        "carrier": carrier(dev),
    }


def case_protodown():
    """Which kinds of device take protodown."""
    must(
        "ip link set lo up",
        "ip link add low0 type veth peer name lowfar",
        "ip link add low1 type dummy",
        "ip link set low0 up",
        "ip link set lowfar up",
        "ip link set low1 up",
    )
    res = {}
    for kind, cmd in KINDS.items():
        rc, _, err = sh(cmd % "dut")
        if rc:
            res[kind] = {"absent": err}
            continue
        must("ip link set dut up")
        if kind == "veth":
            must("ip link set far0 up")
        before = pd_state("dut")
        rc, _, err = sh("ip link set dut protodown on")
        r = {"rc": rc, "err": err, "before": before, "after": pd_state("dut")}
        rc, _, err = sh("ip link set dut protodown_reason 17 on")
        r["reason_rc"], r["reason_err"] = rc, err
        r["with_reason"] = pd_state("dut")
        rc, _, err = sh("ip link set dut protodown off protodown_reason 17 off")
        r["off_rc"], r["off_err"], r["off"] = rc, err, pd_state("dut")
        res[kind] = r
        must("ip link del dut")
    return res


def case_protodown_member():
    """A member of a bond that refuses protodown, and one that takes it: a
    macvlan, whose lower device is the link."""
    must(
        "ip link add v0 type veth peer name v1",
        "ip link add low type veth peer name far",
        "ip link add m0 link low type macvlan mode passthru",
        "ip link add b0 type bond mode active-backup miimon 100",
        "ip link set v0 master b0",
        "ip link set v1 up",
        "ip link set low up",
        "ip link set far up",
        "ip link set b0 up",
    )
    until(lambda: carrier("b0"))
    res = {}

    def step(name, *cmds, bond=None):
        errs = [e for rc, _, e in map(sh, cmds) if rc]
        if bond is not None:
            until(lambda: carrier("b0") == bond, 3)
        res[name] = {"refused": errs, "bond": carrier("b0")}
        for d in ("v0", "v1", "m0", "low", "far"):
            res[name][d] = pd_state(d)

    step("refused", "ip link set v0 protodown on")
    step(
        "swapped",
        "ip link set v0 nomaster",
        "ip link set m0 down",
        "ip link set m0 master b0",
        bond=1,
    )
    step("taken", "ip link set m0 protodown on", bond=0)
    step("down_up", "ip link set m0 down", "ip link set m0 up")
    # the carrier of the held macvlan after its lower device lost its own
    res["lower_flaps"] = {}
    for name, dev in (("lower", "low"), ("far_end", "far")):
        got = res["lower_flaps"][name] = []
        for _ in range(5):
            must("ip link set m0 protodown off")
            until(lambda: carrier("m0"))
            must("ip link set m0 protodown on", "ip link set %s down" % dev)
            until(lambda: not carrier("low"))
            must("ip link set %s up" % dev)
            until(lambda: carrier("low"))
            back = until(lambda: carrier("m0"), 1)
            got.append({"protodown": pd_state("m0")["protodown"], "carrier": back})
    step("off", "ip link set m0 protodown off", bond=1)
    step(
        "two_reasons",
        "ip link set m0 protodown on protodown_reason 17 on",
        "ip link set m0 protodown_reason 18 on",
        bond=0,
    )
    step("one_off", "ip link set m0 protodown off protodown_reason 17 off")
    step("both_off", "ip link set m0 protodown off protodown_reason 18 off", bond=1)
    return res


CASES = {
    "takeover": case_takeover,
    "held": case_held,
    "blocking": case_blocking,
    "protodown": case_protodown,
    "protodown-member": case_protodown_member,
}


if __name__ == "__main__":
    sys.exit(run_case(CASES))
