# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
An address that comes up with a new MAC behind another leaf.

The leaf where the new host speaks still has the old MAC of the address from
the route of the old leaf. The host's first ARP and neighbor solicitation there
move the address: that leaf announces it with the new MAC and a number above
the old one's, and every leaf's kernel has the new MAC. Nothing else ends the
old binding here: no entry of the fabric ages out while the suite runs.

An address of a MAC that the old leaf announces as static does not move.
"""

import json
import os
import re

import pytest
from lib import topotest

from .fabric import CWD, LEAVES, ON_SEGMENT, PORT, VID, gateways, shell_all, vni_of
from .test_bgp_evpn_random_events import fabric  # noqa: F401

pytestmark = [pytest.mark.bgpd, pytest.mark.staticd]

BD = 1
# seconds from the new host's word until every leaf has the new MAC
SOON = 10


class Guests:
    "Hosts beside those of the fabric, each address with two MACs."

    def __init__(self, fab):
        self.fab, self.node, self.count = fab, fab.gears["hosts"], 0
        self.devs = []

    def next(self):
        self.count += 1
        n = self.count
        return (
            ("10.1.%d.%d" % (BD, 200 + n), "2001:db8:%d::%x" % (BD, 0x900 + n)),
            "02:00:00:00:a0:%02x" % n,
            "02:00:00:00:b0:%02x" % n,
        )

    def come(self, dev, place, mac, ips):
        "A host comes at place and says so once."
        shell_all(
            self.node,
            [
                "ip link add link %sv%d name %s type macvlan mode bridge"
                % (place, VID[BD], dev),
                "ip link set %s address %s addrgenmode none" % (dev, mac),
                "ip link set %s up" % dev,
            ],
        )
        self.devs.append(dev)
        self.have(dev, mac, ips)

    def have(self, dev, mac, ips):
        "It has these addresses and no other, and says so once."
        gw4, gw6 = gateways(BD)
        shell_all(
            self.node,
            [
                "ip addr flush dev %s" % dev,
                "ip addr add %s/24 dev %s" % (ips[0], dev),
                "ip addr add %s/64 dev %s nodad" % (ips[1], dev),
            ],
        )
        rows = json.dumps([[dev, mac, ips[0], gw4, ips[1], gw6]])
        self.node.cmd_raises(
            "python3 %s '%s'" % (os.path.join(CWD, "announce.py"), rows)
        )

    def go(self, dev):
        shell_all(self.node, ["ip link del %s" % dev])
        self.devs.remove(dev)

    def all_go(self):
        for dev in list(self.devs):
            self.go(dev)


@pytest.fixture(scope="module")
def guests(fabric):  # noqa: F811
    return Guests(fabric)


@pytest.fixture(autouse=True)
def nobody_stays(guests):
    yield
    guests.all_go()


def leaves_of(place):
    return ON_SEGMENT if place == "bonded" else ("leaf" + place[1],)


def bindings(fab, ips):
    """leaf -> address -> the MAC and whether the host is here, from zebra, and
    the MAC that the kernel has."""
    out = {}
    for name in LEAVES:
        leaf = fab.leaves[name]
        rows = json.loads(
            leaf.vtysh_cmd("show evpn arp-cache vni %d json" % vni_of(BD))
        )
        for ip in ips:
            row = rows.get(ip) or {}
            text = leaf.cmd("ip neigh show %s dev vlan%d" % (ip, VID[BD]))
            mac = re.search(r"lladdr (\S+)", text)
            out[name, ip] = (row.get("type"), row.get("mac"), mac and mac.group(1))
    return out


def bound(place, mac, ips):
    return {
        (name, ip): ("local" if name in leaves_of(place) else "remote", mac, mac)
        for name in LEAVES
        for ip in ips
    }


def numbers(fab, place, ips):
    out = []
    for name in leaves_of(place):
        rows = json.loads(
            fab.leaves[name].vtysh_cmd("show evpn arp-cache vni %d json" % vni_of(BD))
        )
        out += [rows[ip]["localSequence"] for ip in ips]
    return out


def settled(fab, place, mac, ips):
    # a leaf of a segment announces a host that has answered it
    for name in leaves_of(place):
        for ip in ips:
            fab.leaves[name].cmd("ip vrf exec blue ping -c 1 -W 2 %s" % ip)
    topotest.run_and_expect(
        lambda: bindings(fab, ips), bound(place, mac, ips), count=60, wait=0.5
    )[0] or pytest.fail(
        "the address is not known with its first MAC: %s" % bindings(fab, ips)
    )


@pytest.mark.parametrize("end", ["gone", "has another address"])
@pytest.mark.parametrize(
    "old, new", [("a1", "a3"), ("a3", "a1"), ("a3", "bonded"), ("bonded", "a3")]
)
def test_new_mac_elsewhere(fabric, guests, old, new, end):  # noqa: F811
    ips, first, second = guests.next()
    guests.come("gA", old, first, ips)
    settled(fabric, old, first, ips)
    if end == "gone":
        guests.go("gA")
    else:
        other, _, _ = guests.next()
        guests.have("gA", first, other)

    guests.come("gB", new, second, ips)
    topotest.expect_within(
        lambda: bindings(fabric, ips),
        bound(new, second, ips),
        SOON,
        "every leaf has the new MAC of the address",
    )
    assert min(numbers(fabric, new, ips)) >= 1, "the number did not rise"


def test_static_mac_keeps_address(fabric, guests):  # noqa: F811
    ips, first, second = guests.next()
    port = "%s vlan %d" % (PORT % "leaf1", VID[BD])
    fabric.leaves["leaf1"].cmd_raises(
        "bridge fdb replace %s dev %s master static sticky" % (first, port)
    )
    try:
        guests.come("gA", "a1", first, ips)
        settled(fabric, "a1", first, ips)
        guests.come("gB", "a3", second, ips)
        kept = bound("a1", first, ips)
        for _ in range(SOON):
            assert bindings(fabric, ips) == kept, "a static address moved"
            topotest.sleep(1, "the second host has spoken")
    finally:
        fabric.leaves["leaf1"].cmd_raises(
            "bridge fdb del %s dev %s master" % (first, port)
        )
