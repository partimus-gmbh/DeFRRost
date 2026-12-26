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

An address of a MAC that the old leaf announces as static does not move, and a
gateway's address belongs to the leaves. Who claims an address and does not
answer for it does not keep it. The host an address belongs to gets all that is
sent to it, whether it speaks or not.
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
        shell_all(
            self.node,
            [
                "ip addr flush dev %s" % dev,
                "ip addr add %s/24 dev %s" % (ips[0], dev),
                "ip addr add %s/64 dev %s nodad" % (ips[1], dev),
            ],
        )
        self.claim(dev, mac, ips)

    def claim(self, dev, mac, ips, how=""):
        "Something at dev says once that it has these addresses. It has not."
        gw4, gw6 = gateways(BD)
        rows = json.dumps([[dev, mac, ips[0], gw4, ips[1], gw6]])
        self.node.cmd_raises(
            "python3 %s '%s' %s" % (os.path.join(CWD, "announce.py"), rows, how)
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


@pytest.mark.parametrize("state", ["probe", "delay", "stale"])
@pytest.mark.parametrize("old, new", [("a3", "bonded"), ("bonded", "a3")])
def test_kernel_asks_for_the_old_host(fabric, guests, old, new, state):  # noqa: F811
    """The kernel of the old leaf still has a question to the host that is gone when
    the route of the new one comes, and tells of it. That is no word of the host, and
    nobody announces it again. The message comes within milliseconds of the route by
    itself, so the row is written by hand here: the kernel tells the same of it."""
    ips, first, second = guests.next()
    guests.come("gA", old, first, ips)
    settled(fabric, old, first, ips)
    guests.go("gA")
    guests.come("gB", new, second, ips)
    want = bound(new, second, ips)
    topotest.expect_within(
        lambda: bindings(fabric, ips), want, SOON, "every leaf has the new MAC"
    )
    before = numbers(fabric, new, ips)
    away = leaves_of(old)
    for name in away:
        shell_all(
            fabric.leaves[name],
            [
                "ip neigh replace %s lladdr %s dev vlan%d nud %s"
                % (ip, first, VID[BD], state)
                for ip in ips
            ],
        )

    def step():
        have = bindings(fabric, ips)
        lost = {
            at: have[at] for at in have if at[0] not in away and have[at] != want[at]
        }
        assert not lost, "the host that is gone is announced: %s" % lost
        return have

    # as long as three questions of a second each and the first one's delay take
    for _ in range(10):
        step()
        topotest.sleep(0.5, "the kernel asks")
    topotest.expect_within(step, want, SOON, "the old leaf has the new MAC")
    assert numbers(fabric, new, ips) == before, "the host has moved"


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


def test_gateway_address_stays(fabric, guests):  # noqa: F811
    "A host claims the addresses of the anycast gateway."
    ips, mac, _ = guests.next()
    guests.come("gA", "a3", mac, ips)
    settled(fabric, "a3", mac, ips)
    before = bindings(fabric, gateways(BD))
    guests.claim("gA", mac, gateways(BD))
    for _ in range(SOON):
        assert bindings(fabric, gateways(BD)) == before, "the gateway's address moved"
        topotest.sleep(1, "a host has claimed the gateway's addresses")


def test_claim_that_nobody_answers_for(fabric, guests):  # noqa: F811
    """A device behind another leaf says that it has the address and does not
    answer. The host itself says nothing more and keeps its address. While leaf3
    asks, the device says that it is no router, which leaf3 took it for: the
    kernel tells of that, and it is no answer."""
    ips, first, second = guests.next()
    other, _, _ = guests.next()
    guests.come("gA", "a1", first, ips)
    settled(fabric, "a1", first, ips)
    guests.come("gB", "a3", second, other)
    guests.claim("gB", second, ips)
    want = bound("a1", first, ips)

    def step():
        have = bindings(fabric, ips)
        lost = {
            at: have[at] for at in have if at[0] != "leaf3" and have[at] != want[at]
        }
        assert not lost, "leaf3 has told of a host that did not answer: %s" % lost
        return have

    # three questions of a second each
    for _ in range(4):
        step()
        topotest.sleep(0.5, "leaf3 asks for the address")
        guests.claim("gB", second, ips, "advertise")
        topotest.sleep(0.5, "the device says that it is no router")
    topotest.expect_within(
        step, want, SOON, "leaf3 has the MAC of the host that answers"
    )


def test_word_heard_over_the_overlay(fabric, guests):  # noqa: F811
    """The leaves flood ARP and neighbor solicitations to each other. leaf2 had
    neither host: it hears the new one from leaf3 and does not take it for its
    own."""
    ips, first, second = guests.next()
    guests.come("gA", "a1", first, ips)
    settled(fabric, "a1", first, ips)
    guests.go("gA")
    ports = {
        name: [
            link["ifname"]
            for link in json.loads(
                fabric.leaves[name].cmd_raises("ip -j link show type vxlan")
            )
        ]
        for name in LEAVES
    }

    def suppress(state):
        for name in LEAVES:
            shell_all(
                fabric.leaves[name],
                [
                    "bridge link set dev %s neigh_suppress %s" % (port, state)
                    for port in ports[name]
                ],
            )

    suppress("off")
    try:
        guests.come("gB", "a3", second, ips)
        want = bound("a3", second, ips)

        def step():
            have = bindings(fabric, ips)
            wrong = [
                at
                for at, (whose, mac, _) in have.items()
                if at[0] == "leaf2" and (whose, mac) == ("local", second)
            ]
            assert not wrong, "taken for a host of its own: %s" % wrong
            return have

        topotest.expect_within(step, want, SOON, "every leaf has the new MAC")
        for _ in range(3):
            assert step() == want
            topotest.sleep(1, "the binding stays")
    finally:
        suppress("on")


def test_silent_host_gets_all(fabric, guests):  # noqa: F811
    """leaf2 sends to a host behind leaf3 for a minute, by its neighbor row. The
    replies of the host end at leaf3, that has the gateway's address too."""
    ips, mac, _ = guests.next()
    count, node = 240, fabric.gears["hosts"]
    guests.come("gA", "a3", mac, ips)
    settled(fabric, "a3", mac, ips)

    def got():
        v4 = node.cmd_raises("cat /proc/net/snmp").split("\nIcmp: ")
        names, values = v4[1].split(), v4[2].split("\n")[0].split()
        v6 = node.cmd_raises("cat /proc/net/snmp6")
        return (
            int(values[names.index("InEchos")]),
            int(re.search(r"Icmp6InEchos\s+(\d+)", v6).group(1)),
        )

    before = got()
    ping = "ping -q -n -I vlan%d -i 0.25 -c %d -W 1 %s"
    fabric.leaves["leaf2"].cmd(
        "%s & %s & wait" % tuple(ping % (VID[BD], count, ip) for ip in ips)
    )
    after = got()
    lost = [count - (b - a) for a, b in zip(before, after)]
    assert max(lost) <= 0, "messages lost, IPv4 and IPv6: %s" % lost
    assert bindings(fabric, ips) == bound("a3", mac, ips)
