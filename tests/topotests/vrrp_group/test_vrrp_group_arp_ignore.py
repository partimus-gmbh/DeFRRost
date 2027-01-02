#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2027 Robin Christ for partimus GmbH
#
"""
arp_ignore of the interface of a group, and of a device that the operator made for it, is the
operator's. With a value that lets such a device answer ARP for the group's address with its
own MAC the host gets two answers, and FRR says which setting it is, in the log and in the
state. It writes the setting on the devices that it made alone.
"""

import os
import re
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.keepalived import vrrp_mac
from lib.topogen import get_topogen

from vrrp_group_common import LINKS, ROUTERS, device, macvlans, plain_ip, quiet, start

# numbers is a fixture
from vrrp_group_config import (  # pylint: disable=W0611
    configure,
    everywhere,
    is_not_all,
    master_is,
    node_of,
    numbers,
    state,
    target,
    until,
    watch,
)

pytestmark = [pytest.mark.vrrpd]

LINK = "plain"
VIP = plain_ip(LINKS[LINK].vip4)
MAC4, MAC6 = (vrrp_mac(LINKS[LINK].number, family) for family in (4, 6))
IPV4 = ("ipv4",)
# of all and of the interface, and which one is named. The kernel takes the higher one: 1 and
# 2 keep the interface from answering for other addresses, 3 does not
VALUES = [
    (0, 0, "own"),
    (0, 1, None),
    (0, 2, None),
    (1, 0, None),
    (2, 0, None),
    (0, 3, "own"),
    (3, 0, "all"),
    (3, 1, "all"),
    (4, 3, "both"),
]


def setup_module(mod):
    start(mod)


def teardown_module(mod):
    get_topogen().stop_topology()


@pytest.fixture(autouse=True)
def as_before():
    "Each case begins without a group and a macvlan, with arp_ignore 0."
    _reset()
    yield
    _reset()


def _reset():
    for name in ROUTERS:
        node = node_of(name)
        configure(node, [])
        for dev in macvlans(node):
            if dev.startswith("op"):
                node.cmd("ip link del %s" % dev)
        quiet(node, "all", 0)
        quiet(node, device(node, LINK), 0)
    for name in ROUTERS:
        until(lambda n=name: macvlans(node_of(n)) or None)


def value_of(node, dev):
    return int(node.cmd_raises("sysctl -n net.ipv4.conf.%s.arp_ignore" % dev))


def says(node, where, value):
    return "net.ipv4.conf.%s.arp_ignore is %d, set it to 1" % (where, value)


def detail(node):
    return state(node, LINK).get("ipv4", {}).get("state-detail", "")


def warnings(node):
    "The lines of zebra's log that name a value of arp_ignore."
    with open(os.path.join(node.gearlogdir, "zebra.log"), encoding="utf-8") as log:
        return [x for x in log if re.search(r"virtual router: .*arp_ignore is -?\d", x)]


def is_told(node, count):
    "zebra's log has so many of them, and no more."
    until(lambda: None if len(warnings(node)) == count else warnings(node), limit=5)


def answered_by():
    "The MACs that the host gets for the virtual address while it has traffic for it."
    host = node_of("h1")
    with watch((LINK,), [target(LINK, VIP, MAC4)]) as seen:
        host.cmd_raises("ping -c 25 -i 0.02 -I %s %s" % (device(host, LINK), VIP))
    return set(seen.macs(VIP))


def mac_of(node, dev):
    return node.cmd_raises("cat /sys/class/net/%s/address" % dev).strip()


@pytest.mark.parametrize("every,own,named", VALUES)
def test_values(every, own, named):
    before = {}
    for name in ROUTERS:
        node = node_of(name)
        quiet(node, "all", every)
        quiet(node, device(node, LINK), own)
        before[name] = len(warnings(node))
    everywhere((LINK,))
    master_is("r1", (LINK,))
    r1 = node_of("r1")
    dev = device(r1, LINK)
    others = {mac_of(r1, dev)} if named else set()
    # a value of all counts for the group's device for IPv6, too
    if named in ("all", "both"):
        others.add(MAC6)
    assert answered_by() == {MAC4} | others
    # the devices of the group are FRR's: they are set before they are open
    made = [value_of(r1, x) for x in macvlans(r1)]
    assert made == [0 if every else 1] * 2, made
    for name in ROUTERS:
        node = node_of(name)
        dev = device(node, LINK)
        assert (value_of(node, "all"), value_of(node, dev)) == (every, own)
        for _ in range(3):
            got = detail(node)
            if named == "both":
                knob = "net.ipv4.conf.%s.arp_ignore is %d"
                both = "%s and %s, set both to 1"
                assert both % (knob % ("all", every), knob % (dev, own)) in got, got
            elif named:
                where = {"all": "all", "own": dev}[named]
                assert says(node, where, max(every, own)) in got, got
                assert dev in got.split(":")[0], got
            else:
                assert not got
        # ten advertisements in a second and each look at the state: one line
        is_told(node, before[name] + (1 if named else 0))


def test_changes_while_it_runs():
    "The state has the line for as long as the value stands, the log has one for each change."
    r1 = node_of("r1")
    dev = device(r1, LINK)
    quiet(r1, dev)
    quiet(node_of("r2"), device(node_of("r2"), LINK))
    everywhere((LINK,))
    master_is("r1", (LINK,))
    begin = len(warnings(r1))
    assert not detail(r1)
    for n in (1, 2):
        quiet(r1, dev, 0)
        assert says(r1, dev, 0) in detail(r1)
        assert len(answered_by()) == 2
        is_told(r1, begin + n)
        quiet(r1, dev, 2)
        assert not detail(r1)
        assert answered_by() == {MAC4}
        is_told(r1, begin + n)
    assert value_of(r1, dev) == 2


def test_group_that_does_not_run():
    "The value counts once it does: the state has the reason, and the setting behind it."
    r1 = node_of("r1")
    dev = device(r1, LINK)
    everywhere((LINK,), r1={"admin_state": "disable"})
    until(is_not_all, node_of("r2"), (LINK,), "master", "serving")
    assert state(r1, LINK)["ipv4"]["state"] == "initialize"
    got = detail(r1)
    assert got.startswith("admin-state disable; %s answers" % dev), got
    assert got.endswith(says(r1, dev, 0)), got
    assert state(r1, LINK)["ipv6"]["state-detail"] == "admin-state disable"
    quiet(r1, dev)
    assert detail(r1) == "admin-state disable"


def _has_the_address(node):
    "The kernel says so: nobody asks FRR for its state."
    found = [d for d in macvlans(node).values() if d["mac"] == MAC4 and d["addresses"]]
    return None if found else "no address on %s" % node.name


def test_backup_becomes_the_master():
    "The kernel tells of no change of arp_ignore: it is read again before the node answers."
    r1, r2 = (node_of(name) for name in ROUTERS)
    dev = device(r2, LINK)
    quiet(r1, device(r1, LINK))
    quiet(r2, dev)
    everywhere((LINK,))
    master_is("r1", (LINK,))
    begin = len(warnings(r2))
    quiet(r2, dev, 0)
    r1.cmd_raises("ip link set %s down" % device(r1, LINK))
    try:
        until(_has_the_address, r2)
        is_told(r2, begin + 1)
    finally:
        r1.cmd_raises("ip link set %s up" % device(r1, LINK))


def test_group_without_ipv4():
    "Nobody asks by ARP: nothing is said, and nothing is set on the interface."
    begin = {name: len(warnings(node_of(name))) for name in ROUTERS}
    everywhere((LINK,), ipv4=False)
    master_is("r1", (LINK,), ("ipv6",))
    for name in ROUTERS:
        node = node_of(name)
        assert "state-detail" not in state(node, LINK)["ipv6"]
        assert value_of(node, device(node, LINK)) == 0
        is_told(node, begin[name])
    # and it is said when the addresses come
    everywhere((LINK,))
    master_is("r1", (LINK,))
    for name in ROUTERS:
        node = node_of(name)
        assert says(node, device(node, LINK), 0) in detail(node)
        is_told(node, begin[name] + 1)


@pytest.mark.parametrize("family,mac", [(4, MAC4), (6, MAC6)])
def test_device_of_the_operator(family, mac):
    "It is named as the interface is, and its value is left as well."
    r1 = node_of("r1")
    parent, dev = device(r1, LINK), "op%d" % family
    for name in ROUTERS:
        quiet(node_of(name), device(node_of(name), LINK))
    r1.cmd_raises(
        "ip link add link %s name %s address %s type macvlan mode bridge"
        % (parent, dev, mac)
    )
    r1.cmd_raises("ip link set %s addrgenmode none" % dev)
    r1.cmd_raises("ip link set %s up" % dev)
    everywhere((LINK,))
    master_is("r1", (LINK,))
    assert state(r1, LINK)["ipv%d" % family]["device"]["name"] == dev
    got = detail(r1)
    assert says(r1, dev, 0) in got and says(r1, parent, 0) not in got, got
    assert value_of(r1, dev) == 0
    assert answered_by() == {MAC4, mac}
    quiet(r1, dev)
    assert not detail(r1)
    assert answered_by() == {MAC4}
    quiet(r1, parent, 0)
    quiet(r1, dev, 0)
    got = detail(r1)
    assert says(r1, dev, 0) in got and says(r1, parent, 0) in got, got
    configure(r1, [])
    until(lambda: None if set(macvlans(r1)) == {dev} else macvlans(r1))
    assert (value_of(r1, dev), value_of(r1, parent)) == (0, 0)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s", os.path.abspath(__file__)]))
