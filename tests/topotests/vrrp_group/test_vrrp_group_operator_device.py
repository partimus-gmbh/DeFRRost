#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A macvlan with the virtual MAC that the operator made is the device of the group, and stays
when the group goes. One that cannot be used makes the group wait. FRR changes no setting
of either.
"""

import json
import os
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
    one_holder,
    state,
    target,
    until,
    waits,
    watch,
)

pytestmark = [pytest.mark.vrrpd]

KINDS = ("plain", "blue", "vlan200", "tag300", "bond0")
NAME = {"ipv4": "op4", "ipv6": "op6"}
FAMILY = {"ipv4": 4, "ipv6": 6}


def setup_module(mod):
    start(mod)


def teardown_module(mod):
    get_topogen().stop_topology()


@pytest.fixture(autouse=True)
def without_groups():
    "Each case begins with no group and no macvlan, and leaves none of the group's."
    yield
    for name in ROUTERS:
        node = node_of(name)
        configure(node, [])
        for dev in macvlans(node):
            if dev.startswith("op"):
                node.cmd("ip link del %s" % dev)
    for name in ROUTERS:
        until(lambda n=name: macvlans(node_of(n)) or None)


def make(node, link, family, mode="bridge", up=True, vrf=None, arp_ignore=1):
    "The operator's device for the family's MAC. Its ifindex."
    dev, mac = NAME[family], vrrp_mac(LINKS[link].number, FAMILY[family])
    node.cmd_raises(
        "ip link add link %s name %s address %s type macvlan mode %s"
        % (device(node, link), dev, mac, mode)
    )
    node.cmd_raises("ip link set %s addrgenmode none" % dev)
    quiet(node, dev, arp_ignore)
    vrf = vrf or LINKS[link].vrf
    if vrf:
        node.cmd_raises("ip link set %s master %s" % (dev, vrf))
    if up:
        node.cmd_raises("ip link set %s up" % dev)
    return look(node, dev)["ifindex"]


def look(node, dev):
    found = json.loads(node.cmd_raises("ip -j -d link show dev %s" % dev))[0]
    info = found.get("linkinfo", {}).get("info_data", {})
    return {
        "ifindex": found["ifindex"],
        "mac": found["address"],
        "mode": info.get("mode"),
        "vrf": found.get("master"),
        "admin": "UP" in found["flags"],
        "protodown": bool(found.get("proto_down")),
    }


def _device_is_not(node, link, family, name):
    got = state(node, link).get(family, {}).get("device", {}).get("name")
    return None if got == name else "%s %s: %s" % (node.name, family, got)


@pytest.mark.parametrize("link", KINDS)
def test_used_and_left(link):
    "Both routers have one for IPv4, FRR makes that for IPv6 alone."
    before = {name: make(node_of(name), link, "ipv4") for name in ROUTERS}
    spec = LINKS[link]
    everywhere((link,))
    master_is("r1", (link,))
    for name in ROUTERS:
        node = node_of(name)
        until(_device_is_not, node, link, "ipv4", "op4")
        devs = macvlans(node)
        assert len(devs) == 2, devs
        assert devs["op4"]["addresses"] == ([spec.vip4] if name == "r1" else []), devs
    mac = vrrp_mac(spec.number, 4)
    with watch((link,), [target(link, plain_ip(spec.vip4), mac)]) as seen:
        everywhere((link,), r1={"admin_state": "disable"})
        until(is_not_all, node_of("r2"), (link,), "master", "serving")
    one_holder(seen, "%s on the operator's device" % link)
    for name in ROUTERS:
        configure(node_of(name), [])
    for name in ROUTERS:
        node = node_of(name)
        until(_only_the_operators, node)
        after = look(node, "op4")
        assert after["ifindex"] == before[name], after
        assert after["admin"] and not after["protodown"], after
        assert (after["mode"], after["vrf"]) == ("bridge", spec.vrf), after


@pytest.mark.parametrize("link", ["plain", "vlan200"])
def test_other_family_is_quiet(link):
    "The operator's device is that of IPv6: it answers no ARP for the group's IPv4 address."
    for name in ROUTERS:
        make(node_of(name), link, "ipv6")
    everywhere((link,))
    master_is("r1", (link,))
    spec = LINKS[link]
    ask = target(link, plain_ip(spec.vip4), vrrp_mac(spec.number, 4))
    with watch((link,), [ask]) as seen:
        everywhere((link,), r1={"admin_state": "disable"})
        until(is_not_all, node_of("r2"), (link,), "master", "serving")
    one_holder(seen, "%s beside the operator's device for IPv6" % link)


@pytest.mark.parametrize("where,value", [("op6", "2"), ("all", "1")])
def test_operators_value_stays(where, value):
    """What the operator has set is enough, and is not changed: arp_ignore 2 on their device
    stays 2, and with a value for all interfaces the one of the device stays 0."""
    link, knob = "plain", "net.ipv4.conf.%s.arp_ignore"
    for name in ROUTERS:
        make(node_of(name), link, "ipv6", arp_ignore=0)
        node_of(name).cmd_raises("sysctl -w %s=%s" % (knob % where, value))
    everywhere((link,))
    master_is("r1", (link,))
    spec = LINKS[link]
    ask = target(link, plain_ip(spec.vip4), vrrp_mac(spec.number, 4))
    with watch((link,), [ask]) as seen:
        everywhere((link,), r1={"admin_state": "disable"})
        until(is_not_all, node_of("r2"), (link,), "master", "serving")
    for name in ROUTERS:
        configure(node_of(name), [])
    for name in ROUTERS:
        until(lambda n=name: None if set(macvlans(node_of(n))) == {"op6"} else n)
    found = [
        node_of(name).cmd_raises("sysctl -n %s" % (knob % "op6")).strip()
        for name in ROUTERS
    ]
    for name in ROUTERS:
        node_of(name).cmd_raises("sysctl -w %s=0" % (knob % "all"))
    assert found == ["2" if where == "op6" else "0"] * 2
    one_holder(seen, "the operator's device, arp_ignore %s of %s" % (value, where))


def _only_the_operators(node):
    "op4 is there without an address of the group, and no device of FRR's."
    devs = macvlans(node)
    if set(devs) != {"op4"} or devs["op4"]["addresses"]:
        return devs
    return "op4 is held" if look(node, "op4")["protodown"] else None


def unusable(link, family, text, repair, **how):
    """r1's device cannot be used: the family waits with text and r2 serves, the device
    is as it was. After repair r1 uses it."""
    r1, name = node_of("r1"), NAME[family]
    make(r1, link, family, **how)
    before = look(r1, name)
    everywhere((link,))
    until(waits, r1, link, text % name, (family,))
    until(is_not_all, node_of("r2"), (link,), "master", "serving", (family,))
    after = look(r1, name)
    assert dict(after, protodown=None) == dict(before, protodown=None)
    assert not [
        d for n, d in macvlans(r1).items() if n != name and d["mac"] == before["mac"]
    ]
    r1.cmd_raises("ip link set %s %s" % (name, repair))
    master_is("r1", (link,))
    until(_device_is_not, r1, link, family, name)


@pytest.mark.parametrize("family", NAME)
@pytest.mark.parametrize("link", ["plain", "vlan200"])
def test_down(link, family):
    unusable(link, family, "%s is administratively down", "up", up=False)


@pytest.mark.parametrize("family", NAME)
def test_in_another_vrf(family):
    text = "%%s is not in the VRF of %s" % device(node_of("r1"), "plain")
    unusable("plain", family, text, "nomaster", vrf="blue")


@pytest.mark.parametrize("family", NAME)
def test_not_in_the_vrf(family):
    "The interface is in a VRF and the device in none."
    r1 = node_of("r1")
    make(r1, "blue", family)
    r1.cmd_raises("ip link set %s nomaster" % NAME[family])
    everywhere(("blue",))
    text = "%s is not in the VRF of %s" % (NAME[family], device(r1, "blue"))
    until(waits, r1, "blue", text, (family,))
    r1.cmd_raises("ip link set %s master blue" % NAME[family])
    master_is("r1", ("blue",))


@pytest.mark.parametrize("family", NAME)
def test_private(family):
    text = "%s is a macvlan in mode private or source"
    unusable("tag300", family, text, "type macvlan mode bridge", mode="private")


def test_source():
    "Nobody can change this mode: the operator makes another device, or FRR does."
    r1 = node_of("r1")
    make(r1, "tag300", "ipv4", mode="source")
    everywhere(("tag300",))
    text = "op4 is a macvlan in mode private or source"
    until(waits, r1, "tag300", text, ("ipv4",))
    r1.cmd_raises("ip link del op4")
    master_is("r1", ("tag300",))


def test_set_down_in_use():
    "The operator sets the master's device down: r2 serves until it is up again."
    r1 = node_of("r1")
    make(r1, "bond0", "ipv4")
    everywhere(("bond0",))
    master_is("r1", ("bond0",))
    spec = LINKS["bond0"]
    ask = target("bond0", plain_ip(spec.vip4), vrrp_mac(spec.number, 4))
    with watch(("bond0",), [ask]) as seen:
        r1.cmd_raises("ip link set op4 down")
        until(waits, r1, "bond0", "op4 is administratively down", ("ipv4",))
        until(is_not_all, node_of("r2"), ("bond0",), "master", "serving", ("ipv4",))
        assert not look(r1, "op4")["admin"]
        r1.cmd_raises("ip link set op4 up")
        master_is("r1", ("bond0",))
    one_holder(seen, "the operator's device down and up")


def test_goes_in_use():
    "The operator deletes the master's device: FRR makes one. His next one waits beside it."
    r1, mac = node_of("r1"), vrrp_mac(LINKS["bond0"].number, 4)
    make(r1, "bond0", "ipv4")
    everywhere(("bond0",))
    master_is("r1", ("bond0",))
    ask = target("bond0", plain_ip(LINKS["bond0"].vip4), mac)
    with watch(("bond0",), [ask]) as seen:
        r1.cmd_raises("ip link del op4")
        until(_made_for, r1, mac)
        master_is("r1", ("bond0",))
        made = [n for n, d in macvlans(r1).items() if d["mac"] == mac]
        make(r1, "bond0", "ipv4", up=False)
        # the kernel lets one of two with one MAC be up
        r1.cmd("ip link set op4 up")
        assert not look(r1, "op4")["admin"]
        until(_device_is_not, r1, "bond0", "ipv4", made[0])
        master_is("r1", ("bond0",))
    one_holder(seen, "the operator's device deleted")


def _made_for(node, mac):
    devs = [n for n, d in macvlans(node).items() if d["mac"] == mac]
    return None if len(devs) == 1 and devs != ["op4"] else devs


if __name__ == "__main__":
    sys.exit(pytest.main(["-s", os.path.abspath(__file__)]))
