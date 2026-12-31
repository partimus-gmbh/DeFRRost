#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The interface below a group of /vrrp changes: it goes and comes back, it gets another name,
another VRF, another address or none, it is set down and up. A VLAN interface, a bond, an
SVI and a plain interface. The other router serves meanwhile, no address has two holders
at any time, and the group that waits says for what.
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

from vrrp_group_common import (
    LINKS,
    OWN,
    ROUTERS,
    device,
    macvlans,
    plain_ip,
    start,
    _addresses,
    bond_link,
    tagged_link,
)

# numbers is a fixture
from vrrp_group_config import (  # pylint: disable=W0611
    FAST,
    HANDOVER,
    configure,
    everywhere,
    group,
    is_not_all,
    master_is,
    node_of,
    numbers,
    one_holder,
    states,
    target,
    until,
    waits,
    watch,
)

pytestmark = [pytest.mark.vrrpd]

KINDS = ("plain", "vlan200", "tag300", "bond0")


def setup_module(mod):
    start(mod)


def teardown_module(mod):
    get_topogen().stop_topology()


@pytest.fixture(autouse=True)
def r1_serves():
    "Each case begins with r1 as the master on each link."
    everywhere(KINDS)
    master_is("r1", KINDS)


def targets(link):
    spec = LINKS[link]
    return [
        target(link, plain_ip(spec.vip4), vrrp_mac(spec.number, 4)),
        target(link, plain_ip(spec.vip6), vrrp_mac(spec.number, 6)),
    ]


def own6(node, link):
    "The IPv6 address of the interface: the kernel drops it with the VRF and with down."
    address = "%s%d/64" % (LINKS[link].own6, OWN[node.name])
    dev = device(node, link)
    node.cmd_raises("ip -6 addr replace %s dev %s nodad" % (address, dev))


def on_interface(node, dev):
    "The names of the macvlans on dev."
    return [name for name, d in macvlans(node).items() if d["parent"] == dev]


@pytest.mark.parametrize("link", ["tag300", "bond0"])
def test_goes_and_comes(link):
    r1, dev = node_of("r1"), device(node_of("r1"), link)
    with watch((link,), targets(link)) as seen:
        r1.cmd_raises("ip link del %s" % dev)
        until(waits, r1, link, "there is no interface %s" % dev)
        until(is_not_all, node_of("r2"), (link,), "master", "serving")
        {"tag300": tagged_link, "bond0": bond_link}[link](r1)
        if link == "bond0":
            r1.cmd_raises("ip link set r1-eth5 up")
        _addresses(r1, link)
        master_is("r1", (link,))
    one_holder(seen, "%s goes and comes" % link)


@pytest.mark.parametrize("link", KINDS)
def test_renamed(link):
    "The group is that of the name: it waits for it, and leaves nothing on the interface."
    r1, dev = node_of("r1"), device(node_of("r1"), link)
    with watch((link,), targets(link)) as seen:
        r1.cmd_raises("ip link set dev %s name other0" % dev)
        until(waits, r1, link, "there is no interface %s" % dev)
        until(is_not_all, node_of("r2"), (link,), "master", "serving")
        until(lambda: on_interface(r1, "other0") or None)
        r1.cmd_raises("ip link set dev other0 name %s" % dev)
        master_is("r1", (link,))
    one_holder(seen, "%s renamed" % link)


def test_renamed_to_the_name_of_a_group():
    "Two groups with one number, for two names: the interface has the one of its name."
    link = "tag300"
    r1 = node_of("r1")
    other = dict(group(r1, link), interface="other0")
    configure(r1, [group(r1, x) for x in KINDS] + [other])
    key = ("other0", LINKS[link].number)

    def role(want):
        got = states(r1)[key]
        found = [got[family].get("state") for family in ("ipv4", "ipv6")]
        return None if found == [want, want] else got

    until(role, "initialize")
    with watch((link,), targets(link)) as seen:
        r1.cmd_raises("ip link set dev tag300 name other0")
        until(role, "master")
        until(waits, r1, link, "there is no interface tag300")
        assert len(on_interface(r1, "other0")) == 2
        r1.cmd_raises("ip link set dev other0 name tag300")
        master_is("r1", (link,))
        until(role, "initialize")
    one_holder(seen, "renamed to another group's name")


def _devices_not_in(node, link, vrf):
    found = [d for d in macvlans(node).values() if d["parent"] == device(node, link)]
    return None if [d["vrf"] for d in found] == [vrf, vrf] else found


@pytest.mark.parametrize("link", KINDS)
def test_vrf(link):
    r1, dev = node_of("r1"), device(node_of("r1"), link)
    with watch((link,), targets(link)) as seen:
        for vrf, to in (("blue", "master blue"), (None, "nomaster")):
            r1.cmd_raises("ip link set %s %s" % (dev, to))
            own6(r1, link)
            until(_devices_not_in, r1, link, vrf)
            master_is("r1", (link,))
    one_holder(seen, "%s to a VRF and back" % link)


@pytest.mark.parametrize("link", KINDS)
def test_down_and_up(link):
    r1, dev = node_of("r1"), device(node_of("r1"), link)
    with watch((link,), targets(link)) as seen:
        r1.cmd_raises("ip link set %s down" % dev)
        until(waits, r1, link, "%s is administratively down" % dev)
        until(is_not_all, node_of("r2"), (link,), "master", "serving")
        r1.cmd_raises("ip link set %s up" % dev)
        own6(r1, link)
        master_is("r1", (link,))
    one_holder(seen, "%s down and up" % link)


def test_carrier():
    """The cable of the bond's member: the interface stays up, r2 serves, and r1 comes back.
    A member that leaves its bond answers for itself for a moment, so it is set down here.
    """
    link, r1 = "bond0", node_of("r1")
    with watch((link,), targets(link)) as seen:
        r1.cmd_raises("ip link set r1-eth5 down")
        until(is_not_all, node_of("r2"), (link,), "master", "serving")
        r1.cmd_raises("ip link set r1-eth5 up")
        master_is("r1", (link,))
    # r1 has not heard that it is no master any more: r2 goes with its next advertisement
    one_holder(seen, "a bond without a carrier", HANDOVER + 10 * FAST)


def _lengths_are_not(node, link, four, six):
    number = LINKS[link].number
    found = {
        d["mac"]: d["addresses"]
        for d in macvlans(node).values()
        if d["parent"] == device(node, link)
    }
    have = found.get(vrrp_mac(number, 4), []) + found.get(vrrp_mac(number, 6), [])
    want = {"%s/%d" % (plain_ip(LINKS[link].vip4), four)}
    want.add("%s/%d" % (plain_ip(LINKS[link].vip6), six))
    return None if want <= set(have) else "%s, expected %s" % (found, want)


@pytest.mark.parametrize("link", KINDS)
def test_mask_of_the_interface_changes(link):
    "The virtual address has the length of the subnet that the interface has now."
    r1, dev, spec = node_of("r1"), device(node_of("r1"), link), LINKS[link]
    four, six = spec.own4 + "2", spec.own6 + "2"
    for old4, new4, old6, new6 in ((24, 25, 64, 80), (25, 24, 80, 64)):
        r1.cmd_raises("ip addr add %s/%d dev %s" % (four, new4, dev))
        r1.cmd_raises("ip addr del %s/%d dev %s" % (four, old4, dev))
        r1.cmd_raises("ip -6 addr del %s/%d dev %s" % (six, old6, dev))
        r1.cmd_raises("ip -6 addr add %s/%d dev %s nodad" % (six, new6, dev))
        until(_lengths_are_not, r1, link, new4, new6)
        master_is("r1", (link,))


@pytest.mark.parametrize("link", KINDS)
def test_interface_has_the_address(link):
    "A backup would answer for it: the family waits, the other one goes on."
    r1, dev, spec = node_of("r1"), device(node_of("r1"), link), LINKS[link]
    for vip, family, other in (
        (spec.vip4, "ipv4", "ipv6"),
        (spec.vip6, "ipv6", "ipv4"),
    ):
        nodad = " nodad" if family == "ipv6" else ""
        r1.cmd_raises("ip addr add %s dev %s%s" % (vip, dev, nodad))
        text = "%s itself has address %s" % (dev, plain_ip(vip))
        until(waits, r1, link, text, (family,))
        until(is_not_all, node_of("r2"), (link,), "master", "serving", (family,))
        assert is_not_all(r1, (link,), "master", "serving", (other,)) is None
        r1.cmd_raises("ip addr del %s dev %s" % (vip, dev))
        master_is("r1", (link,))


@pytest.mark.parametrize("link", KINDS)
def test_interface_without_an_address(link):
    "Nothing to send from: the family waits until there is an address."
    r1, dev, spec = node_of("r1"), device(node_of("r1"), link), LINKS[link]
    local = _link_local(r1, dev)
    for address, family, text in (
        (spec.own4 + "2/24", "ipv4", "%s has no IPv4 address" % dev),
        (local + "/64", "ipv6", "%s has no IPv6 link-local" % dev),
    ):
        r1.cmd_raises("ip addr del %s dev %s" % (address, dev))
        until(waits, r1, link, text, (family,))
        until(is_not_all, node_of("r2"), (link,), "master", "serving", (family,))
        nodad = " nodad" if family == "ipv6" else ""
        r1.cmd_raises("ip addr add %s dev %s%s" % (address, dev, nodad))
        master_is("r1", (link,))


def _link_local(node, dev):
    out = json.loads(node.cmd_raises("ip -j -6 addr show dev %s scope link" % dev))
    return next(a["local"] for e in out for a in e.get("addr_info", []) if "local" in a)


def test_missing_interfaces():
    "One number on two interfaces that are not there: two routers, each waits for its own."
    r1 = node_of("r1")
    base = group(r1, "tag300")
    configure(r1, [dict(base, interface=name) for name in ("gone0", "gone1")])
    for name in ("gone0", "gone1"):
        text = "there is no interface %s" % name
        until(lambda n=name, t=text: _missing(r1, n, t))
    out = r1.vtysh_cmd("show vrrp json", isjson=True)
    names = sorted(e["group"]["interface"] for e in out if e.get("group"))
    assert names == ["gone0", "gone1"], out


def _missing(node, name, text):
    got = states(node).get((name, LINKS["tag300"].number), {})
    for family in ("ipv4", "ipv6"):
        if text not in got.get(family, {}).get("state-detail", ""):
            return got
    return None


def test_macvlan():
    "The kernel puts a macvlan on a macvlan's own interface: a group on one waits."
    r1 = node_of("r1")
    configure(r1, [])
    until(lambda: macvlans(r1) or None)
    r1.cmd_raises("ip link add link r1-eth0 name mv0 type macvlan mode bridge")
    r1.cmd_raises("ip link set mv0 up")
    r1.cmd_raises("ip addr add 10.0.99.2/24 dev mv0")
    try:
        configure(r1, [dict(group(r1, "tag300"), interface="mv0")])
        text = "mv0 is a macvlan, the kernel puts no other one on it"
        until(lambda: _missing(r1, "mv0", text))
        assert set(macvlans(r1)) == {"mv0"}
    finally:
        r1.cmd_raises("ip link del mv0")


def test_nothing_is_left():
    for name in ROUTERS:
        configure(node_of(name), [])
    for name in ROUTERS:
        until(lambda n=name: macvlans(node_of(n)) or None)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s", os.path.abspath(__file__)]))
