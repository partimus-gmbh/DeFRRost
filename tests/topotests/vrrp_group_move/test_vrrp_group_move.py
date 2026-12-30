#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Virtual routers move in one commit: from a gateway set of a bridge domain to a group of
/vrrp on its SVI and back, an address or a number alone, and two groups swap their numbers.
Where both name the same the set has it, and the group starts by itself when the set goes.
A host asks for the addresses all the time: no question has two answers.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(os.path.join(CWD, "../vrrp_group"))

# pylint: disable=C0413
from lib.keepalived import vrrp_mac
from lib.mgmt_edit import edits_ok
from lib.topogen import get_topogen

from gateway_watch import SenderWatch
from vrrp_group_common import OWN, ROUTERS, macvlans, start

# numbers is a fixture
from vrrp_group_config import (  # pylint: disable=W0611
    HANDOVER,
    PRIORITY,
    ROOT,
    configure,
    group,
    measured,
    node_of,
    numbers,
    state,
    states,
    target,
    tree,
    until,
    watch,
)

pytestmark = [pytest.mark.vrrpd]

SVI, VNI = "vlan200", 200
SERVICES, MODULE = "/frr-services:services", "frr-services:services"
# the addresses that move, in the subnet of the SVI
A4, B4, C4 = "10.0.200.1", "10.0.200.51", "10.0.200.52"
A6, B6 = "2001:db8:200::1", "2001:db8:200::51"
LL = "fe80::10"
NUMBER, OTHER = 10, 20
# what the operator made for the set, for both numbers
DEVICES = {(n, fam): "gw%dv%d" % (n, fam) for n in (NUMBER, OTHER) for fam in (4, 6)}


def network(node):
    "The SVI in the VRF of the tenant, its VNI, and the macvlans of a gateway set."
    number = OWN[node.name] - 1
    for command in (
        "ip addr add 10.10.10.%d/32 dev lo" % number,
        "ip link add t10 type vrf table 20",
        "ip link set t10 up",
        "ip link set %s master t10" % SVI,
        "ip -6 addr replace 2001:db8:200::%d/64 dev %s nodad" % (OWN[node.name], SVI),
        "ip link add vxlan0 type vxlan dstport 4789 local 10.10.10.%d nolearning external"
        % number,
        "ip link set vxlan0 master br0 addrgenmode none",
        "bridge link set dev vxlan0 vlan_tunnel on learning off",
        "bridge vlan add vid %d dev vxlan0" % VNI,
        "bridge vlan add vid %d dev vxlan0 tunnel_info id %d" % (VNI, VNI),
        "ip link set vxlan0 up",
    ):
        node.cmd_raises(command)
    quiet(node, SVI)
    for vrid, fam in DEVICES:
        operator_device(node, vrid, fam)


def quiet(node, dev):
    "The device answers ARP for its own addresses alone, not for those of the others."
    node.cmd_raises("sysctl -w net.ipv4.conf.%s.arp_ignore=1" % dev)


def operator_device(node, vrid, fam):
    dev = DEVICES[vrid, fam]
    node.cmd_raises(
        "ip link add link %s name %s address %s type macvlan mode bridge"
        % (SVI, dev, vrrp_mac(vrid, fam))
    )
    node.cmd_raises("ip link set %s addrgenmode none master t10" % dev)
    quiet(node, dev)
    node.cmd_raises("ip link set %s up" % dev)


def setup_module(mod):
    start(mod, prepare=network, conf=CWD, daemons=(("bgpd", "--model"), "vrrpd"))


def teardown_module(mod):
    get_topogen().stop_topology()


def gateway_set(node, four, six=(), vrid=NUMBER, **more):
    entry = {
        "name": "gw",
        "redundancy-mode": "vrrp",
        "vrrp": {
            "group-id": vrid,
            "priority": PRIORITY[node.name],
            "advertisement-interval": 10,
        },
    }
    if four:
        entry["ipv4"] = list(four)
    if six:
        entry["ipv6"] = {"link-local": LL, "address": list(six)}
    entry.update(more)
    return entry


def services(node, sets):
    "The bridge domain of the SVI with these gateway sets."
    own = OWN[node.name]
    irb = {
        "dataplane": {"linux": {"unique-on-interface": "svi"}},
        "unique": {
            "ipv4": {"address": ["10.0.200.%d/24" % own]},
            "ipv6": {"address": ["2001:db8:200::%d/64" % own]},
        },
        "anycast": sets,
    }
    domain = {"name": "dc", "transport": {"vxlan": {}}, "underlay-vrf": "default"}
    vpls = {
        "name": "bd200",
        "vrf": "T10",
        "domain": [{"name": "dc", "evpn": {"vni": VNI}}],
        "irb": irb,
    }
    return {MODULE: {"domain": [domain], "vpls": [vpls]}}


def one_group(node, four, six=(), vrid=NUMBER, **leaves):
    ipv4 = {"address": [{"ip": ip} for ip in four]} if four else False
    ipv6 = {"link-local": LL, "address": [{"ip": ip} for ip in six]} if six else False
    return group(node, SVI, ipv4=ipv4, ipv6=ipv6, group_id=vrid, **leaves)


def commit(name, sets, groups):
    "The sets of the bridge domain and the groups, both in one commit."
    node = node_of(name)
    edits_ok(
        node,
        [
            (
                "replace",
                SERVICES,
                services(node, [gateway_set(node, *s) for s in sets]),
            ),
            ("replace", ROOT, tree([one_group(node, *g) for g in groups])),
        ],
    )


def _routers_are_not(name, want):
    """want: {(is it a set, number, family): role}, all that runs on the node. Its own
    show has the sets and the groups."""
    out = node_of(name).vtysh_cmd("show vrrp interface %s json" % SVI, isjson=True)
    found = {}
    for entry in out:
        for family, key in (("ipv4", "v4"), ("ipv6", "v6")):
            role = entry.get(key, {}).get("status", "").lower()
            if role not in ("", "initialize"):
                found[bool(entry.get("servicesSet")), entry["vrid"], family] = role
    return None if found == want else "%s: %s, expected %s" % (name, found, want)


def serve(want):
    "r1 is master and r2 backup of each of want: (is it a set, number, family)."
    for name, role in zip(ROUTERS, ("master", "backup")):
        until(_routers_are_not, name, {key: role for key in want})


BOTH = ("ipv4", "ipv6")


def _answers(targets):
    "The host gets an answer for each address, from its MAC."
    with watch((SVI,), targets) as seen:
        # one answer to an echo request each is enough to know who has it
        host = node_of("h1")
        for t in targets:
            host.cmd("ping -c 1 -W 1 %s" % t.vip)
    for t in targets:
        if seen.macs(t.vip) != [t.mac]:
            return "%s: %s, expected %s" % (t.vip, seen.macs(t.vip), t.mac)
    return None


def moves(targets, before, after, want):
    """before and after are (sets, groups). Both routers go from the one to the other, r2 as
    the first one, and nobody else takes part. Returns the watch."""
    for name in ROUTERS:
        commit(name, *before)
    until(_answers, targets, limit=60)
    macs = {t.mac for t in targets} | {vrrp_mac(n, f) for n, f in DEVICES}
    nodes = {node_of(name): SVI for name in ROUTERS}
    with SenderWatch(nodes, sorted(macs)) as senders:
        with watch((SVI,), targets) as seen:
            for name in reversed(ROUTERS):
                commit(name, *after)
            serve(want)
    for t in targets:
        lost, both = seen.lost_ms(t.vip), seen.together_ms(t.vip)
        turns = seen.turns(t.vip)
        measured("%s: %d ms, two holders %d ms, %s", t.vip, lost, both, turns)
        assert both <= HANDOVER, (t.vip, both, seen.doubles(t.vip)[:3])
    for mac in macs:
        measured("senders of %s: %s", mac, senders.senders(mac))
    return seen, senders


def ask(vip, vrid=NUMBER):
    return target(SVI, vip, vrrp_mac(vrid, 6 if ":" in vip else 4))


def one_after_the_other(senders, mac):
    "r1 serves, r2 while r1 changes, r1 again: nobody comes in between."
    turns = senders.senders(mac)
    assert turns in (["r1"], ["r1", "r2", "r1"]), (mac, turns)


@pytest.mark.parametrize("way", ["to-group", "to-set"])
def test_set_and_group(way):
    "All of it at once: the addresses, the number, the device that the operator made."
    as_set, as_group = ([([A4], [A6])], []), ([], [([A4], [A6])])
    before, after = (as_set, as_group) if way == "to-group" else (as_group, as_set)
    is_set = way == "to-set"
    want = [(is_set, NUMBER, family) for family in BOTH]
    targets = [ask(A4), ask(A6)]
    seen, senders = moves(targets, before, after, want)
    for t in targets:
        assert seen.macs(t.vip) == [t.mac], t
        one_after_the_other(senders, t.mac)
    # one device for each MAC: the operator's, and FRR has made none
    for name in ROUTERS:
        assert set(macvlans(node_of(name))) == set(DEVICES.values()), name


@pytest.mark.parametrize("way", ["to-group", "to-set"])
def test_address(way):
    "One address goes to the group with the other number, one stays where it is."
    together = ([([A4, B4],)], [([C4], (), OTHER)])
    apart = ([([A4],)], [([C4, B4], (), OTHER)])
    before, after = (together, apart) if way == "to-group" else (apart, together)
    first, last = (NUMBER, OTHER) if way == "to-group" else (OTHER, NUMBER)
    want = [(True, NUMBER, "ipv4"), (False, OTHER, "ipv4")]
    targets = [ask(A4), ask(B4, first), ask(C4, OTHER)]
    seen, _ = moves(targets, before, after, want)
    assert seen.macs(A4) == [vrrp_mac(NUMBER, 4)]
    assert seen.macs(C4) == [vrrp_mac(OTHER, 4)]
    until(_answers, [ask(B4, last)])


@pytest.mark.parametrize("way", ["to-group", "to-set"])
def test_number(way):
    "The set gets another number, and a group the one that it had."
    first = ([([A4], (), NUMBER)], [([C4], (), OTHER)])
    last = ([([A4], (), OTHER)], [([C4], (), NUMBER)])
    before, after = (first, last) if way == "to-group" else (last, first)
    was, is_ = (NUMBER, OTHER) if way == "to-group" else (OTHER, NUMBER)
    want = [(True, is_, "ipv4"), (False, was, "ipv4")]
    moves([ask(A4, was), ask(C4, is_)], before, after, want)
    until(_answers, [ask(A4, is_), ask(C4, was)])


def test_groups_swap_their_numbers():
    first = ([], [([A4], [A6], NUMBER), ([B4], (), OTHER)])
    last = ([], [([A4], (), OTHER), ([B4], [A6], NUMBER)])
    want = [(False, NUMBER, f) for f in BOTH] + [(False, OTHER, "ipv4")]
    targets = [ask(A4, NUMBER), ask(B4, OTHER), ask(A6)]
    seen, _ = moves(targets, first, last, want)
    assert seen.macs(A6) == [vrrp_mac(NUMBER, 6)]
    until(_answers, [ask(A4, OTHER), ask(B4, NUMBER), ask(A6)])


def test_made_devices_swap_their_numbers():
    "The same with devices that FRR makes: the operator has none."
    for name in ROUTERS:
        commit(name, [], [])
        for dev in DEVICES.values():
            node_of(name).cmd_raises("ip link del %s" % dev)
    try:
        test_groups_swap_their_numbers()
        for name in ROUTERS:
            macs = sorted(d["mac"] for d in macvlans(node_of(name)).values())
            want = [(NUMBER, 4), (NUMBER, 6), (OTHER, 4)]
            assert macs == sorted(vrrp_mac(*w) for w in want), name
    finally:
        for name in ROUTERS:
            commit(name, [], [])
        for name in ROUTERS:
            until(lambda n=name: macvlans(node_of(n)) or None)
            for vrid, fam in DEVICES:
                operator_device(node_of(name), vrid, fam)


# what the set has and what the group wants: the group waits for the first that they share
CLASHES = {
    "address": (([A4],), ([A4], (), OTHER), "address %s" % A4),
    "number": (([A4],), ([C4], (), NUMBER), "number %d" % NUMBER),
    "ipv6": (([], [A6]), ([], [A6], OTHER), "address"),
}


@pytest.mark.parametrize("first", ["set-first", "group-first"])
@pytest.mark.parametrize("clash", CLASHES)
def test_set_wins(clash, first):
    the_set, the_group, text = CLASHES[clash]
    family = "ipv4" if the_set[0] else "ipv6"
    vip = (the_set[0] or the_set[1])[0]
    vrid = the_group[2]
    for name in ROUTERS:
        commit(name, [], [])
    if first == "group-first":
        for name in ROUTERS:
            commit(name, [], [the_group])
        serve([(False, vrid, family)])
    else:
        for name in ROUTERS:
            commit(name, [the_set], [])
        serve([(True, NUMBER, family)])
    with watch((SVI,), [ask(vip)]) as seen:
        for name in ROUTERS:
            commit(name, [the_set], [the_group])
        for name, role in zip(ROUTERS, ("master", "backup")):
            until(_set_has_it, name, family, vrid, role, text)
        # the set goes, and nobody touches the group
        for name in ROUTERS:
            commit(name, [], [the_group])
        serve([(False, vrid, family)])
    assert seen.together_ms(vip) <= HANDOVER, seen.doubles(vip)[:3]
    measured("%s %s: %s %d ms", clash, first, vip, seen.lost_ms(vip))


def _set_has_it(name, family, vrid, role, text):
    node = node_of(name)
    got = state(node, SVI, vrid).get(family, {})
    detail = got.get("state-detail", "")
    if (
        got.get("state") != "initialize"
        or text not in detail
        or "anycast gw" not in detail
    ):
        return "%s: %s, expected %r" % (name, got, text)
    out = node.vtysh_cmd("show vrrp interface %s json" % SVI, isjson=True)
    key = {"ipv4": "v4", "ipv6": "v6"}[family]
    found = [e.get(key, {}).get("status") for e in out if e.get("servicesSet")]
    return None if [str(f).lower() for f in found] == [role] else (name, found)


def test_group_waits_for_a_set_that_cannot_serve():
    "The set has its number also while it has no device: which of both runs is no accident."
    r1 = node_of("r1")
    configure(node_of("r2"), [])
    commit("r1", [([A4], (), 30)], [([C4], (), 30)])
    text = "number 30"
    until(lambda: _waits_for_the_set(r1, text))
    commit("r1", [], [([C4], (), 30)])
    until(_routers_are_not, "r1", {(False, 30, "ipv4"): "master"})


def test_waiting_group_has_no_device():
    "The set serves with the MAC that the group would have: that is no device of the group."
    for name in ROUTERS:
        commit(name, [([A4],)], [([C4], (), NUMBER)])
    until(_set_has_it, "r1", "ipv4", NUMBER, "master", "number %d" % NUMBER)
    got = state(node_of("r1"), SVI, NUMBER)["ipv4"]
    assert got["device"]["state"] == "waiting", got


def _waits_for_the_set(node, text):
    got = states(node).get((SVI, 30), {}).get("ipv4", {})
    return None if text in got.get("state-detail", "") else got


if __name__ == "__main__":
    sys.exit(pytest.main(["-s", os.path.abspath(__file__)]))
