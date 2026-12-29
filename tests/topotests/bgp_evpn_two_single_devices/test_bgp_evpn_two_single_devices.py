#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Two single VXLAN devices on one node, a tenant on each, and one remote VTEP
that both tenants have routes through.

    pe1 --+
    pe2 --+-- s1 (10.0.0.0/24)
    pe3 --+

Every node has the tenant red on the device svd1 of the bridge br1 and the
tenant blue on svd2 of br2. The two devices have the same UDP port and the
same local address, which the kernel takes when both filter their VNIs
(vnifilter). pe2 has the L3VNIs of pe1, so pe1 sends to it through the SVI of
the L3VNI. pe3 has other ones, so pe1's routes to it leave through the single
VXLAN device itself, with the router MAC of the neighbor on that device.

The kernel keeps its neighbors by device: each of the two devices has the
VTEP as a neighbor of its own, with the router MAC of the tenant on it, from
the first route of that tenant to the last one.
"""

import contextlib
import functools
import json
import os
import re
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.common_config import (
    kill_router_daemons,
    required_linux_kernel_version,
    start_router_daemons,
)
from lib.mgmt_edit import config_loads_ok, edits_ok, typed_merge, vrf_entry, vrf_xpath
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn]

NUMBER = {"pe1": 1, "pe2": 2, "pe3": 3}
TENANTS = {
    "red": {"table": 1001, "bridge": "br1", "device": "svd1", "vlan": 50},
    "blue": {"table": 1002, "bridge": "br2", "device": "svd2", "vlan": 60},
}
L3VNI = {
    "pe1": {"red": 500, "blue": 600},
    "pe2": {"red": 500, "blue": 600},
    "pe3": {"red": 510, "blue": 610},
}
OTHER = {"red": "blue", "blue": "red"}
NETWORK = "/frr-bgp:bgp/address-family/ipv4-unicast/network[prefix='%s']"
# how many looks in a row, one second apart, have to be good
READS = 3

each_remote = pytest.mark.parametrize("remote", ("pe2", "pe3"))
each_first = pytest.mark.parametrize("first", ("red", "blue"))


def build_topo(tgen):
    switch = tgen.add_switch("s1")
    for name in NUMBER:
        tgen.add_router(name)
        switch.add_link(tgen.gears[name], "%s-eth0" % name)


def _prefix(name):
    return "10.100.%d.0/24" % NUMBER[name]


def _vtep(name):
    return "10.0.0.%d" % NUMBER[name]


def _mac(name, last=0):
    return "00:00:5e:00:53:%02x" % (NUMBER[name] + last)


def _at_once(node, lines):
    "The commands of lines in one shell, nothing of the test between them"
    node.cmd_raises(" && ".join(lines))


def _add_l3vni(name, tenant, bridge, device):
    "The commands that put the L3VNI of tenant on device, a port of bridge"
    vlan, vni = TENANTS[tenant]["vlan"], L3VNI[name][tenant]
    svi = "svi-%s" % tenant
    return [
        "bridge vni add vni %d dev %s" % (vni, device),
        "bridge vlan add vid %d dev %s" % (vlan, device),
        "bridge vlan add vid %d dev %s tunnel_info id %d" % (vlan, device, vni),
        "bridge vlan add vid %d dev %s self" % (vlan, bridge),
        "ip link add link %s name %s type vlan id %d" % (bridge, svi, vlan),
        "ip link set %s addrgenmode none" % svi,
        "ip link set %s master %s" % (svi, tenant),
        "ip link set %s up" % svi,
    ]


def _del_l3vni(name, tenant, bridge, device):
    "The commands that take the L3VNI of tenant from device"
    vlan, vni = TENANTS[tenant]["vlan"], L3VNI[name][tenant]
    return [
        "ip link del svi-%s" % tenant,
        "bridge vlan del vid %d dev %s self" % (vlan, bridge),
        "bridge vlan del vid %d dev %s tunnel_info id %d" % (vlan, device, vni),
        "bridge vlan del vid %d dev %s" % (vlan, device),
        "bridge vni del vni %d dev %s" % (vni, device),
    ]


def _add_device(name, tenant):
    "The commands that make the VXLAN device of tenant, still down, with its L3VNI"
    bridge, device = TENANTS[tenant]["bridge"], TENANTS[tenant]["device"]
    return [
        "ip link add %s type vxlan dstport 4789 local %s nolearning"
        " external vnifilter" % (device, _vtep(name)),
        "ip link set %s master %s addrgenmode none" % (device, bridge),
        "bridge link set dev %s vlan_tunnel on learning off" % device,
    ] + _add_l3vni(name, tenant, bridge, device)


def _linux(node):
    name = node.name
    lines = ["sysctl -w net.ipv4.ip_forward=1"]
    for tenant, data in TENANTS.items():
        bridge, device = data["bridge"], data["device"]
        lines += [
            "ip link add %s type vrf table %d" % (tenant, data["table"]),
            "ip link set %s up" % tenant,
            "ip link add lan-%s type dummy" % tenant,
            "ip link set lan-%s master %s" % (tenant, tenant),
            "ip link set lan-%s up" % tenant,
            "ip link add %s address %s type bridge stp_state 0 vlan_filtering 1"
            % (bridge, _mac(name)),
            "ip link set %s addrgenmode none" % bridge,
            "ip link set %s up" % bridge,
        ]
        lines += _add_device(name, tenant) + ["ip link set %s up" % device]
    _at_once(node, lines)


def setup_module(mod):
    if not topotest.platform_has_vrf() or not topotest.platform_has_evpn():
        pytest.skip("platform does not support VRF or EVPN")
    if required_linux_kernel_version("5.18") is not True:
        pytest.skip("Linux kernel >= 5.18 is required for vnifilter")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for name in NUMBER:
        _linux(tgen.gears[name])
        tgen.gears[name].load_frr_config(os.path.join(CWD, name, "frr.conf"))
    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


def _json(node, command):
    out = node.cmd_raises(command).strip()
    return json.loads(out) if out else []


def _neighbors(remote):
    "The MAC address pe1's kernel has for remote's VTEP, by single VXLAN device"
    pe1 = get_topogen().gears["pe1"]
    found = _by_device(dict.fromkeys(TENANTS))
    for entry in _json(pe1, "ip -j neigh show"):
        if entry["dev"] in found and entry["dst"] == _vtep(remote):
            found[entry["dev"]] = entry.get("lladdr")
    return found


def _reached(remote):
    "The tenants in which pe1 reaches remote's network"
    pe1 = get_topogen().gears["pe1"]
    ping = "ip vrf exec %s ping -c 1 -W 1 -I 10.100.1.1 10.100.%d.1"
    return [
        tenant
        for tenant in TENANTS
        if " 0% packet loss" in pe1.cmd(ping % (tenant, NUMBER[remote]))
    ]


def _state(remote):
    return {"neighbors": _neighbors(remote), "reached": _reached(remote)}


def _log_paths(remote):
    """What pe1 and remote have of the way between them, for the log of a case
    that fails: the route with its nexthop, the neighbors, the forwarding rows,
    the VLANs and VNIs of the devices, and what one more ping adds to the counts"""
    nodes = [get_topogen().gears[name] for name in ("pe1", remote)]
    for tenant, data in TENANTS.items():
        bridge, device = data["bridge"], data["device"]
        counts = [
            "bridge -s vni show dev %s" % device,
            "ip -s link show dev %s" % device,
        ]
        before = [[node.cmd(cmd) for cmd in counts] for node in nodes]
        _reached(remote)
        for node, old in zip(nodes, before):
            vni = L3VNI[node.name][tenant]
            for cmd in (
                "ip -d route show table %d" % data["table"],
                "ip -d nexthop show",
                "ip -d link show dev %s" % device,
                "ip -d link show dev svi-%s" % tenant,
                "ip -d neigh show dev svi-%s" % tenant,
                "ip -d neigh show dev %s" % device,
                "bridge -d link show dev %s" % device,
                "bridge -d fdb show br %s" % bridge,
                "bridge vlan show",
                "bridge vlan tunnelshow",
                "vtysh -c 'show evpn vni %d json'" % vni,
                "vtysh -c 'show evpn next-hops vni %d json'" % vni,
                "vtysh -c 'show evpn rmac vni %d json'" % vni,
            ):
                logger.error("%s, %s: %s\n%s", node.name, tenant, cmd, node.cmd(cmd))
            for cmd, out in zip(counts, old):
                logger.error(
                    "%s, %s: %s, before and behind a ping\n%s\n%s",
                    *(node.name, tenant, cmd, out, node.cmd(cmd))
                )


def _expect(remote, what, neighbors, reached, count=40):
    """pe1's kernel has neighbors for remote's VTEP and pe1 reaches remote in
    the tenants of reached, in READS looks one after the other"""
    want = {
        "neighbors": neighbors,
        "reached": [tenant for tenant in TENANTS if tenant in reached],
    }
    good = []

    def look():
        state = _state(remote)
        if state != want:
            good.clear()
            return state
        good.append(state)
        return want if len(good) >= READS else "%d good looks" % len(good)

    ok, got = topotest.run_and_expect(look, want, count=count, wait=1)
    if not ok:
        _log_paths(remote)
    assert ok, "%s, %s: %s, not %s" % (remote, what, got, want)


def _advertise(remote, tenant, there):
    "remote advertises its network in tenant, or no longer"
    node = get_topogen().gears[remote]
    if there:
        network = {"network": [{"prefix": _prefix(remote)}]}
        content = {"frr-bgp:bgp": {"address-family": {"ipv4-unicast": network}}}
        edits_ok(node, [typed_merge(node, tenant, content)])
    else:
        path = vrf_xpath(tenant, NETWORK % _prefix(remote))
        edits_ok(node, [("delete", path, None)])


def _advertises(remote, tenant):
    bgp = vrf_entry(get_topogen().gears[remote], tenant).get("frr-bgp:bgp", {})
    unicast = bgp.get("address-family", {}).get("ipv4-unicast", {})
    return bool(unicast.get("network"))


def _by_device(macs):
    "The MAC addresses of macs, by the device of their tenant in the setup"
    return {TENANTS[tenant]["device"]: mac for tenant, mac in macs.items()}


def _nothing_left(remote):
    """pe1 has no route to remote any more. A neighbor that is still there is
    the fault of an earlier test, which has failed for it: it goes by hand, so
    that the next one finds its own fault"""
    pe1 = get_topogen().gears["pe1"]
    nothing = {"neighbors": _by_device(dict.fromkeys(TENANTS)), "reached": []}
    functor = functools.partial(_state, remote)
    if topotest.run_and_expect(functor, nothing, count=20, wait=1)[0]:
        return
    for device, mac in _neighbors(remote).items():
        if mac:
            pe1.cmd_raises("ip neigh del %s dev %s" % (_vtep(remote), device))
    _expect(remote, "all withdrawn", nothing["neighbors"], [])


def _start(remote, macs, tenants):
    """remote has the router MAC of macs in each tenant and advertises its
    network again, in one of tenants after the other: each device of pe1 has
    the MAC address of its own tenant, pe1 reaches those tenants"""
    tgen = get_topogen()
    for name in NUMBER:
        assert not tgen.gears[name].check_router_running()
    for tenant in TENANTS:
        if _advertises(remote, tenant):
            _advertise(remote, tenant, False)
    _nothing_left(remote)
    lines = []
    for tenant, mac in macs.items():
        for device in (TENANTS[tenant]["bridge"], "svi-%s" % tenant):
            lines.append("ip link set %s address %s" % (device, mac))
    _at_once(tgen.gears[remote], lines)
    there = dict.fromkeys(TENANTS)
    for tenant in tenants:
        _advertise(remote, tenant, True)
        there[tenant] = macs[tenant]
        what = "%s has a route" % tenant
        _expect(remote, what, _by_device(there), [t for t in there if there[t]])


def _move(node, tenant, new, old):
    "The L3VNI of tenant leaves the device of the tenant old for that of new"
    places = [(TENANTS[t]["bridge"], TENANTS[t]["device"]) for t in (old, new)]
    lines = _del_l3vni(node.name, tenant, *places[0])
    _at_once(node, lines + _add_l3vni(node.name, tenant, *places[1]))


def _one_mac(remote):
    return dict.fromkeys(TENANTS, _mac(remote))


def _two_macs(remote):
    return {"red": _mac(remote), "blue": _mac(remote, 0x10)}


def test_the_configuration_loads():
    for name in NUMBER:
        config_loads_ok(get_topogen().gears[name])


@each_first
@each_remote
@pytest.mark.parametrize("macs", (_one_mac, _two_macs), ids=("one-mac", "two-macs"))
def test_neighbor_leaves_with_the_last_route_of_its_device(remote, first, macs):
    """The routes of one tenant leave, then those of the other one: the
    neighbor of each device goes with the routes over it and not before"""
    macs = macs(remote)
    _start(remote, macs, (first, OTHER[first]))
    _advertise(remote, first, False)
    left = {**macs, first: None}
    what = "%s is withdrawn" % first
    _expect(remote, what, _by_device(left), [OTHER[first]])
    _advertise(remote, OTHER[first], False)
    nothing = dict.fromkeys(TENANTS)
    _expect(remote, "both are withdrawn", _by_device(nothing), [])


@each_first
@each_remote
def test_device_goes_down_and_up(remote, first):
    """The VTEP has another router MAC in each tenant. The device of the
    tenant whose route came first goes down and up: it has the MAC address of
    its own tenant again"""
    macs = _two_macs(remote)
    _start(remote, macs, (first, OTHER[first]))
    device = TENANTS[first]["device"]
    _at_once(
        get_topogen().gears["pe1"],
        ["ip link set %s down" % device, "ip link set %s up" % device],
    )
    _expect(remote, "%s was down" % device, _by_device(macs), TENANTS)


@each_remote
def test_l3vni_moves_to_the_other_device(remote):
    """The L3VNI of red moves from svd1 to svd2, where blue then has a route
    through the same VTEP with the same router MAC, and back. The neighbor
    moves with it, and svd2 keeps its own for blue"""
    mac = _mac(remote)
    pe1 = get_topogen().gears["pe1"]
    _start(remote, _one_mac(remote), ("red",))
    _move(pe1, "red", "blue", "red")
    try:
        _expect(remote, "red on svd2", {"svd1": None, "svd2": mac}, ["red"])
        _advertise(remote, "blue", True)
        _expect(remote, "both on svd2", {"svd1": None, "svd2": mac}, TENANTS)
    finally:
        _move(pe1, "red", "red", "blue")
    _expect(remote, "red is back", {"svd1": mac, "svd2": mac}, TENANTS)
    _advertise(remote, "blue", False)
    _expect(remote, "blue is withdrawn", {"svd1": mac, "svd2": None}, ["red"])


def _not_in_use(remote):
    "The router MACs of remote that pe1 says svd1 has no room for, by tenant"
    pe1 = get_topogen().gears["pe1"]
    command = "show evpn next-hops svd ip %s json" % _vtep(remote)
    shown = pe1.vtysh_cmd(command, isjson=True).get("svd1", {})
    return {
        entry["vrf"]: entry["routerMac"]
        for entry in shown.get("routerMacsNotInUse", [])
    }


def _reached_by(remote, tenant, svis):
    """The tenants that reach remote while svd1 has the router MAC of tenant. A
    route to an L3VNI of pe1 leaves through the SVI, which has a neighbor of
    its own in each tenant: svis are the tenants whose SVI is up"""
    by_svi = svis if remote == "pe2" else ()
    return [
        t for t in TENANTS if t == tenant or (t in by_svi and _advertises(remote, t))
    ]


def _expect_one_device(remote, what, macs, tenant, up=tuple(TENANTS)):
    "Both tenants are on svd1, whose neighbor has the router MAC of tenant"
    reached = _reached_by(remote, tenant, up)
    _expect(remote, what, {"svd1": macs[tenant], "svd2": None}, reached)


def _warnings(remote):
    """The tenants whose router MAC of remote is not in use on svd1, as the log of
    pe1's zebra has them, the oldest first: (tenant, router MAC)"""
    pe1 = get_topogen().gears["pe1"]
    log = pe1.cmd_raises("cat %s" % os.path.join(pe1.gearlogdir, "zebra.log"))
    line = r"svd1: VTEP %s has conflicting RMACs, (\S+) of VRF (\S+) is not in use"
    found = re.findall(line % re.escape(_vtep(remote)), log)
    return [(tenant, mac) for mac, tenant in found]


def _one_has_the_device(remote, what, macs, told, svis=tuple(TENANTS), count=40):
    """Both tenants have a route to remote through svd1. Exactly one of them has
    the device, in READS looks one after the other the same: its router MAC is
    that of the neighbor, and it reaches remote. The other one's is in
    routerMacsNotInUse, and the last warning of the log is about it, behind the
    first told ones. Returned is the one that has the device: which one that is
    behind a down of the device or a restart of zebra is not promised"""
    good = []

    def look():
        state = _state(remote)
        state["not in use"] = _not_in_use(remote)
        state["last warning"] = _warnings(remote)[told:][-1:]
        for tenant, other in OTHER.items():
            want = {
                "neighbors": {"svd1": macs[tenant], "svd2": None},
                "reached": _reached_by(remote, tenant, svis),
                "not in use": {other: macs[other]},
                "last warning": [(other, macs[other])],
            }
            if state == want:
                if tenant not in good:
                    good.clear()
                good.append(tenant)
                return True if len(good) >= READS else "%s has it" % good
        good.clear()
        return state

    ok, got = topotest.run_and_expect(look, True, count=count, wait=1)
    if not ok:
        _log_paths(remote)
    assert ok, "%s, %s: not exactly one has svd1: %s" % (remote, what, got)
    logger.info("RESULT %s, %s: %s has svd1", remote, what, good[0])
    return good[0]


def _first_one_leaves(remote, macs, tenant):
    "The route of tenant, which has svd1, goes: the other one works"
    _advertise(remote, tenant, False)
    what = "%s, which had the device, is withdrawn" % tenant
    _expect_one_device(remote, what, macs, OTHER[tenant])
    assert _not_in_use(remote) == {}


@contextlib.contextmanager
def _two_on_one_device(remote, first, macs):
    """The L3VNI of blue is on red's device, and both have a route to remote, that
    of first came first. Yielded is how many warnings the log had before"""
    pe1 = get_topogen().gears["pe1"]
    _start(remote, macs, ())
    _move(pe1, "blue", "red", "blue")
    try:
        told = len(_warnings(remote))
        _advertise(remote, first, True)
        _expect_one_device(remote, "%s has a route" % first, macs, first)
        _advertise(remote, OTHER[first], True)
        what = "%s has one too" % OTHER[first]
        assert _one_has_the_device(remote, what, macs, told) == first
        yield told
    finally:
        _move(pe1, "blue", "blue", "red")


@contextlib.contextmanager
def _blue_without_l3vni(remote):
    """blue of pe1 has no L3VNI, and svd1 is the only single VXLAN device, so blue
    has its routes through that. Nobody can send to blue through a tunnel then:
    what remote answers comes back over a VLAN of the underlay"""
    tgen = get_topogen()
    pe1 = tgen.gears["pe1"]
    leaf = vrf_xpath("blue", "/frr-services:l3vpn/domain[name='dc']/evpn/l3vni")
    domain = {"name": "dc", "evpn": {"l3vni": L3VNI["pe1"]["blue"]}}
    ends = {"pe1": "10.60.0.1", remote: "10.60.0.%d" % NUMBER[remote]}
    try:
        for name, address in ends.items():
            back = "%s-eth0.60" % name
            lines = [
                "ip link add link %s-eth0 name %s type vlan id 60" % (name, back),
                "ip link set %s master blue" % back,
                "ip addr add %s/24 dev %s" % (address, back),
                "ip link set %s up" % back,
            ]
            _at_once(tgen.gears[name], lines)
        way_back = "ip route add %s vrf blue via %s" % (_prefix("pe1"), ends["pe1"])
        tgen.gears[remote].cmd_raises(way_back)
        edits_ok(pe1, [("remove", leaf, None)])
        _at_once(
            pe1, _del_l3vni("pe1", "blue", "br2", "svd2") + ["ip link del dev svd2"]
        )
        yield
    finally:
        for name in ends:
            tgen.gears[name].cmd("ip link del dev %s-eth0.60" % name)
        pe1.cmd("ip link del dev svi-blue")
        pe1.cmd("ip link del dev svd2")
        _at_once(pe1, _add_device("pe1", "blue") + ["ip link set svd2 up"])
        content = {"frr-services:l3vpn": {"domain": [domain]}}
        edits_ok(pe1, [typed_merge(pe1, "blue", content)])


@each_first
@each_remote
def test_two_router_macs_on_one_device(remote, first):
    """The L3VNI of blue moves to red's device, and the VTEP has another router
    MAC in each tenant. The device has room for one of them: that of the tenant
    that came first stays as long as that is up and has a route, then the other
    one has it. Routes to a VNI that is no L3VNI here leave through the device
    itself: only the tenant whose router MAC is there reaches the VTEP"""
    macs, other = _two_macs(remote), OTHER[first]
    pe1 = get_topogen().gears["pe1"]
    _start(remote, macs, ())
    _move(pe1, "blue", "red", "blue")
    try:
        _advertise(remote, first, True)
        _expect_one_device(remote, "%s has a route" % first, macs, first)
        _advertise(remote, other, True)
        _expect_one_device(remote, "%s has one too" % other, macs, first)
        assert _not_in_use(remote) == {other: macs[other]}
        _advertise(remote, first, False)
        _expect_one_device(remote, "%s is withdrawn" % first, macs, other)
        assert _not_in_use(remote) == {}
        _advertise(remote, first, True)
        _expect_one_device(remote, "%s is back" % first, macs, other)
        pe1.cmd_raises("ip link set svi-%s down" % other)
        _expect_one_device(remote, "%s is down" % other, macs, first, up=(first,))
        pe1.cmd_raises("ip link set svi-%s up" % other)
        _expect_one_device(remote, "%s is up" % other, macs, first)
    finally:
        pe1.cmd_raises("ip link set svi-%s up" % other)
        _move(pe1, "blue", "blue", "red")
    _expect(remote, "blue has its device", _by_device(macs), TENANTS)


@each_first
@each_remote
def test_device_of_two_router_macs_goes_down_and_up(remote, first, record_property):
    """svd1 goes down and up while two tenants name two router MACs of one VTEP,
    once without a pause and once with the neighbor seen gone. Behind it one of
    the two has the device, and the other one has it when that one's route goes"""
    macs = _two_macs(remote)
    pe1 = get_topogen().gears["pe1"]
    down, up = "ip link set svd1 down", "ip link set svd1 up"
    with _two_on_one_device(remote, first, macs) as told:
        _at_once(pe1, [down, up])
        what = "svd1 was down for a moment"
        has = _one_has_the_device(remote, what, macs, told)
        record_property("has svd1, %s" % what, has)
        pe1.cmd_raises(down)
        try:
            _expect(remote, "svd1 is down", _by_device(dict.fromkeys(TENANTS)), [])
        finally:
            pe1.cmd_raises(up)
        has = _one_has_the_device(remote, "svd1 was down", macs, told)
        record_property("has svd1, svd1 was down", has)
        _first_one_leaves(remote, macs, has)


@each_first
@each_remote
def test_zebra_restarts_with_two_router_macs(remote, first, record_property):
    """zebra ends and starts while two tenants name two router MACs of one VTEP.
    One of the two has the device then, the new zebra says which one has not, and
    that one has the device when the route of the other one goes"""
    tgen = get_topogen()
    macs = _two_macs(remote)
    with _two_on_one_device(remote, first, macs):
        kill_router_daemons(tgen, "pe1", ["zebra"])
        told = len(_warnings(remote))
        start_router_daemons(tgen, "pe1", ["zebra"])
        what = "zebra has restarted"
        has = _one_has_the_device(remote, what, macs, told, count=90)
        record_property("has svd1, %s" % what, has)
        _first_one_leaves(remote, macs, has)
        # a neighbor that this zebra found in the kernel stays for the default
        # time of 190 s from its start at least, also without a route. That is
        # over when the device goes down, and the next case begins without it
        pe1 = tgen.gears["pe1"]
        _at_once(pe1, ["ip link set svd1 down", "ip link set svd1 up"])
        _expect_one_device(remote, "svd1 was down", macs, OTHER[has])


@each_first
@each_remote
def test_tenant_without_l3vni_beside_another_router_mac(remote, first):
    """blue has no L3VNI, so each of its routes leaves through svd1 itself, where
    red has its L3VNI. The VTEP has another router MAC in each of them: the
    tenant that came first has the device until its route goes"""
    macs, other = _two_macs(remote), OTHER[first]
    _start(remote, macs, ())
    with _blue_without_l3vni(remote):
        told = len(_warnings(remote))
        _advertise(remote, first, True)
        reached = {"svd1": macs[first], "svd2": None}
        _expect(remote, "%s has a route" % first, reached, [first])
        _advertise(remote, other, True)
        what = "%s has one too" % other
        assert _one_has_the_device(remote, what, macs, told, svis=("red",)) == first
        _first_one_leaves(remote, macs, first)
        _advertise(remote, first, True)
        what = "%s is back" % first
        assert _one_has_the_device(remote, what, macs, told, svis=("red",)) == other
    _expect(remote, "blue has its L3VNI", _by_device(macs), TENANTS)


def test_devices_go_down_and_up_without_bgpd():
    """The same while bgpd of pe1 is away for a graceful restart: nobody sends
    a route again, what a device gets when it is up is what zebra has. The last
    of the cases: one after it would test as well how bgpd selects its routes
    after a restart"""
    tgen = get_topogen()
    pe1 = tgen.gears["pe1"]
    remotes = {"pe2": _two_macs("pe2"), "pe3": _two_macs("pe3")}
    for remote, macs in remotes.items():
        _start(remote, macs, ("red", "blue"))
    kill_router_daemons(tgen, "pe1", ["bgpd"])
    for remote, macs in remotes.items():
        _expect(remote, "bgpd is down", _by_device(macs), TENANTS)
    for data in TENANTS.values():
        device = data["device"]
        _at_once(pe1, ["ip link set %s down" % device, "ip link set %s up" % device])
        for remote, macs in remotes.items():
            _expect(remote, "%s was down" % device, _by_device(macs), TENANTS)
    start_router_daemons(tgen, "pe1", ["bgpd"])
    for remote, macs in remotes.items():
        _expect(remote, "bgpd is back", _by_device(macs), TENANTS, count=90)


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
