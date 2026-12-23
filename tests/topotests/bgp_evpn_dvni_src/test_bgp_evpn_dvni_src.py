#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The outer source address of the VXLAN packets a downstream VNI route sends:
the local address of the VXLAN device the route leaves through, on numbered
underlays where that address is not the address of the outgoing link.

    r1-eth0 --+
    r2-eth0 --+-- s1 (10.0.0.0/24)
    r3-eth0 --+
    r4-eth0 ---- r5-eth0 (2001:db8:45::/64)

Every VTEP address is on lo, reached over the link by a kernel route, so
the kernel's own choice of a source for the underlay lookup is the link's
address and differs from the VTEP address.

r2 is the remote VTEP of r1 and r3, with one single VXLAN device (SVD) per
tenant: vxlan48 (10.10.10.2, port 4789) tenant L3VNI 3000, vxlan49
(10.10.11.2, port 4790) tenant-b L3VNI 3001, vxlan50 (10.10.12.2, port
4791) tenant-c L3VNI 3002. Each advertises 203.0.12x.0/24 and
2001:db8:12x::/64 as EVPN IP prefix routes.

r1 has one SVD per VRF, each VRF importing one tenant, so each route is a
downstream VNI route through its VRF's own L3VNI device: hub (L3VNI 1000,
vxlan48, local 10.10.10.1) imports tenant, blue (L3VNI 2000, vxlan49,
local 10.10.11.1) imports tenant-b, green (L3VNI 5000, vxlan50 without a
local address) imports tenant-c.

r3 has hub3 (L3VNI 1300 on a traditional device, no SVD) and red (L3VNI
6000 on vxlan48, local 10.10.10.3, its only SVD), both importing tenant,
and t2 without an L3VNI, which leaks hub3's routes with their EVPN
forwarding (evpn-route-next-hop direct). No L3VNI lends a device to hub3's
or t2's routes: they stay inactive, with one SVD on r3 or two. red's import
gives vxlan48 the neighbour of r2's VTEP. At run time r3 gets the VRF y3
with the L3VNI 3000, the VNI of hub3's routes, on vxlan48, and vxlan48
changes its local address: the routes follow without bgpd sending them.
t2 also leaks the connected address of the VRF plain, a route without a
label that no device change concerns: zebra does not send it to the
dataplane again.

r4 and r5 are the same as r1's hub and r2's tenant over IPv6: vxlan48 local
2001:db8:ff::4 and 2001:db8:ff::5.

The receiving VTEP counts the VXLAN packets that arrive on its underlay
link per outer source address (nftables counters in prerouting, read as
JSON): a capture of the address on the wire that needs no process in the
background and no text parsing, and that sees the packet before the VXLAN
device, whatever that device makes of it.
"""

import json
import os
import sys
from functools import partial

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import VRF_LIST, edits_ok, typed_merge, vrf_xpath
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.bgpd]

PINGS = 3
VXLAN_PORTS = "4789-4793"

# the prefixes of r2's (and r5's) tenants and the address each answers on
TENANT = {
    "tenant": ("203.0.120.0/24", "203.0.120.1", "2001:db8:120::/64", "2001:db8:120::1"),
    "tenant-b": (
        "203.0.121.0/24",
        "203.0.121.1",
        "2001:db8:121::/64",
        "2001:db8:121::1",
    ),
    "tenant-c": (
        "203.0.122.0/24",
        "203.0.122.1",
        "2001:db8:122::/64",
        "2001:db8:122::1",
    ),
}

# the outer source addresses r2 and r5 count, and the "any" counter of all
# VXLAN packets of the link
R2_SOURCES = [
    "10.0.0.1",
    "10.0.0.3",
    "10.10.10.1",
    "10.10.11.1",
    "10.10.10.3",
    "10.10.13.3",
]
R5_SOURCES = ["2001:db8:45::4", "2001:db8:ff::4"]

# t2's route without a label: the connected address of plain, leaked into t2
PLAIN = "192.168.34.1"


def build_topo(tgen):
    "r1, r2 and r3 on one IPv4 underlay, r4 and r5 on an IPv6 one."
    for name in ("r1", "r2", "r3", "r4", "r5"):
        tgen.add_router(name)
    switch = tgen.add_switch("s1")
    for name in ("r1", "r2", "r3"):
        switch.add_link(tgen.gears[name], nodeif="%s-eth0" % name)
    tgen.add_link(tgen.gears["r4"], tgen.gears["r5"], "r4-eth0", "r5-eth0")


def _run(router, commands):
    for command in commands:
        router.cmd_raises(command)


def _vrf(router, name, table):
    _run(
        router,
        [
            "ip link add %s type vrf table %d" % (name, table),
            "ip link set dev %s up" % name,
        ],
    )


def _host_addresses(router, vrf, ipv4, ipv6):
    "An address of each family in vrf, the inner source of the pings."
    name = "d" + vrf.replace("-", "")
    _run(
        router,
        [
            "ip link add %s type dummy" % name,
            "ip link set dev %s master %s" % (name, vrf),
            "ip address add %s dev %s" % (ipv4, name),
            "ip -6 address add %s dev %s nodad" % (ipv6, name),
            "ip link set dev %s up" % name,
        ],
    )


def _svd(router, device, local, port, vlans):
    """A VLAN aware bridge br<n> and the single VXLAN device vxlan<n> in it;
    vlans maps a VLAN to (VNI, VRF of its SVI). local None makes a device
    without a local address."""
    bridge = "br" + device[len("vxlan") :]
    commands = [
        "ip link add %s type bridge stp_state 0 vlan_filtering 1" % bridge,
        "ip link add %s type vxlan dstport %d %s nolearning external ttl 64"
        % (device, port, "local %s" % local if local else ""),
        "ip link set dev %s master %s" % (device, bridge),
        "bridge link set dev %s vlan_tunnel on" % device,
        "bridge link set dev %s neigh_suppress on" % device,
        "bridge link set dev %s learning off" % device,
    ]
    for vid, (vni, _) in sorted(vlans.items()):
        commands += [
            "bridge vlan add vid %d dev %s self" % (vid, bridge),
            "bridge vlan add dev %s vid %d" % (device, vid),
            "bridge vlan add dev %s vid %d tunnel_info id %d" % (device, vid, vni),
        ]
    commands += [
        "ip link set dev %s up" % bridge,
        "ip link set dev %s up" % device,
    ]
    for vid, (_, vrf) in sorted(vlans.items()):
        commands += [
            "ip link add link %s name vlan%d type vlan id %d" % (bridge, vid, vid),
            "ip link set dev vlan%d master %s" % (vid, vrf),
            "ip link set dev vlan%d up" % vid,
        ]
    _run(router, commands)


def _underlay_v4(router, vteps, peer_vteps):
    """The VTEP addresses on lo and a route to each of the peer's over the
    link (its address is frr.conf's): the kernel's source for them is the
    link's address."""
    commands = [
        "sysctl -w net.ipv4.conf.all.rp_filter=0",
        "sysctl -w net.ipv4.conf.default.rp_filter=0",
    ]
    commands += ["ip address add %s/32 dev lo" % vtep for vtep in vteps]
    commands += [
        "ip route add %s/32 dev %s-eth0" % (vtep, router.name) for vtep in peer_vteps
    ]
    _run(router, commands)


def _underlay_v6(router, vtep, peer_vtep, number, peer_number):
    """The VTEP address on lo and a route to the peer's through its link
    local address fe80::<peer_number> on the link."""
    _run(
        router,
        [
            "sysctl -w net.ipv6.conf.all.forwarding=1",
            "ip -6 address add fe80::%d/64 dev %s-eth0 nodad" % (number, router.name),
            "ip -6 address add %s/128 dev lo nodad" % vtep,
            "ip -6 route add %s/128 via fe80::%d dev %s-eth0"
            % (peer_vtep, peer_number, router.name),
        ],
    )


def _tenant_prefixes(router, vrf, number):
    name = "lo%d" % number
    _run(
        router,
        [
            "ip link add %s type dummy" % name,
            "ip link set dev %s master %s" % (name, vrf),
            "ip address add 203.0.%d.1/24 dev %s" % (number, name),
            "ip -6 address add 2001:db8:%d::1/64 dev %s nodad" % (number, name),
            "ip link set dev %s up" % name,
        ],
    )


def _vxlan_counters(router, ip, link, sources):
    """A counter per outer source address of the VXLAN packets that arrive
    on link, and one of all of them ("any")."""
    commands = [
        "nft add table inet m",
        "nft 'add chain inet m pre { type filter hook prerouting priority -300 ; }'",
    ]
    for source in sources:
        commands.append(
            "nft add rule inet m pre iifname %s %s saddr %s udp dport %s "
            'counter comment \\"%s\\"' % (link, ip, source, VXLAN_PORTS, source)
        )
    commands.append(
        "nft add rule inet m pre iifname %s udp dport %s "
        'counter comment \\"any\\"' % (link, VXLAN_PORTS)
    )
    _run(router, commands)


def setup_module(mod):
    "Build the VTEPs and their VRFs, start FRR."
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    r1, r2, r3, r4, r5 = (tgen.gears[n] for n in ("r1", "r2", "r3", "r4", "r5"))

    for table, vrf in enumerate(("hub", "blue", "green"), start=1001):
        _vrf(r1, vrf, table)
    _svd(r1, "vxlan48", "10.10.10.1", 4789, {100: (1000, "hub")})
    _svd(r1, "vxlan49", "10.10.11.1", 4790, {200: (2000, "blue")})
    _svd(r1, "vxlan50", None, 4791, {500: (5000, "green")})
    _host_addresses(r1, "hub", "192.168.10.1/32", "2001:db8:10::1/128")
    _host_addresses(r1, "blue", "192.168.11.1/32", "2001:db8:11::1/128")
    _host_addresses(r1, "green", "192.168.12.1/32", "2001:db8:12::1/128")

    for table, vrf in enumerate(("tenant", "tenant-b", "tenant-c"), start=1001):
        _vrf(r2, vrf, table)
    _svd(r2, "vxlan48", "10.10.10.2", 4789, {300: (3000, "tenant")})
    _svd(r2, "vxlan49", "10.10.11.2", 4790, {301: (3001, "tenant-b")})
    _svd(r2, "vxlan50", "10.10.12.2", 4791, {302: (3002, "tenant-c")})
    for number, vrf in ((120, "tenant"), (121, "tenant-b"), (122, "tenant-c")):
        _tenant_prefixes(r2, vrf, number)
    _vxlan_counters(r2, "ip", "r2-eth0", R2_SOURCES)

    for table, vrf in enumerate(("hub3", "red", "t2", "plain"), start=1001):
        _vrf(r3, vrf, table)
    _run(
        r3,
        [
            "ip link add br1300 type bridge stp_state 0",
            "ip link add vxlan1300 type vxlan id 1300 dstport 4792 "
            "local 10.10.10.3 nolearning",
            "ip link set dev vxlan1300 master br1300",
            "ip link set dev br1300 master hub3",
            "ip link set dev vxlan1300 up",
            "ip link set dev br1300 up",
        ],
    )
    _svd(r3, "vxlan48", "10.10.10.3", 4789, {600: (6000, "red")})
    _host_addresses(r3, "t2", "192.168.32.1/32", "2001:db8:32::1/128")
    _host_addresses(r3, "red", "192.168.33.1/32", "2001:db8:33::1/128")
    _host_addresses(r3, "plain", PLAIN + "/32", "2001:db8:34::1/128")

    _vrf(r4, "hub", 1001)
    _svd(r4, "vxlan48", "2001:db8:ff::4", 4789, {100: (1000, "hub")})
    _host_addresses(r4, "hub", "192.168.40.1/32", "2001:db8:40::1/128")

    _vrf(r5, "tenant", 1001)
    _svd(r5, "vxlan48", "2001:db8:ff::5", 4789, {300: (3000, "tenant")})
    _tenant_prefixes(r5, "tenant", 120)
    _vxlan_counters(r5, "ip6", "r5-eth0", R5_SOURCES)

    for router in (r1, r2, r3, r4, r5):
        router.load_frr_config(os.path.join(CWD, "%s/frr.conf" % router.name))
    _underlay_v4(
        r1, ["10.10.10.1", "10.10.11.1"], ["10.10.10.2", "10.10.11.2", "10.10.12.2"]
    )
    _underlay_v4(r2, ["10.10.10.2", "10.10.11.2", "10.10.12.2"], [])
    _underlay_v4(r3, ["10.10.10.3"], ["10.10.10.2"])
    _underlay_v6(r4, "2001:db8:ff::4", "2001:db8:ff::5", 4, 5)
    _underlay_v6(r5, "2001:db8:ff::5", "2001:db8:ff::4", 5, 4)
    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


def _skip_on_failure():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


def _family(prefix):
    return "ipv6" if ":" in prefix else "ipv4"


# bgpd's and zebra's views


def _bgp_has_best(router, vrf, prefix):
    output = router.vtysh_cmd(
        "show bgp vrf %s %s unicast %s json" % (vrf, _family(prefix), prefix),
        isjson=True,
    )
    return any(
        path.get("bestpath", {}).get("overall") for path in output.get("paths", [])
    )


def _expect_bgp_best(router, vrf, prefix):
    test_func = partial(_bgp_has_best, router, vrf, prefix)
    _, result = topotest.run_and_expect(test_func, True, count=90, wait=1)
    if not result:
        for gear in get_topogen().routers().values():
            _log_state(gear)
    assert result, "%s: no best path of %s in %s" % (router.name, prefix, vrf)


def _zebra_nexthops(router, vrf, prefix):
    """zebra's BGP route prefix in vrf, nexthop by nexthop: interface, active,
    tunnel source and its status. None without the route."""
    family = "ipv6" if ":" in prefix else "ip"
    output = router.vtysh_cmd(
        "show %s route vrf %s %s json" % (family, vrf, prefix), isjson=True
    )
    for route in output.get(prefix, []):
        if route.get("protocol") != "bgp":
            continue
        logger.info("%s: zebra route %s in %s: %s", router.name, prefix, vrf, route)
        return [
            {
                "interfaceName": nh.get("interfaceName"),
                "active": nh.get("active", False),
                "tunnelSource": nh.get("tunnelSource"),
                "tunnelSourceStatus": nh.get("tunnelSourceStatus"),
            }
            for nh in route.get("nexthops", [])
        ]
    return None


def _active_device(router, vrf, prefix):
    "The interfaces of the active nexthops of the route, None without it."
    nexthops = _zebra_nexthops(router, vrf, prefix)
    if nexthops is None:
        return None
    return [nh["interfaceName"] for nh in nexthops if nh["active"]]


def _expect_active_device(router, vrf, prefix, device):
    test_func = partial(_active_device, router, vrf, prefix)
    _, result = topotest.run_and_expect(test_func, [device], count=60, wait=1)
    assert result == [device], "%s: route %s in %s leaves through %s, expected %s" % (
        router.name,
        prefix,
        vrf,
        result,
        device,
    )


def _tunnel_source(router, vrf, prefix):
    """The tunnel source and its status of each nexthop of the route, and
    the interface of an inactive one: none, it is tied to no device."""
    nexthops = _zebra_nexthops(router, vrf, prefix)
    if nexthops is None:
        return None
    result = []
    for nh in nexthops:
        item = {
            "active": nh["active"],
            "tunnelSource": nh["tunnelSource"],
            "tunnelSourceStatus": nh["tunnelSourceStatus"],
        }
        if not nh["active"]:
            item["interfaceName"] = nh["interfaceName"]
        result.append(item)
    return result


def _expect_tunnel_source(router, vrf, prefix, active, source, status):
    """The route's one nexthop: active or not, with source and status. An
    inactive one names no interface, neither the device of an earlier
    choice nor the SVI bgpd sent."""
    expected = [
        {"active": active, "tunnelSource": source, "tunnelSourceStatus": status}
    ]
    if not active:
        expected[0]["interfaceName"] = None
    test_func = partial(_tunnel_source, router, vrf, prefix)
    _, result = topotest.run_and_expect(test_func, expected, count=60, wait=1)
    assert result == expected, "%s: route %s in %s: %s, expected %s" % (
        router.name,
        prefix,
        vrf,
        result,
        expected,
    )


# The capture


def _counters(router):
    "The packet counters of the VXLAN packets the router received, by source."
    output = json.loads(router.cmd_raises("nft -j list table inet m"))
    counters = {}
    for item in output.get("nftables", []):
        rule = item.get("rule")
        if not rule or "comment" not in rule:
            continue
        for expr in rule.get("expr", []):
            if "counter" in expr:
                counters[rule["comment"]] = expr["counter"]["packets"]
    return counters


def _sources_of_pings(sender, vrf, address, receiver):
    """Ping address from vrf on sender and return what the receiver counted
    meanwhile, by outer source address, sources with no packets left out."""
    before = _counters(receiver)
    sender.cmd(
        "ip vrf exec %s ping %s -c %d -i 0.2 -W 1 %s"
        % (vrf, "-6" if ":" in address else "-4", PINGS, address)
    )
    after = _counters(receiver)
    seen = {
        source: after[source] - before.get(source, 0)
        for source in after
        if after[source] != before.get(source, 0)
    }
    logger.info(
        "%s: pings from %s to %s, VXLAN packets on %s by outer source: %s",
        sender.name,
        vrf,
        address,
        receiver.name,
        seen,
    )
    return seen


def _expect_outer_source(sender, vrf, address, receiver, source):
    """The pings from vrf to address leave sender with the outer source
    address source, all of them."""
    expected = {source: PINGS, "any": PINGS}
    test_func = partial(_sources_of_pings, sender, vrf, address, receiver)
    _, result = topotest.run_and_expect(test_func, expected, count=5, wait=1)
    assert (
        result == expected
    ), "%s: pings from %s to %s arrive on %s with outer sources %s, expected %s" % (
        sender.name,
        vrf,
        address,
        receiver.name,
        result,
        expected,
    )


# The tests


def _log_state(router):
    "What a failed convergence needs to be read: sessions, VNIs, routes."
    for command in (
        "show bgp l2vpn evpn summary",
        "show evpn vni",
        "show evpn l3vni",
        "show bgp l2vpn evpn route",
        "show bgp vrf all ipv4 unicast",
        "show interface brief",
    ):
        logger.info("%s: %s\n%s", router.name, command, router.vtysh_cmd(command))
    for command in ("ip -d link show type vxlan", "ip route", "ip -6 route"):
        logger.info("%s: %s\n%s", router.name, command, router.cmd(command))


def test_converged():
    "Each importing VRF has a best path of both prefixes of its tenant."
    tgen = _skip_on_failure()
    r1, r3, r4 = (tgen.gears[n] for n in ("r1", "r3", "r4"))
    for router, vrf, tenant in (
        (r1, "hub", "tenant"),
        (r1, "blue", "tenant-b"),
        (r1, "green", "tenant-c"),
        (r3, "hub3", "tenant"),
        (r3, "red", "tenant"),
        (r3, "t2", "tenant"),
        (r4, "hub", "tenant"),
    ):
        prefix4, _, prefix6, _ = TENANT[tenant]
        _expect_bgp_best(router, vrf, prefix4)
        _expect_bgp_best(router, vrf, prefix6)


def _check_vrf_device(sender, vrf, tenant, device, receiver, source):
    """Both prefixes of tenant in vrf leave sender through device, every
    packet with the outer source address source, which zebra shows."""
    prefix4, host4, prefix6, host6 = TENANT[tenant]
    for prefix, host in ((prefix4, host4), (prefix6, host6)):
        _expect_active_device(sender, vrf, prefix, device)
        _expect_outer_source(sender, vrf, host, receiver, source)
        _expect_tunnel_source(sender, vrf, prefix, True, source, "set")


def test_ipv4_underlay_vrf_l3vni():
    """hub's downstream VNI routes leave vxlan48, hub's L3VNI device, from its
    local address 10.10.10.1, not from the link's 10.0.0.1."""
    tgen = _skip_on_failure()
    _check_vrf_device(
        tgen.gears["r1"], "hub", "tenant", "vxlan48", tgen.gears["r2"], "10.10.10.1"
    )


def test_ipv4_underlay_second_device():
    """blue's routes leave vxlan49 from its own local address 10.10.11.1,
    while hub's leave vxlan48 from 10.10.10.1."""
    tgen = _skip_on_failure()
    _check_vrf_device(
        tgen.gears["r1"], "blue", "tenant-b", "vxlan49", tgen.gears["r2"], "10.10.11.1"
    )


def test_ipv6_underlay_vrf_l3vni():
    """On the IPv6 underlay hub's routes leave vxlan48 from 2001:db8:ff::4,
    not from the link's 2001:db8:45::4."""
    tgen = _skip_on_failure()
    _check_vrf_device(
        tgen.gears["r4"], "hub", "tenant", "vxlan48", tgen.gears["r5"], "2001:db8:ff::4"
    )


# static routes of r1's hub whose gateway only the downstream VNI route of
# tenant reaches, and an address each one covers
RECURSIVE = {
    "198.51.100.0/24": ("203.0.120.1", "198.51.100.1"),
    "2001:db8:130::/64": ("2001:db8:120::1", "2001:db8:130::1"),
}


def _resolvers(router, vrf, prefix):
    """zebra's static route prefix in vrf: the nexthops its gateway resolved
    to, with interface, active, tunnel source and its status. None without
    the route."""
    family = "ipv6" if ":" in prefix else "ip"
    output = router.vtysh_cmd(
        "show %s route vrf %s %s json" % (family, vrf, prefix), isjson=True
    )
    for route in output.get(prefix, []):
        if route.get("protocol") != "static":
            continue
        logger.info("%s: zebra route %s in %s: %s", router.name, prefix, vrf, route)
        return [
            {
                "interfaceName": nh.get("interfaceName"),
                "active": nh.get("active", False),
                "tunnelSource": nh.get("tunnelSource"),
                "tunnelSourceStatus": nh.get("tunnelSourceStatus"),
            }
            for nh in route.get("nexthops", [])
            if nh.get("resolver")
        ]
    return None


def test_route_resolving_through_dvni_route():
    """A static route of hub resolves through hub's downstream VNI route:
    it leaves vxlan48 with the outer source of that route, 10.10.10.1."""
    tgen = _skip_on_failure()
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    routes = [
        {"prefix": prefix, "gateway": [{"address": gateway}]}
        for prefix, (gateway, _) in sorted(RECURSIVE.items())
    ]
    content = {
        VRF_LIST: [{"name": "hub", "frr-static:static-routes": {"route": routes}}]
    }
    edits_ok(r1, [("merge", vrf_xpath("hub"), content)])
    expected = [
        {
            "interfaceName": "vxlan48",
            "active": True,
            "tunnelSource": "10.10.10.1",
            "tunnelSourceStatus": "set",
        }
    ]
    for prefix, (_, host) in sorted(RECURSIVE.items()):
        test_func = partial(_resolvers, r1, "hub", prefix)
        _, result = topotest.run_and_expect(test_func, expected, count=60, wait=1)
        message = "r1: route %s in hub resolves to %s, expected %s"
        assert result == expected, message % (prefix, result, expected)
        _expect_outer_source(r1, "hub", host, r2, "10.10.10.1")
    edits_ok(r1, [("remove", vrf_xpath("hub", "/frr-static:static-routes"), None)])


def test_device_without_local_address():
    """green's device vxlan50 has no local address: the routes carry no
    tunnel source, zebra shows why, and the kernel's choice (the link's
    address) is what goes out."""
    tgen = _skip_on_failure()
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    prefix4, host4, prefix6, host6 = TENANT["tenant-c"]
    for prefix, host in ((prefix4, host4), (prefix6, host6)):
        _expect_active_device(r1, "green", prefix, "vxlan50")
        _expect_tunnel_source(r1, "green", prefix, True, None, "no-local-address")
        _expect_outer_source(r1, "green", host, r2, "10.0.0.1")


def test_l3vni_without_single_vxlan_device():
    """hub3's L3VNI has a traditional device and no SVD, and no L3VNI of r3
    lends one: its downstream VNI routes stay inactive, r3's SVD is not
    used for them."""
    tgen = _skip_on_failure()
    r3 = tgen.gears["r3"]
    prefix4, _, prefix6, _ = TENANT["tenant"]
    for prefix in (prefix4, prefix6):
        _expect_tunnel_source(r3, "hub3", prefix, False, None, "no-device")


def _uptime(router, vrf, prefix):
    """How long zebra has had the BGP route, in seconds: a route bgpd sends
    again starts from zero."""
    family = "ipv6" if ":" in prefix else "ip"
    output = router.vtysh_cmd(
        "show %s route vrf %s %s json" % (family, vrf, prefix), isjson=True
    )
    for route in output.get(prefix, []):
        if route.get("protocol") == "bgp":
            hours, minutes, seconds = route["uptime"].split(":")
            return int(hours) * 3600 + int(minutes) * 60 + int(seconds)
    return None


def _after_event(commands, edits, vrfs, active, source, status):
    """Run commands and edits on r3, which change its devices or L3VNIs and
    nothing bgpd sends for vrfs: the routes of tenant in each of vrfs
    follow (active through vxlan48 from source, or inactive with status),
    and are still the routes zebra had before."""
    tgen = _skip_on_failure()
    r3 = tgen.gears["r3"]
    prefix4, _, prefix6, _ = TENANT["tenant"]
    before = {
        (vrf, prefix): _uptime(r3, vrf, prefix)
        for vrf in vrfs
        for prefix in (prefix4, prefix6)
    }
    _run(r3, commands)
    if edits:
        edits_ok(r3, edits)
    for (vrf, prefix), was in sorted(before.items()):
        if active:
            _expect_active_device(r3, vrf, prefix, "vxlan48")
            _expect_tunnel_source(r3, vrf, prefix, True, source, "set")
        else:
            _expect_tunnel_source(r3, vrf, prefix, False, None, status)
        after = _uptime(r3, vrf, prefix)
        assert (
            after >= was
        ), "r3: route %s in %s was sent again (up %ss, was up %ss)" % (
            prefix,
            vrf,
            after,
            was,
        )


def test_vrf_without_l3vni_one_device():
    """t2 has no L3VNI and no L3VNI of r3 lends a device to its leaked
    routes: they stay inactive and say why, r3's only SVD is not taken."""
    tgen = _skip_on_failure()
    r3 = tgen.gears["r3"]
    prefix4, _, prefix6, _ = TENANT["tenant"]
    for prefix in (prefix4, prefix6):
        _expect_tunnel_source(r3, "t2", prefix, False, None, "no-device")


SECOND_SVD = (
    "ip link add vxlan51 type vxlan dstport 4793 local 10.10.10.3 "
    "nolearning external ttl 64"
)


def test_vrf_without_l3vni_two_devices():
    """A second SVD comes up on r3 and goes again: t2's routes stay
    inactive, no device is guessed."""
    _after_event(
        [SECOND_SVD, "ip link set dev vxlan51 up"],
        None,
        ["t2"],
        False,
        None,
        "no-device",
    )
    _after_event(["ip link del dev vxlan51"], None, ["t2"], False, None, "no-device")


def test_label_l3vni_lends_its_device():
    """The VNI of hub3's routes, 3000, becomes an L3VNI of r3 (VRF y3) on
    vxlan48: hub3's routes and t2's leaked ones leave vxlan48, the device
    of that L3VNI, from its local address."""
    tgen = _skip_on_failure()
    _vrf(tgen.gears["r3"], "y3", 1005)
    content = {
        "frr-services:l3vpn": {"domain": [{"name": "dc", "evpn": {"l3vni": 3000}}]},
        "frr-bgp:bgp": {"autonomous-system": 65000, "router-id": "10.0.0.3"},
    }
    _after_event(
        [
            "bridge vlan add vid 601 dev br48 self",
            "bridge vlan add dev vxlan48 vid 601",
            "bridge vlan add dev vxlan48 vid 601 tunnel_info id 3000",
            "ip link add link br48 name vlan601 type vlan id 601",
            "ip link set dev vlan601 master y3",
            "ip link set dev vlan601 up",
        ],
        [typed_merge(tgen.gears["r3"], "y3", content)],
        ["hub3", "t2"],
        True,
        "10.10.10.3",
        None,
    )
    _check_vrf_device(
        tgen.gears["r3"], "t2", "tenant", "vxlan48", tgen.gears["r2"], "10.10.10.3"
    )


def test_local_address_change():
    """A new local address of vxlan48 at run time: hub3's and t2's routes
    leave from it, without bgpd sending them again."""
    tgen = _skip_on_failure()
    _run(tgen.gears["r3"], ["ip address add 10.10.13.3/32 dev lo"])
    _after_event(
        ["ip link set dev vxlan48 type vxlan local 10.10.13.3"],
        None,
        ["hub3", "t2"],
        True,
        "10.10.13.3",
        None,
    )
    _check_vrf_device(
        tgen.gears["r3"], "t2", "tenant", "vxlan48", tgen.gears["r2"], "10.10.13.3"
    )


def _zebra_log(router):
    return router.net.getLog("log", "zebra") or ""


def _route_updates(router, prefix, change, done):
    """The times zebra hands the route prefix to the dataplane while
    change() runs, until done() holds: its "Updating route" debug lines."""
    router.vtysh_cmd("debug zebra rib")
    since = len(_zebra_log(router))
    try:
        change()
        _, result = topotest.run_and_expect(done, True, count=60, wait=1)
        assert result, "%s: the change did not reach zebra" % router.name
    finally:
        router.vtysh_cmd("no debug zebra rib")
    return [
        line
        for line in _zebra_log(router)[since:].splitlines()
        if ")%s: Updating route" % prefix in line
    ]


def _sources_are(router, vrfs, source):
    prefix4, _, prefix6, _ = TENANT["tenant"]
    expected = [{"active": True, "tunnelSource": source, "tunnelSourceStatus": "set"}]
    return all(
        _tunnel_source(router, vrf, prefix) == expected
        for vrf in vrfs
        for prefix in (prefix4, prefix6)
    )


def test_unlabelled_route_kept_on_device_change():
    """vxlan48 gets its first local address back: the downstream VNI routes
    of hub3 and t2 follow, and t2's route without a label, which nothing of
    that changes, is not handed to the dataplane again. zebra's own debug
    line is read, not the kernel's view: the kernel ignores an IPv4 route
    replaced by an equal one, and only zebra tells it was sent."""
    tgen = _skip_on_failure()
    r3 = tgen.gears["r3"]
    prefix = PLAIN + "/32"
    test_func = partial(_active_device, r3, "t2", prefix)
    _, result = topotest.run_and_expect(test_func, ["plain"], count=60, wait=1)
    assert result == ["plain"], "r3: t2 has no route %s through plain: %s" % (
        prefix,
        result,
    )
    updates = _route_updates(
        r3,
        prefix,
        lambda: _run(r3, ["ip link set dev vxlan48 type vxlan local 10.10.10.3"]),
        partial(_sources_are, r3, ["hub3", "t2"], "10.10.10.3"),
    )
    assert not updates, "r3: zebra sent t2's route %s again: %s" % (prefix, updates)


def test_label_l3vni_down():
    """That L3VNI goes down, vxlan48 stays up: hub3's and t2's routes keep
    no device an earlier choice made."""
    _after_event(
        ["ip link set dev vlan601 down"], None, ["hub3", "t2"], False, None, "no-device"
    )


def _next_hop_state(router, vni, device, vtep):
    """The next hops and the router MACs zebra has for the L3VNI vni, and what
    the kernel has for vtep on its VXLAN device: neighbors and MAC addresses."""
    state = {}
    for what in ("next-hops", "rmac"):
        output = router.vtysh_cmd("show evpn %s vni %d json" % (what, vni), isjson=True)
        state[what] = sorted(k for k, v in output.items() if isinstance(v, dict))
    for what, command in (("neighbors", "ip -j neigh"), ("fdb", "bridge -j fdb")):
        output = router.cmd_raises("%s show dev %s" % (command, device))
        entries = json.loads(output) if output.strip() else []
        state[what] = sorted(
            entry.get("lladdr") or entry.get("mac")
            for entry in entries
            if entry.get("dst") == vtep
        )
    return state


def test_next_hop_goes_with_its_last_route():
    """blue does not import tenant-b any more. The next hop of its routes and
    the router MAC were with blue's L3VNI as long as the routes were, and go
    with the last one, from the kernel too. hub's stay."""
    tgen = _skip_on_failure()
    r1 = tgen.gears["r1"]
    blue = partial(_next_hop_state, r1, 2000, "vxlan49", "10.10.11.2")
    hub = partial(_next_hop_state, r1, 1000, "vxlan48", "10.10.10.2")
    hub_before = hub()
    for state in (blue(), hub_before):
        assert all(state.values()), "r1 without a next hop: %s" % state

    target = (
        "/frr-services:l3vpn/domain[name='dc']/evpn/route-target/import"
        "/as2[global-admin='65000'][local-admin='3001']"
    )
    edits_ok(r1, [("delete", vrf_xpath("blue", target), None)])
    prefix4, _, prefix6, _ = TENANT["tenant-b"]
    for prefix in (prefix4, prefix6):
        test_func = partial(_zebra_nexthops, r1, "blue", prefix)
        _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
        assert result is None, "%s is still in blue: %s" % (prefix, result)

    expected = {"next-hops": [], "rmac": [], "neighbors": [], "fdb": []}
    _, result = topotest.run_and_expect(blue, expected, count=30, wait=1)
    assert result == expected, "blue's L3VNI keeps %s" % result
    assert hub() == hub_before


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
