#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The export-policy of a tenant judges each IP prefix route that the tenant
originates: those of its own routes, the default route of originate-default-route
and the subnet of a bridge domain. "evpn gateway-ip" gives such a route its
gateway IP, whatever gateway-ip says. A route with a gateway IP has no Router's MAC
beside it (RFC 9136 Table 1), one without has that of fw1. See wan_default_common.py
for the topology, fw1 is FRR as the firewall. No packets here.
"""

import os
import re
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.policy_statements import (
    ROOT,
    at_prefix_list,
    at_statement,
    entry,
    policy,
    prefix_list,
    statement,
    written,
)
from lib import topotest
from lib.mgmt_edit import SERVICES, edits_ok, edits_refused, vrf_xpath
from lib.topogen import get_topogen

from wan_default_common import (
    DEFAULT,
    FAMILIES,
    FIREWALLS,
    FLOATING,
    VTEP,
    firewall_vtep,
    paths,
    restart,
    start,
    stop,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

DOMAIN = "/domain[name='dc']/evpn"
EVPN = vrf_xpath("T10", "/frr-services:l3vpn" + DOMAIN)
PREFIX_ROUTES = EVPN + "/ip-prefix-routes"
STATIC = vrf_xpath("T10", "/frr-static:static-routes")
BRIDGE_DOMAIN = SERVICES + "/vpls[name='bd100']" + DOMAIN
SUBNET_FLAG = BRIDGE_DOMAIN + "/advertise-subnet-prefix-route"

L3VNI = 4001
SUBNET = {"ipv4": "10.0.100.0/24", "ipv6": "2001:db8:100::/64"}
OTHER = {"ipv4": "10.0.100.99", "ipv6": "2001:db8:100::99"}
NONE = dict.fromkeys(FAMILIES)
NEEDS = "the policy has no IP prefix route to judge"


def setup_module(mod):
    "Sets up the pytest environment"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = start(mod, FIREWALLS, firewall_vtep)
    edits_ok(tgen.gears["fw1"], _maps())


def teardown_module(_mod):
    "Teardown the pytest environment"
    stop()


#
# the configuration
#


def _gateway(address):
    "The entry that accepts every route with the gateway IP address."
    return entry(10, {}, {"evpn": {"gateway-ip": address}})


def _named(name, family, *entries):
    return statement(name + family[-1], *entries, default="reject")


def _maps():
    """The maps, one of each name for a family: GATEWAY sets the floating address as
    gateway IP, PLAIN sets nothing, LIST permits the subnet of bd100 alone."""
    made = []
    for family in FAMILIES:
        name = "LIST" + family[-1]
        made += [
            _named("GATEWAY", family, _gateway(FLOATING[family])),
            _named("PLAIN", family, entry(10, {})),
            _named("LIST", family, entry(10, {"prefix-list": name})),
            prefix_list(name, SUBNET[family]),
        ]
    return [written(each) for each in made]


def _advertises(route_map=None, **leaves):
    """The edits that give ip-prefix-routes of T10 these leaves in both families and no
    other, route_map with the number of the family behind it."""
    data = {}
    for family in FAMILIES:
        data[family] = {name.replace("_", "-"): value for name, value in leaves.items()}
        if route_map:
            data[family]["export-policy"] = [route_map + family[-1]]
    return [
        ("remove", PREFIX_ROUTES, None),
        ("merge", PREFIX_ROUTES, {"frr-services:ip-prefix-routes": data}),
    ]


def _static_default(present):
    "The edits for fw1's own default routes, to the router in the WAN."
    if not present:
        return [("remove", STATIC, None)]
    routes = [
        {"prefix": net, "gateway": [{"address": router}]}
        for net, router in (("0.0.0.0/0", "203.0.113.1"), ("::/0", "2001:db8:113::1"))
    ]
    return [("merge", STATIC, {"frr-static:static-routes": {"route": routes}})]


def _subnet(value):
    "The edits for the subnet of bd100 as IP prefix routes."
    if value is None:
        return [("remove", SUBNET_FLAG, None)]
    return [
        ("merge", SUBNET_FLAG, {"frr-services:advertise-subnet-prefix-route": value})
    ]


@pytest.fixture(name="fw1")
def fixture_fw1():
    "fw1, afterwards with its static default routes and nothing advertised."
    fw1 = get_topogen().gears["fw1"]
    yield fw1
    edits_ok(
        fw1,
        _advertises(originate_default_route="disable")
        + _subnet(None)
        + _static_default(True)
        + _maps(),
    )


#
# the routes
#


def _router_mac(path):
    "The Router's MAC among the extended communities of path, None without one."
    said = path.get("extendedCommunity", {}).get("string", "")
    macs = re.findall(r"Rmac:(\S+)", said)
    assert len(macs) <= 1, "more than one Router's MAC: " + said
    return macs[0] if macs else None


def _routes(since=0):
    """{family: {prefix: (gateway IP, Router's MAC)}} of fw1's IP prefix routes at the
    spine, those that it got after the time since."""
    spine = get_topogen().gears["spine"]
    table = spine.vtysh_cmd(
        "show bgp l2vpn evpn route detail type prefix json", isjson=True
    )
    out = {family: {} for family in FAMILIES}
    for routes in table.values():
        if not isinstance(routes, dict):
            continue
        for prefix, route in routes.items():
            if not prefix.startswith("[5]"):
                continue
            # [5]:[tag]:[length]:[address]
            length, address = prefix[1:-1].split("]:[")[2:4]
            family = "ipv6" if ":" in address else "ipv4"
            for path in paths(route):
                if (
                    path["nexthops"][0]["ip"] == VTEP["fw1"]
                    and path["lastUpdate"]["epoch"] > since
                ):
                    out[family]["%s/%s" % (address, length)] = (
                        path.get("gatewayIP"),
                        _router_mac(path),
                    )
    return out


def _expect(default=None, subnet=None, since=0):
    """fw1's IP prefix routes at the spine are its default routes, with the gateway IPs
    default ({family: address or None}), and the subnets, with those of subnet. None:
    there is no such route. A route has either a gateway IP or the Router's MAC of the
    tenant. since: they came after that time."""
    fw1 = get_topogen().gears["fw1"]
    router_mac = fw1.vtysh_cmd("show evpn vni %d json" % L3VNI, isjson=True)[
        "routerMac"
    ]
    wanted = {family: {} for family in FAMILIES}
    for prefixes, gateways in ((DEFAULT, default), (SUBNET, subnet)):
        for family in FAMILIES if gateways else ():
            gateway = gateways[family]
            wanted[family][prefixes[family]] = (
                gateway,
                None if gateway else router_mac,
            )
    ok, got = topotest.run_and_expect(lambda: _routes(since), wanted, count=60, wait=1)
    assert ok, "fw1's IP prefix routes are %s, not %s" % (got, wanted)


#
# the gateway IP
#


@pytest.mark.parametrize("gateway_ip", ["enable", "disable", "unset"])
@pytest.mark.parametrize("route_map", ["GATEWAY", "PLAIN"])
@pytest.mark.parametrize("source", ["static", "originated"])
def test_gateway_ip_and_the_map(fw1, source, route_map, gateway_ip):
    """The gateway IP that the map sets counts whatever gateway-ip says. Without one,
    and with gateway-ip enable, a static route has its own next hop, and an originated
    one has none."""
    leaves = {"advertise": "enable"}
    if gateway_ip != "unset":
        leaves["gateway_ip"] = gateway_ip
    if source == "originated":
        leaves["originate_default_route"] = "enable"
    edits_ok(
        fw1, _static_default(source == "static") + _advertises(route_map, **leaves)
    )
    wanted = NONE
    if route_map == "GATEWAY":
        wanted = FLOATING
    elif gateway_ip == "enable" and source == "static":
        wanted = {"ipv4": "203.0.113.1", "ipv6": "2001:db8:113::1"}
    _expect(default=wanted)


# what no map of a tenant's export sets, by the family of its binding
REFUSED = [
    (
        "ipv4",
        {"next-hop": {"ipv4-address": FLOATING["ipv4"]}},
        "Use evpn gateway-ip for the gateway of the route.",
    ),
    (
        "ipv6",
        {"next-hop": {"ipv6-global": FLOATING["ipv6"]}},
        "Use evpn gateway-ip for the gateway of the route.",
    ),
    (
        "ipv4",
        {"evpn": {"gateway-ip": FLOATING["ipv6"]}},
        "The gateway IP is of the other family than the IPv4 prefixes of this binding.",
    ),
    (
        "ipv6",
        {"evpn": {"gateway-ip": FLOATING["ipv4"]}},
        "The gateway IP is of the other family than the IPv6 prefixes of this binding.",
    ),
]


@pytest.mark.parametrize(
    "family,action,message",
    REFUSED,
    ids=["next-hop-4", "next-hop-6", "other-family-4", "other-family-6"],
)
def test_map_refused(fw1, family, action, message):
    """A next hop, which is always this VTEP, and a gateway IP of the other family are
    refused where a tenant's export binds the map. The routes stay as they are."""
    leaves = {"advertise": "enable", "originate_default_route": "enable"}
    edits_ok(fw1, _static_default(False) + _advertises("GATEWAY", **leaves))
    _expect(default=FLOATING)
    changed = _named("GATEWAY", family, entry(10, {}, action))
    edits_refused(
        fw1,
        [written(changed)],
        message,
        [ROOT],
        lambda: _expect(default=FLOATING),
    )


def test_gateway_ip_edited(fw1):
    "Another address in the map reaches the originated route, and so does its end."
    edits_ok(
        fw1,
        _static_default(False)
        + _advertises("GATEWAY", advertise="enable", originate_default_route="enable"),
    )
    _expect(default=FLOATING)
    maps = [_named("GATEWAY", family, _gateway(OTHER[family])) for family in FAMILIES]
    edits_ok(fw1, [("merge", ROOT, policy(*maps))])
    _expect(default=OTHER)
    edits_ok(
        fw1,
        [
            (
                "remove",
                at_statement("GATEWAY" + family[-1], 10) + "/action/evpn/gateway-ip",
                None,
            )
            for family in FAMILIES
        ],
    )
    _expect(default=NONE)


#
# permit and deny
#


def _warnings(fw1):
    "How often bgpd told that the map takes the default route of each family away."
    text = fw1.run("cat %s/bgpd.log" % fw1.gearlogdir)
    return {
        family: sum(
            "originate-default-route is enabled" in line
            and "export-policy LIST%s rejects %s:" % (family[-1], DEFAULT[family])
            in line
            for line in text.splitlines()
        )
        for family in FAMILIES
    }


def test_map_denies(fw1):
    """A map that permits a list takes the originated default route away, which the log
    tells, and leaves the subnet. The default route comes with a new entry of the list,
    and with the end of the map."""
    leaves = {"advertise": "enable", "originate_default_route": "enable"}
    edits_ok(fw1, _static_default(False) + _subnet("enable") + _advertises(**leaves))
    _expect(default=NONE, subnet=NONE)
    before = _warnings(fw1)
    edits_ok(fw1, _advertises("LIST", **leaves))
    _expect(subnet=NONE)
    after = _warnings(fw1)
    assert all(after[family] > before[family] for family in FAMILIES), (
        "bgpd does not tell that the map takes the default route away: %s" % after
    )

    listed = [
        (
            "merge",
            ROOT,
            policy(
                *[
                    prefix_list("LIST" + family[-1], DEFAULT[family])
                    for family in FAMILIES
                ]
            ),
        )
    ]
    edits_ok(fw1, listed)
    _expect(default=NONE, subnet=NONE)
    edits_ok(
        fw1,
        [
            (
                "remove",
                at_prefix_list("LIST" + family[-1], DEFAULT[family]),
                None,
            )
            for family in FAMILIES
        ],
    )
    _expect(subnet=NONE)
    edits_ok(fw1, _advertises(**leaves))
    _expect(default=NONE, subnet=NONE)


#
# a map without "advertise"
#


@pytest.mark.parametrize("advertise", ["disable", "unset"])
def test_default_route_alone(fw1, advertise):
    """The whole export of a firewall: the originated default route with the floating
    address as gateway IP. Its static default route stays in the tenant, and so do all
    other routes of it."""
    leaves = {"originate_default_route": "enable"}
    if advertise != "unset":
        leaves["advertise"] = advertise
    edits_ok(fw1, _advertises("GATEWAY", **leaves))
    _expect(default=FLOATING)
    # on with every route, and off again: the map stays
    edits_ok(fw1, _advertises("GATEWAY", **dict(leaves, advertise="enable")))
    _expect(default=FLOATING)
    edits_ok(fw1, _advertises("GATEWAY", **leaves))
    _expect(default=FLOATING)
    edits_ok(fw1, _advertises(**leaves))
    _expect(default=NONE)


@pytest.mark.parametrize("route_map", ["GATEWAY", "LIST"])
def test_restart_of_bgpd(fw1, route_map):
    """bgpd starts with the default route, the subnet and the map in its configuration.
    What it advertises then is what the map gives, and what the map denies does not
    come: the log tells it for the default route."""
    leaves = {"originate_default_route": "enable"}
    wanted = {"subnet": NONE}
    if route_map == "GATEWAY":
        wanted = {"default": FLOATING, "subnet": FLOATING}
    edits_ok(fw1, _subnet("enable") + _advertises(route_map, **leaves))
    _expect(**wanted)
    before, since = _warnings(fw1), int(time.time())
    restart(get_topogen(), "fw1", "bgpd")
    _expect(since=since, **wanted)
    after = _warnings(fw1)
    for family in FAMILIES:
        assert (after[family] > before[family]) == (
            route_map == "LIST"
        ), "the warnings about the %s default route: %s before, %s after" % (
            family,
            before,
            after,
        )


def test_subnet_alone(fw1):
    "The map has the subnet of the bridge domain alone to judge."
    edits_ok(fw1, _subnet("enable") + _advertises("GATEWAY"))
    _expect(subnet=FLOATING)
    edits_ok(fw1, _advertises("LIST"))
    _expect(subnet=NONE)
    in_front = [
        written(
            _named(
                "LIST",
                family,
                entry(5, {}, "reject"),
                entry(10, {"prefix-list": "LIST" + family[-1]}),
            )
        )
        for family in FAMILIES
    ]
    edits_ok(fw1, in_front)
    _expect()
    edits_ok(
        fw1,
        [("remove", at_statement("LIST" + family[-1], 5), None) for family in FAMILIES],
    )
    _expect(subnet=NONE)


def test_map_without_a_route_to_judge(fw1):
    """export-policy needs one of advertise, originate-default-route and a subnet of
    a bridge domain of the tenant. The last one that goes is refused as the map is."""
    roots = [EVPN, BRIDGE_DOMAIN]
    edits_refused(fw1, _advertises("GATEWAY"), NEEDS, roots)
    edits_ok(fw1, _subnet("enable") + _advertises("GATEWAY"))
    edits_refused(fw1, _subnet("disable"), NEEDS, roots)
    edits_refused(fw1, _subnet(None), NEEDS, roots)
    edits_ok(
        fw1, _subnet(None) + _advertises("GATEWAY", originate_default_route="enable")
    )
    edits_refused(
        fw1, _advertises("GATEWAY", originate_default_route="disable"), NEEDS, roots
    )
    _expect(default=FLOATING)
    # what shapes the tenant's own routes needs them
    edits_refused(
        fw1,
        _advertises("GATEWAY", originate_default_route="enable", gateway_ip="enable"),
        "write advertise enable in the family",
        roots,
    )


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
