#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The next hop and the router MAC of a tenant's EVPN routes, over everything
that makes zebra replace a route by one through the same VTEP.

pe1 has the routes of pe2 in two tenants: red with a VXLAN device for its
L3VNI, blue with its L3VNI on a single VXLAN device. A route is replaced when
the sender changes an attribute, when bgpd comes back from a restart, and
when the L3VNI was down for so short a time that bgpd never took the route
away. After each of them pe1's kernel has the route, the next hop as a
neighbor and the router MAC on the VXLAN device, and a host behind pe1
reaches one behind pe2. A static route of pe1 beside such a route, resolved
through another one of pe2, changes nothing of this.

A test that finds a tenant without its next hop, because an earlier one
failed, has pe2 withdraw the routes and advertise them again first.
"""

import functools
import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib import policy_model
from lib.common_config import (
    kill_router_daemons,
    required_linux_kernel_version,
    start_router_daemons,
)
from lib.mgmt_edit import (
    config_loads_ok,
    edit_ok,
    edits_ok,
    typed_merge,
    vrf_entry,
    vrf_xpath,
)
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn]

PES = ("pe1", "pe2")
TENANTS = {
    "red": {"vni": 500, "table": 1001, "vxlan": "vx500", "svi": "br500"},
    "blue": {"vni": 600, "table": 1002, "vxlan": "svd", "svi": "svi600"},
}
VTEP = {"red": "10.0.0.2", "blue": "10.0.1.2"}
BLUE_VLAN = 60
RMAP = policy_model.ROUTE_MAPS
both_tenants = pytest.mark.parametrize("tenant", sorted(TENANTS, reverse=True))


def build_topo(tgen):
    for name in PES:
        tgen.add_router(name)
    tgen.add_link(tgen.gears["pe1"], tgen.gears["pe2"], "pe1-eth0", "pe2-eth0")
    for name in PES:
        number = int(name[2:])
        for tenant in TENANTS:
            host = "h%d%s" % (number, tenant)
            tgen.add_host(
                host,
                "10.100.%d.2/24" % number,
                "via 10.100.%d.1" % number,
            )
            tgen.add_link(
                tgen.gears[name], tgen.gears[host], "%s-%s" % (name, tenant), "eth0"
            )


def _prefix(number):
    return "10.100.%d.0/24" % number


def _rmac(tenant, number, last=0):
    return "00:00:5e:00:%d:%02x" % (53 if tenant == "red" else 54, number + last)


def _vxlan_lines(pe, tenant):
    "The commands that make the VXLAN device of tenant"
    number = int(pe.name[2:])
    if tenant == "red":
        return [
            "ip link add vx500 type vxlan id 500 dstport 4789 local 10.0.0.%d nolearning"
            % number,
            "ip link set vx500 master br500 addrgenmode none",
            "bridge link set dev vx500 learning off",
            "ip link set vx500 up",
        ]
    return [
        "ip link add svd type vxlan dstport 4790 local 10.0.1.%d nolearning external"
        % number,
        "ip link set svd master brs addrgenmode none",
        "bridge link set dev svd vlan_tunnel on learning off",
        "bridge vlan del vid 1 dev svd",
        "bridge vlan add vid %d dev svd" % BLUE_VLAN,
        "bridge vlan add vid %d dev svd tunnel_info id 600" % BLUE_VLAN,
        "ip link set svd up",
    ]


def _at_once(pe, lines):
    "The commands of lines in one shell, nothing of the test between them"
    pe.cmd_raises(" && ".join(lines))


def _linux(pe):
    number = int(pe.name[2:])
    lines = ["sysctl -w net.ipv4.ip_forward=1"]
    for tenant, data in TENANTS.items():
        port = "%s-%s" % (pe.name, tenant)
        lines += [
            "ip link add %s type vrf table %d" % (tenant, data["table"]),
            "ip link set %s up" % tenant,
            "ip link set %s master %s up" % (port, tenant),
        ]
    red, blue = _rmac("red", number), _rmac("blue", number)
    lines += [
        "ip link add br500 address %s type bridge stp_state 0" % red,
        "ip link set br500 addrgenmode none",
        "ip link set br500 master red",
        "ip link set br500 up",
        "ip link add brs address %s type bridge stp_state 0 vlan_filtering 1" % blue,
        "ip link set brs addrgenmode none",
        "ip link set brs up",
        "bridge vlan add vid %d dev brs self" % BLUE_VLAN,
        "ip link add link brs name svi600 address %s type vlan id %d"
        % (blue, BLUE_VLAN),
        "ip link set svi600 addrgenmode none",
        "ip link set svi600 master blue",
        "ip link set svi600 up",
    ]
    _at_once(pe, lines + _vxlan_lines(pe, "red") + _vxlan_lines(pe, "blue"))


def setup_module(mod):
    if not topotest.platform_has_vrf() or not topotest.platform_has_evpn():
        pytest.skip("platform does not support VRF or EVPN")
    if required_linux_kernel_version("5.15") is not True:
        pytest.skip("Linux kernel >= 5.15 is required")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for name in PES:
        _linux(tgen.gears[name])
        tgen.gears[name].load_frr_config(os.path.join(CWD, name, "frr.conf"))
    for tenant in TENANTS:
        for number in (3, 4):
            tgen.gears["h2%s" % tenant].cmd_raises(
                "ip addr add 10.100.%d.2/24 dev eth0" % number
            )
    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


def _json(node, command):
    out = node.cmd_raises(command).strip()
    return json.loads(out) if out else []


def _show(pe, command):
    "The JSON object pe answers command with, empty if it has none"
    out = pe.vtysh_cmd(command + " json")
    assert "Unknown command" not in out, out
    try:
        shown = json.loads(out)
    except ValueError:
        return {}
    return shown if isinstance(shown, dict) else {}


def _expect(func, want, what, count=60):
    ok, got = topotest.run_and_expect(func, want, count=count, wait=1)
    assert ok, "%s: %s, not %s" % (what, got, want)


def _neighbor(pe1, device, address):
    "The MAC address pe1's kernel has for address on device, None if it has none"
    for entry in _json(pe1, "ip -j neigh show dev %s" % device):
        if entry["dst"] == address:
            return entry.get("lladdr")
    return None


def _forwarding(tenant, numbers):
    """What pe1's kernel has for the routes of tenant through pe2, and the
    prefixes of numbers in which h1 reaches a host"""
    tgen = get_topogen()
    pe1, data = tgen.gears["pe1"], TENANTS[tenant]
    host = tgen.gears["h1%s" % tenant]
    routes = _json(pe1, "ip -j route show table %d proto bgp" % data["table"])
    state = {
        "routes": sorted(route["dst"] for route in routes),
        "next hop": _neighbor(pe1, data["svi"], VTEP[tenant]),
        "router MAC": [
            entry["mac"]
            for entry in _json(pe1, "bridge -j fdb show dev %s" % data["vxlan"])
            if entry.get("dst") == VTEP[tenant] and "master" not in entry
        ],
        "reached": [
            number
            for number in numbers
            if " 0% packet loss" in host.cmd("ping -c 1 -W 1 10.100.%d.2" % number)
        ],
    }
    if tenant == "blue":
        state["next hop on the single device"] = _neighbor(pe1, "svd", VTEP[tenant])
    return state


def _wanted(tenant, numbers, static=()):
    """What _forwarding() has to say with pe2's routes of numbers in the
    kernel, and pe1's static routes to the prefixes of static"""
    pe2 = get_topogen().gears["pe2"]
    svi = TENANTS[tenant]["svi"]
    mac = pe2.cmd_raises("cat /sys/class/net/%s/address" % svi).strip()
    want = {
        "routes": [_prefix(number) for number in numbers],
        "next hop": mac,
        "router MAC": [mac],
        "reached": list(numbers) + list(static),
    }
    if tenant == "blue":
        want["next hop on the single device"] = mac
    return want


def _forwards(tenant, what, numbers=(2,), reads=3, count=30, static=()):
    "pe1 forwards to pe2 for tenant, in reads looks one after the other"
    want = _wanted(tenant, numbers, static)
    good = []

    def look():
        state = _forwarding(tenant, tuple(numbers) + tuple(static))
        if state != want:
            good.clear()
            return state
        good.append(state)
        return want if len(good) >= reads else "%d good looks" % len(good)

    _expect(look, want, "%s, %s" % (tenant, what), count=count + reads)


def _networks(numbers, tenant, there):
    "pe2 advertises the prefixes of numbers in tenant, or no longer"
    pe2 = get_topogen().gears["pe2"]
    path = "/frr-bgp:bgp/address-family/ipv4-unicast/network[prefix='%s']"
    if there:
        networks = [
            {"prefix": _prefix(number), "route-map": "%s-%d" % (tenant, number)}
            for number in numbers
        ]
        unicast = {"address-family": {"ipv4-unicast": {"network": networks}}}
        edits_ok(pe2, [typed_merge(pe2, tenant, {"frr-bgp:bgp": unicast})])
    else:
        edits_ok(
            pe2,
            [("delete", vrf_xpath(tenant, path % _prefix(n)), None) for n in numbers],
        )


def _routes(tenant):
    return _forwarding(tenant, ())["routes"]


def _start(tenant):
    "Before a trigger: tenant has the one route of pe2 and forwards"
    tgen = get_topogen()
    for name in PES:
        assert not tgen.gears[name].check_router_running()
    if topotest.run_and_expect(
        lambda: _forwarding(tenant, (2,)) == _wanted(tenant, (2,)),
        True,
        count=5,
        wait=1,
    )[0]:
        return tgen.gears["pe1"], tgen.gears["pe2"]
    pe1, pe2 = tgen.gears["pe1"], tgen.gears["pe2"]
    _networks((2,), tenant, False)
    # the RIB too: a route that comes back before it left is a replaced one
    _expect(
        lambda: (_metric(pe1, tenant, 2), _routes(tenant)),
        (None, []),
        "%s, all withdrawn" % tenant,
    )
    _networks((2,), tenant, True)
    _forwards(tenant, "advertised again", count=60)
    return pe1, pe2


def _set(pe2, tenant, number, action, value):
    "pe2 sends its route of number in tenant with the value of action"
    entry = policy_model.entry(
        10, "permit", actions=[policy_model.change(action, value)]
    )
    name = "%s-%d" % (tenant, number)
    route_map = {"route-map": [policy_model.route_map(name, entry)]}
    edit_ok(pe2, "merge", RMAP, {policy_model.ROUTE_MAP: route_map})


def _metric(pe1, tenant, number):
    "The metric of the route zebra has selected"
    shown = _show(pe1, "show ip route vrf %s %s" % (tenant, _prefix(number)))
    for route in shown.get(_prefix(number), []):
        if route.get("selected"):
            return route["metric"]
    return None


def _change_metric(pe1, pe2, tenant, number, metric):
    value = {"value": metric}
    _set(pe2, tenant, number, "frr-route-map:set-metric", value)
    _expect(
        functools.partial(_metric, pe1, tenant, number),
        metric,
        "%s, the metric of %s in zebra" % (tenant, _prefix(number)),
    )


def _paths(pe1, tenant):
    "The paths pe1's bgpd has for the route of pe2 in tenant"
    shown = _show(pe1, "show bgp vrf %s ipv4 unicast %s" % (tenant, _prefix(2)))
    return shown.get("paths", [])


def test_the_configuration_loads():
    for name in PES:
        config_loads_ok(get_topogen().gears[name])


@both_tenants
def test_tenant_forwards(tenant):
    _forwards(tenant, "at the start", count=90)


@both_tenants
def test_metric_changes(tenant):
    "The one route through the VTEP comes again with another MED, twice"
    pe1, pe2 = _start(tenant)
    for metric in (201, 202):
        _change_metric(pe1, pe2, tenant, 2, metric)
        _forwards(tenant, "the metric is %d" % metric)


@both_tenants
def test_community_changes(tenant):
    pe1, pe2 = _start(tenant)
    value = {"frr-bgp-route-map:community-string": "65000:77"}
    _set(pe2, tenant, 2, "frr-bgp-route-map:set-community", value)
    _expect(
        lambda: [p.get("community", {}).get("string") for p in _paths(pe1, tenant)],
        ["65000:77"],
        "%s, the community in bgpd" % tenant,
    )
    _forwards(tenant, "the community is new")


@both_tenants
def test_metric_of_three_routes_changes(tenant):
    "Three routes through the VTEP, each comes again with another MED"
    pe1, pe2 = _start(tenant)
    _networks((3, 4), tenant, True)
    _forwards(tenant, "three routes", (2, 3, 4))
    for number in (2, 3, 4):
        _change_metric(pe1, pe2, tenant, number, 300 + number)
        _forwards(tenant, "the metric of %s" % _prefix(number), (2, 3, 4))
    _networks((3, 4), tenant, False)
    _forwards(tenant, "one route again")


@both_tenants
def test_router_mac_changes(tenant):
    """pe2 has another router MAC: the one route comes again with it. The
    new MAC address is the next hop's and the old one has left"""
    _pe1, pe2 = _start(tenant)
    mac = _rmac(tenant, 2, 0x10)
    devices = ["br500"] if tenant == "red" else ["brs", "svi600"]
    _at_once(pe2, ["ip link set %s address %s" % (device, mac) for device in devices])
    _forwards(tenant, "the router MAC is %s" % mac)


@both_tenants
def test_router_mac_changes_with_three_routes(tenant):
    """Three routes come again with another router MAC, then two of them are
    withdrawn: the third one keeps the next hop"""
    _pe1, pe2 = _start(tenant)
    _networks((3, 4), tenant, True)
    _forwards(tenant, "three routes", (2, 3, 4))
    mac = _rmac(tenant, 2, 0x20)
    devices = ["br500"] if tenant == "red" else ["brs", "svi600"]
    _at_once(pe2, ["ip link set %s address %s" % (device, mac) for device in devices])
    _forwards(tenant, "the router MAC is %s" % mac, (2, 3, 4))
    _networks((3, 4), tenant, False)
    _forwards(tenant, "one route is left")


def _protocols(pe1, tenant, number):
    "The protocols of zebra's routes to the prefix of number, the selected one first"
    shown = _show(pe1, "show ip route vrf %s %s" % (tenant, _prefix(number)))
    routes = shown.get(_prefix(number), [])
    routes = sorted(routes, key=lambda route: not route.get("selected"))
    return [route["protocol"] for route in routes]


def _static(pe1, tenant, there):
    "pe1's static route to the third prefix, over the host in the second one"
    if there:
        routes = [{"prefix": _prefix(3), "gateway": [{"address": "10.100.2.2"}]}]
        content = {"frr-static:static-routes": {"route": routes}}
        edits_ok(pe1, [typed_merge(pe1, tenant, content)])
    else:
        edit_ok(pe1, "delete", vrf_xpath(tenant, "/frr-static:static-routes"))


def _second_network_only(pe2, tenant):
    "pe2 advertises the second prefix alone, wherever a case has stopped"
    bgp = vrf_entry(pe2, tenant).get("frr-bgp:bgp", {})
    unicast = bgp.get("address-family", {}).get("ipv4-unicast", {})
    there = [network["prefix"] for network in unicast.get("network", [])]
    if _prefix(3) in there:
        _networks((3,), tenant, False)
    if _prefix(2) not in there:
        _networks((2,), tenant, True)


def _beside_a_static_route(pe1, pe2, tenant):
    "The events of test_static_route_beside_an_evpn_route()"
    protocols = functools.partial(_protocols, pe1, tenant, 3)
    _expect(protocols, ["static", "bgp"], "%s, the third prefix" % tenant)
    _forwards(tenant, "a static route beside", static=(3,))
    mac = _rmac(tenant, 2, 0x30)
    devices = ["br500"] if tenant == "red" else ["brs", "svi600"]
    _at_once(pe2, ["ip link set %s address %s" % (device, mac) for device in devices])
    _forwards(tenant, "the router MAC is %s" % mac, static=(3,))
    _networks((3,), tenant, False)
    _expect(protocols, ["static"], "%s, the third prefix" % tenant)
    _forwards(tenant, "only the static route is left", static=(3,))
    nothing = dict.fromkeys(_wanted(tenant, ()))
    nothing.update({"routes": [], "router MAC": [], "reached": []})
    _networks((2,), tenant, False)
    _expect(
        lambda: _forwarding(tenant, (2, 3)),
        nothing,
        "%s, the gateway's route is withdrawn" % tenant,
    )


@both_tenants
def test_static_route_beside_an_evpn_route(tenant):
    """pe1 has a static route to a prefix pe2 advertises too, over a gateway
    in another prefix of pe2. pe2 has another router MAC, then withdraws the
    prefix of both: the next hop keeps the new MAC address, which the route
    to the gateway came with, and leaves with that route"""
    pe1, pe2 = _start(tenant)
    _networks((3,), tenant, True)
    try:
        _forwards(tenant, "two routes", (2, 3))
        _static(pe1, tenant, True)
        try:
            _beside_a_static_route(pe1, pe2, tenant)
        finally:
            _static(pe1, tenant, False)
    finally:
        _second_network_only(pe2, tenant)
    _forwards(tenant, "one route again")


@both_tenants
def test_route_refresh(tenant):
    "A soft clear: pe2 sends every route again as it was"
    pe1, _pe2 = _start(tenant)

    def refreshes():
        shown = _show(pe1, "show bgp neighbors 10.0.0.2")
        return shown.get("10.0.0.2", {}).get("messageStats", {}).get("routeRefreshSent")

    before = refreshes()
    pe1.vtysh_cmd("clear bgp l2vpn evpn 10.0.0.2 soft in")
    _expect(refreshes, before + 1, "the route refreshes pe1 sent")
    _forwards(tenant, "after a route refresh", reads=5)


@both_tenants
def test_session_is_cleared(tenant):
    "A hard clear: with graceful restart pe1 keeps the routes in between"
    pe1, _pe2 = _start(tenant)

    def established():
        shown = _show(pe1, "show bgp neighbors 10.0.0.2").get("10.0.0.2", {})
        return shown.get("connectionsEstablished"), shown.get("bgpState")

    before = established()[0]
    pe1.vtysh_cmd("clear bgp 10.0.0.2")
    _expect(established, (before + 1, "Established"), "the session came again")
    _forwards(tenant, "after a clear", reads=5)


@both_tenants
def test_svi_goes_down_and_up(tenant):
    "The SVI of the L3VNI goes down and comes up at once"
    pe1, _pe2 = _start(tenant)
    svi = TENANTS[tenant]["svi"]
    _at_once(pe1, ["ip link set %s down" % svi, "ip link set %s up" % svi])
    _forwards(tenant, "the SVI was down")


@both_tenants
def test_vxlan_device_goes_down_and_up(tenant):
    pe1, _pe2 = _start(tenant)
    vxlan = TENANTS[tenant]["vxlan"]
    _at_once(pe1, ["ip link set %s down" % vxlan, "ip link set %s up" % vxlan])
    _forwards(tenant, "the VXLAN device was down")


@both_tenants
def test_vxlan_device_is_made_again(tenant):
    "The VXLAN device of the L3VNI goes and comes at once with the same address"
    pe1, _pe2 = _start(tenant)
    vxlan = TENANTS[tenant]["vxlan"]
    _at_once(pe1, ["ip link del %s" % vxlan] + _vxlan_lines(pe1, tenant))
    _forwards(tenant, "the VXLAN device is new")


@both_tenants
def test_bgpd_restarts(tenant):
    """pe1's bgpd restarts gracefully: zebra keeps the routes, bgpd sends them
    again. The last of the triggers: a case after it would test as well how
    bgpd selects its routes after a restart"""
    pe1, _pe2 = _start(tenant)
    tgen = get_topogen()
    kill_router_daemons(tgen, "pe1", ["bgpd"])
    _forwards(tenant, "bgpd is down")
    start_router_daemons(tgen, "pe1", ["bgpd"])
    _expect(lambda: len(_paths(pe1, tenant)), 1, "%s, bgpd has the route" % tenant)
    _forwards(tenant, "bgpd is back", reads=15)


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
