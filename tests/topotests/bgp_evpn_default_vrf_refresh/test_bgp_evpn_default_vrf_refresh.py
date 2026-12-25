#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The default VRF as a tenant keeps the EVPN routes of a neighbor when only the
unicast routes of that neighbor are refreshed.

r1 and r2 (zebra, mgmtd, bgpd --model) have the L3VNI 4000 in vrf default and
one IBGP session with the families IPv4 unicast, IPv6 unicast and EVPN. Of
each of IPv4 and IPv6 r2 has three prefixes: the first goes to r1 as an EVPN
IP prefix route, the second as an EVPN route and as a unicast route, the third
as a unicast route. r1 imports the EVPN routes into vrf default, where the
unicast routes are.

r1 asks for the unicast routes again (a soft clear, a changed inbound policy):
r2 answers between the two marks of an enhanced route refresh (RFC 7313), and
the end of it removes what r2 did not send again. Or bgpd of r2 restarts
gracefully, and the End-of-RIB of the unicast family does. The imports of the
EVPN routes are not part of either, and not of the count of prefixes that the
limit of the unicast family is about.

Every test puts the state it starts from: none needs the one before.
"""

import functools
import itertools
import os
import sys

import pytest
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.mgmt_edit import edit_ok, edits_ok
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

R2 = "192.168.1.2"
L3VNI = 4000
FAMILIES = ["ipv4", "ipv6"]

# by EVPN alone, by EVPN and as unicast, as unicast alone
PREFIXES = {
    "ipv4": ["10.5.1.0/24", "10.5.2.0/24", "10.5.3.0/24"],
    "ipv6": ["2001:db8:5:1::/64", "2001:db8:5:2::/64", "2001:db8:5:3::/64"],
}
# the paths of each: an import of an EVPN route, a received unicast route
ALL_PATHS = [["import"], ["import", "received"], ["received"]]

# r1's settings of a unicast family toward r2
UNICAST = (
    "/frr-vrf:vrf[name='default']/frr-bgp:bgp/neighbor[address='" + R2 + "']"
    "/address-family/%s-unicast"
)


def build_topo(tgen):
    "r1 and r2 on s1."
    switch = tgen.add_switch("s1")
    for name in ("r1", "r2"):
        tgen.add_router(name)
        switch.add_link(tgen.gears[name])


def add_l3vni(router, local):
    "The bridge and the VXLAN device of the L3VNI, in the default VRF."
    router.cmd_raises("ip link add br%d type bridge" % L3VNI)
    router.cmd_raises(
        "ip link add vxlan%d type vxlan id %d dstport 4789 local %s nolearning"
        % (L3VNI, L3VNI, local)
    )
    router.cmd_raises(
        "ip link set vxlan%d master br%d addrgenmode none" % (L3VNI, L3VNI)
    )
    router.cmd_raises("ip link set br%d up" % L3VNI)
    router.cmd_raises("ip link set vxlan%d up" % L3VNI)


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    for name, local in (("r1", "10.0.0.1"), ("r2", "10.0.0.2")):
        router = tgen.gears[name]
        add_l3vni(router, local)
        router.load_frr_config(
            os.path.join(CWD, "%s/frr.conf" % name),
            extra_daemons=[("bgpd", "--model")],
        )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def expect(check, what, count=60, wait=1):
    "Run check until it answers None (topotest.run_and_expect()), else fail."
    _, result = topotest.run_and_expect(check, None, count=count, wait=wait)
    assert result is None, "%s: %s" % (what, result)


#
# what r1 shows
#


def neighbor(r1):
    "r1's view of the session with r2."
    return r1.vtysh_cmd("show bgp neighbors %s json" % R2, isjson=True).get(R2, {})


def paths_of(r1, family, prefix):
    "The kinds of the paths of prefix in vrf default, those that are stale as such."
    out = r1.vtysh_cmd("show bgp %s unicast %s json" % (family, prefix), isjson=True)
    kinds = []
    for path in out.get("paths", []):
        kind = "import" if "importedFrom" in path else "received"
        kinds.append("stale %s" % kind if path.get("stale") else kind)
    return sorted(kinds)


def check_paths(r1, family, want):
    "None where each prefix of family has the paths of want."
    got = [paths_of(r1, family, prefix) for prefix in PREFIXES[family]]
    return None if got == want else "%s paths %s, not %s" % (family, got, want)


def check_routed(r1, family):
    "None where zebra has the prefixes r2 sends by EVPN over the L3VNI."
    cmd = "show ip%s route %s json"
    for prefix in PREFIXES[family][:2]:
        out = r1.vtysh_cmd(
            cmd % ("" if family == "ipv4" else "v6", prefix), isjson=True
        )
        if not any(
            route.get("selected") and route.get("protocol") == "bgp"
            for route in out.get(prefix, [])
        ):
            return "no route to %s: %s" % (prefix, out)
    return None


def converged(r1):
    """Without inbound route-maps and limits and on a new session both families
    have all paths, and the prefixes are routed."""
    edits_ok(
        r1,
        [
            ("remove", UNICAST % family + "/" + node, None)
            for family in FAMILIES
            for node in ("import-route-map", "prefix-limit")
        ],
    )
    all_paths_on_new_session(r1)


def all_paths_on_new_session(r1):
    "A new session brings all paths of both families, and the prefixes are routed."
    before = neighbor(r1).get("connectionsEstablished", 0)
    r1.vtysh_cmd("clear bgp %s" % R2)

    def new_session():
        view = neighbor(r1)
        got = view.get("connectionsEstablished", 0)
        if view.get("bgpState") == "Established" and got > before:
            return None
        return "%s, session %d after %d" % (view.get("bgpState"), got, before)

    expect(new_session, "the session of r1 and r2")
    for family in FAMILIES:
        expect(functools.partial(check_paths, r1, family, ALL_PATHS), "the start")
        expect(functools.partial(check_routed, r1, family), "the start")


def imports_held(r1, family, want=None):
    "Now, without a wait: the state after the last mark is the final one."
    failure = check_paths(r1, family, want or ALL_PATHS)
    assert failure is None, failure
    expect(functools.partial(check_routed, r1, family), "the imports in zebra")


def refresh_ended(r1, before):
    "None where r2's two marks of one more refresh came after before."

    def check():
        got = neighbor(r1).get("messageStats", {}).get("routeRefreshRecv", 0)
        return None if got >= before + 2 else "%d marks after %d" % (got, before)

    return check


def marks(r1):
    return neighbor(r1)["messageStats"]["routeRefreshRecv"]


#
# the tests
#


@pytest.mark.parametrize("family", FAMILIES)
def test_soft_clear(tgen, family):
    "A soft clear of the unicast family asks r2 for its unicast routes again."
    r1 = tgen.gears["r1"]
    converged(r1)
    before = marks(r1)
    r1.vtysh_cmd("clear bgp %s unicast %s soft in" % (family, R2))
    expect(refresh_ended(r1, before), "the refresh")
    imports_held(r1, family)


@pytest.mark.parametrize("family", FAMILIES)
def test_inbound_policy(tgen, family):
    """An inbound route-map of the unicast family that refuses the third
    prefix, then none again: the refresh of each change is about the routes
    r2 sent in that family."""
    r1 = tgen.gears["r1"]
    unicast = UNICAST % family
    refused = ALL_PATHS[:2] + [[]]
    converged(r1)
    before = marks(r1)
    edit_ok(
        r1,
        "merge",
        unicast,
        {
            "frr-bgp:%s-unicast"
            % family: {"import-route-map": "not-third-%s" % family[-1]}
        },
    )
    expect(refresh_ended(r1, before), "the refresh of the route-map")
    imports_held(r1, family, refused)

    before = marks(r1)
    edit_ok(r1, "remove", unicast + "/import-route-map")
    expect(refresh_ended(r1, before), "the refresh without the route-map")
    imports_held(r1, family)


def test_evpn_soft_clear(tgen):
    "A soft clear of the EVPN family leaves both, r2 sends all EVPN routes again."
    r1 = tgen.gears["r1"]
    converged(r1)
    before = marks(r1)
    r1.vtysh_cmd("clear bgp l2vpn evpn %s soft in" % R2)
    expect(refresh_ended(r1, before), "the refresh")
    for family in FAMILIES:
        imports_held(r1, family)


def test_graceful_restart(tgen):
    """bgpd of r2 restarts gracefully. r1 keeps the routes of all families as
    stale until each End-of-RIB. The imports are those of routes that stay."""
    r1 = tgen.gears["r1"]
    converged(r1)
    assert kill_router_daemons(tgen, "r2", ["bgpd"], save_config=False) == ""
    kept = [["import"], ["import", "stale received"], ["stale received"]]
    for family in FAMILIES:
        expect(functools.partial(check_paths, r1, family, kept), "r2 restarts")
        expect(functools.partial(check_routed, r1, family), "r2 restarts")

    start_router_daemons(tgen, "r2", ["bgpd"])

    def ends_of_rib():
        view = neighbor(r1)
        got = view.get("gracefulRestartInfo", {}).get("endOfRibRecv", {})
        want = {"ipv4Unicast": True, "ipv6Unicast": True, "l2VpnEvpn": True}
        if view.get("bgpState") != "Established":
            return "r1 to r2: %s" % view.get("bgpState")
        return topotest.json_cmp(got, want)

    expect(ends_of_rib, "every End-of-RIB of r2", count=120)
    for family in FAMILIES:
        imports_held(r1, family)


# the metrics r2 gives its EVPN routes, each one new
METRICS = itertools.count(101)


def evpn_routes_change(tgen):
    """r2 sends its EVPN routes with another metric: r1 changes the imports it
    has, in place."""
    r1 = tgen.gears["r1"]
    metric = next(METRICS)
    entry = {
        "sequence": 10,
        "action": "permit",
        "set-action": [
            {
                "action": "frr-route-map:set-metric",
                "rmap-set-action": {"value": metric},
            }
        ],
    }
    route_maps = [{"name": name, "entry": [entry]} for name in ("evpn-4", "evpn-6")]
    edit_ok(
        tgen.gears["r2"],
        "merge",
        "/frr-route-map:lib",
        {"frr-route-map:lib": {"route-map": route_maps}},
    )

    def changed(family, prefix):
        out = r1.vtysh_cmd(
            "show bgp %s unicast %s json" % (family, prefix), isjson=True
        )
        got = [
            path.get("metric")
            for path in out.get("paths", [])
            if "importedFrom" in path
        ]
        return None if got == [metric] else "%s: metric %s" % (prefix, got)

    for family in FAMILIES:
        for prefix in PREFIXES[family][:2]:
            expect(functools.partial(changed, family, prefix), "the metric")


def counted(r1, family, want):
    """None where the prefix count of the unicast family is want, by the walk
    of the RIB too, and the summary has it."""
    counts = r1.vtysh_cmd(
        "show bgp %s unicast neighbors %s prefix-counts json" % (family, R2),
        isjson=True,
    )
    summary = r1.vtysh_cmd("show bgp %s unicast summary json" % family, isjson=True)
    got = (
        counts.get("pfxCounter"),
        "pfxctDriftFor" in counts,
        summary.get("peers", {}).get(R2, {}).get("pfxRcd"),
    )
    if got == (want, False, want):
        return None
    return "%s count, drift, summary %s, not %d: %s" % (family, got, want, counts)


def test_prefix_count(tgen):
    """The prefix count of a unicast family is what r2 sent in it, two of the
    three prefixes, and the show that counts the RIB again finds no other. An
    EVPN route that changes does not change it."""
    r1 = tgen.gears["r1"]
    converged(r1)
    for family in FAMILIES:
        expect(functools.partial(counted, r1, family, 2), "the count", count=10)
    evpn_routes_change(tgen)
    for family in FAMILIES:
        expect(functools.partial(counted, r1, family, 2), "the count", count=10)


@pytest.mark.parametrize("family", FAMILIES)
def test_prefix_limit(tgen, family):
    """A limit of the two prefixes r2 sends in the unicast family leaves the
    session up, at its commit and on a new session, after its EVPN routes
    changed. A limit of one ends it."""
    r1 = tgen.gears["r1"]
    converged(r1)
    evpn_routes_change(tgen)

    def limit(maximum):
        edit_ok(
            r1,
            "merge",
            UNICAST % family,
            {"frr-bgp:%s-unicast" % family: {"prefix-limit": {"maximum": maximum}}},
        )

    def session():
        view = neighbor(r1)
        return view.get("bgpState"), view.get("connectionsEstablished")

    up = session()
    limit(2)
    assert session() == up, "a limit of what r2 sends ended the session"
    all_paths_on_new_session(r1)
    assert session() == ("Established", up[1] + 1), "the limit ended the new session"

    limit(1)

    def ended():
        state = session()[0]
        return None if state != "Established" else "the session is %s" % state

    expect(ended, "a limit below what r2 sends")


def test_memory_leak(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
