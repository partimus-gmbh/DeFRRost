#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A route that a VRF exports to the VPN with a next hop of its own has two: the
one it was received with, which says whether it is reachable and where its
packets go, and the one that other routers are told. A copy in another VRF of
the same router goes where its source goes, whatever the export says.

    r2 ---- r1-eth0 (blue)      10.0.1.0/24, 2001:db8:1::/64. IPv4 routes have
                                the next hop 10.9.9.9, a static route of r1
    r3 ---- r1-eth1 (blue)      unnumbered, also for the IPv4 routes
    r4 ---- r1-eth2             10.0.3.0/24, 2001:db8:3::/64, a peer of the VPN
                                over IPv4, and over IPv6 with extended next hop
    r5 ---- r1-eth3 (red)       10.0.5.0/24, 2001:db8:5::/64, a neighbor of red
                                over both in the same way

r1 is under test. blue exports to the VPN, red imports from it.

The setting, export-next-hop of blue, with its states: unset, an address of r1
in the VRF of the VPN, one in blue, and each of the family of the route's next
hop and of the other one.
"""

import json
import os
import sys
from contextlib import contextmanager
from functools import partial

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import edit_ok, edit_refused, vrf_xpath
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]

BGP = "/frr-bgp:bgp"
BLUE = vrf_xpath("blue", BGP)

FAR, FAR_NET = "10.9.9.9", "10.9.9.0/24"
# the routes by what their next hop is
IPV4, IPV4_UNNUMBERED = "203.0.113.2/32", "203.0.113.3/32"
IPV6, IPV6_UNNUMBERED = "2001:db8:113::2/128", "2001:db8:113::3/128"
# r2 and r3 both send it
IPV6_BOTH = "2001:db8:113::9/128"
# blue's own: two networks, a redistributed route of the kernel
NETWORK, NETWORK6, REDISTRIBUTED = "198.51.100.1/32", "2001:db8:100::1/128", FAR_NET
# of the IPv4 routes above, which have more specific routes in blue
AGGREGATE = "203.0.113.0/24"

# r1's end of the two sessions to r4. The second one is for IPv4 routes, with
# next hops of IPv6
PLAIN, EXTENDED = "10.0.3.1", "2001:db8:3::1"

VRFS = {"blue": 11, "red": 12}


def setup_module(mod):
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")
    tgen = Topogen(
        {
            "s1": ("r1", "r2"),
            "s2": ("r1", "r3"),
            "s3": ("r1", "r4"),
            "s4": ("r1", "r5"),
        },
        mod.__name__,
    )
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    for vrf, table in VRFS.items():
        r1.cmd_raises("ip link add %s type vrf table %d" % (vrf, table))
        r1.cmd_raises("ip link set %s up" % vrf)
    for number in range(2):
        r1.cmd_raises("ip link set r1-eth%d master blue" % number)
    r1.cmd_raises("ip link set r1-eth3 master red")
    for name, router in tgen.routers().items():
        router.load_frr_config(
            os.path.join(CWD, name, "frr.conf"), extra_daemons=[("bgpd", "--model")]
        )
    tgen.start_router()


def teardown_module(mod):
    get_topogen().stop_topology()


@pytest.fixture(name="r1")
def fixture_r1():
    """r1 with all routes of blue. A failed case does not skip the next one:
    each case sets up what it needs and takes it back."""
    tgen = get_topogen()
    for router in tgen.routers().values():
        down = router.check_router_running()
        if down:
            pytest.skip(down)
    r1 = tgen.gears["r1"]
    # the session is up, and so the address the route needs
    received = partial(paths, r1, "blue", IPV4)
    expect(lambda: None if received() else "no path of " + IPV4, count=90)
    r1.cmd_raises("ip route replace %s vrf blue via 10.0.1.2" % FAR_NET)
    for prefix in (IPV4, IPV4_UNNUMBERED, IPV6, IPV6_UNNUMBERED):
        expect(partial(all_valid, r1, prefix, "blue", "vpn", "red"), count=90)
    return r1


def expect(func, count=60):
    "Poll func until it returns None, fail with its last answer."
    _, result = topotest.run_and_expect(func, None, count=count, wait=1)
    assert result is None, result


#
# What a router shows
#


def show(router, command):
    return json.loads(router.vtysh_cmd(command))


def family(prefix):
    return "ipv6" if ":" in prefix else "ipv4"


def paths(router, vrf, prefix):
    "The paths of prefix in the unicast table of vrf, or in the VPN table."
    if vrf != "vpn":
        command = "show bgp vrf %s %s unicast %s json"
        out = show(router, command % (vrf, family(prefix), prefix))
        return out.get("paths", [])
    out = show(router, "show bgp %s vpn json" % family(prefix))
    rds = out.get("routes", {}).get("routeDistinguishers", {})
    return [path for routes in rds.values() for path in routes.get(prefix, [])]


def validity(router, prefix, *vrfs):
    "Whether the path of prefix is valid, per VRF, None without a path."
    found = {}
    for vrf in vrfs:
        have = paths(router, vrf, prefix)
        found[vrf] = bool(have[0].get("valid")) if have else None
    return found


def all_valid(router, prefix, *vrfs):
    found = validity(router, prefix, *vrfs)
    if all(found.values()):
        return None
    return "{}: valid {}, wanted everywhere".format(prefix, found)


def usable(router, prefix, vrf, wanted):
    "None when vrf has a valid path of prefix, or has none, as wanted says."
    found = validity(router, prefix, vrf)[vrf]
    if bool(found) == wanted:
        return None
    return "{} in {}: valid {}, wanted {}".format(prefix, vrf, found, wanted)


def same(what, wanted):
    "None when what() gives wanted."
    found = what()
    return None if found == wanted else "found {}, wanted {}".format(found, wanted)


def forwarding(r1, vrf, prefix):
    "Where zebra sends the packets for prefix in vrf: gateways and interfaces."
    version = "ipv6" if ":" in prefix else "ip"
    routes = show(r1, "show %s route vrf %s %s json" % (version, vrf, prefix))
    return sorted(
        (hop.get("ip"), hop.get("interfaceName"))
        for route in routes.get(prefix, [])
        if route.get("selected")
        for hop in route["nexthops"]
        if hop.get("fib")
    )


def goes_like_its_source(r1, prefix):
    "None when red forwards prefix as blue does."
    source, copy = (forwarding(r1, vrf, prefix) for vrf in ("blue", "red"))
    if source and source == copy:
        return None
    return "{}: blue forwards to {}, red to {}".format(prefix, source, copy)


def told(prefix, session):
    "The next hops of prefix that r4 got in its VPN session to that address."
    r4 = get_topogen().gears["r4"]
    return [
        hop["ip"]
        for path in paths(r4, "vpn", prefix)
        if path["peerId"] == session
        for hop in path["nexthops"]
    ]


def session_for(prefix, next_hop):
    "The session that carries next_hop for the family of prefix."
    if family(prefix) == "ipv4" and family(next_hop) == "ipv6":
        return EXTENDED
    return PLAIN


#
# What the cases change
#


@contextmanager
def far_by_another_gateway(r1, gateway):
    """A more specific route to the next hop: its answer changes, and at no
    time it is unreachable."""
    r1.cmd_raises("ip route add %s/32 vrf blue via %s" % (FAR, gateway))
    try:
        yield
    finally:
        r1.cmd_raises("ip route del %s/32 vrf blue" % FAR)


@contextmanager
def export_next_hop(r1, prefix, next_hop):
    "blue exports the family of prefix with next_hop, None for without."
    leaking = "/address-family/%s-unicast/vpn-leaking" % family(prefix)
    if next_hop:
        content = {"vpn-leaking": {"export-next-hop": next_hop}}
        content = {"address-family": {"%s-unicast" % family(prefix): content}}
        edit_ok(r1, "merge", BLUE, {"frr-bgp:bgp": content})
    try:
        yield
    finally:
        if next_hop:
            edit_ok(r1, "remove", BLUE + leaking + "/export-next-hop")


SAME_FAMILY = [
    (IPV4, "10.0.3.1"),
    (IPV4, "10.0.1.1"),
    (IPV4_UNNUMBERED, "2001:db8:3::1"),
    (IPV6, "2001:db8:3::1"),
    (IPV6_UNNUMBERED, "2001:db8:3::1"),
]
OTHER_FAMILY = [(IPV4, "2001:db8:3::1"), (IPV4_UNNUMBERED, "10.0.3.1")]


#
# Where the packets go
#


@pytest.mark.parametrize("prefix", [IPV4, IPV4_UNNUMBERED, IPV6, IPV6_UNNUMBERED])
def test_import_without_export_next_hop(r1, prefix):
    "red forwards as blue does."
    expect(partial(goes_like_its_source, r1, prefix), count=20)


@pytest.mark.parametrize("prefix, next_hop", SAME_FAMILY + OTHER_FAMILY)
def test_import_with_export_next_hop(r1, prefix, next_hop):
    "The same with a next hop for the export: it is for other routers."
    with export_next_hop(r1, prefix, next_hop):
        if (prefix, next_hop) in SAME_FAMILY:
            session = session_for(prefix, next_hop)
            expect(partial(same, partial(told, prefix, session), [next_hop]))
        expect(partial(all_valid, r1, prefix, "vpn", "red"), count=15)
        expect(partial(goes_like_its_source, r1, prefix), count=15)


OWN_ROUTES = [
    (NETWORK, "10.0.3.1"),
    (NETWORK, "2001:db8:3::1"),
    (NETWORK6, "2001:db8:3::1"),
    (REDISTRIBUTED, "10.0.3.1"),
]


@pytest.mark.parametrize("prefix, next_hop", OWN_ROUTES)
def test_import_of_own_route(r1, prefix, next_hop):
    """A route that blue makes itself goes in red where it went without a next
    hop for the export."""

    def installed():
        return None if forwarding(r1, "red", prefix) else "red has no " + prefix

    expect(installed, count=20)
    before = forwarding(r1, "red", prefix)
    with export_next_hop(r1, prefix, next_hop):
        session = session_for(prefix, next_hop)
        expect(partial(same, partial(told, prefix, session), [next_hop]))
        expect(partial(same, partial(forwarding, r1, "red", prefix), before), count=15)


@pytest.mark.parametrize("next_hop", [None, "10.0.3.1"])
def test_import_follows_a_move(r1, next_hop):
    """A redistributed route goes over another gateway. No next hop of it is
    tracked, and with one for the export the copies stay as they are."""
    with export_next_hop(r1, REDISTRIBUTED, next_hop):
        if next_hop:
            expect(partial(same, partial(told, REDISTRIBUTED, PLAIN), [next_hop]))
        expect(partial(goes_like_its_source, r1, REDISTRIBUTED), count=15)
        r1.cmd_raises("ip route replace %s vrf blue via 10.0.1.5" % REDISTRIBUTED)
        wanted = [("10.0.1.5", "r1-eth0")]
        expect(partial(same, partial(forwarding, r1, "blue", REDISTRIBUTED), wanted))
        expect(partial(goes_like_its_source, r1, REDISTRIBUTED), count=15)


@pytest.mark.parametrize("next_hop", [None, "2001:db8:3::1"])
def test_import_over_a_link(r1, next_hop):
    """A redistributed route over a link-local gateway: red forwards to it on
    the link that it is on, and on another one when the route moves there."""
    prefix = "2001:db8:116::/64"
    route = "ip route replace %s vrf blue via fe80::99 dev " % prefix
    try:
        with export_next_hop(r1, prefix, next_hop):
            for link in ("r1-eth0", "r1-eth1"):
                r1.cmd_raises(route + link)
                wanted = [("fe80::99", link)]
                expect(partial(same, partial(forwarding, r1, "blue", prefix), wanted))
                expect(partial(goes_like_its_source, r1, prefix), count=15)
    finally:
        r1.run("ip route del %s vrf blue" % prefix)


@pytest.mark.parametrize("next_hop", [None, "10.0.3.1"])
def test_import_of_an_aggregate(r1, next_hop):
    "blue knows which of its routes is the most specific one: red asks blue."
    with export_next_hop(r1, AGGREGATE, next_hop):
        if next_hop:
            expect(partial(same, partial(told, AGGREGATE, PLAIN), [next_hop]))
        expect(partial(all_valid, r1, AGGREGATE, "vpn", "red"))
        wanted = [(None, "blue")]
        expect(partial(same, partial(forwarding, r1, "red", AGGREGATE), wanted), 15)


@pytest.mark.parametrize("next_hop", [None, "2001:db8:3::1"])
def test_import_of_two_next_hops(r1, next_hop):
    "Two neighbors of blue send a route: red forwards to both, as blue does."

    def both():
        found = forwarding(r1, "blue", IPV6_BOTH)
        return None if len(found) == 2 else "blue forwards to %s" % found

    expect(both)
    with export_next_hop(r1, IPV6_BOTH, next_hop):
        if next_hop:
            wanted = [next_hop]
            expect(partial(same, lambda: told(IPV6_BOTH, PLAIN)[:1], wanted))
        expect(partial(goes_like_its_source, r1, IPV6_BOTH), count=15)


def test_export_with_next_hop_of_a_policy(r1):
    "A policy of the export that names a next hop: for other routers too."
    leaking = "/address-family/ipv4-unicast/vpn-leaking"
    bound = {"vpn-leaking": {"export-policy": ["own-address"]}}
    content = {"address-family": {"ipv4-unicast": bound}}
    edit_ok(r1, "merge", BLUE, {"frr-bgp:bgp": content})
    try:
        expect(partial(same, partial(told, IPV4, PLAIN), ["10.0.3.1"]))
        expect(partial(goes_like_its_source, r1, IPV4), count=15)
    finally:
        edit_ok(r1, "remove", BLUE + leaking + "/export-policy")


STEERS = "Packets go where the exported route goes."
IN_VAIN = "A next hop set here does not steer packets."
REFUSED = [
    ("blue", "export-policy", "next-hop", STEERS),
    ("red", "import-policy", "next-hop", IN_VAIN),
    ("red", "import-policy", "ipv4-elsewhere", IN_VAIN),
    ("red", "import-policy", "ipv6-elsewhere", IN_VAIN),
]


@pytest.mark.parametrize("vrf, leaf, name, why", REFUSED)
def test_a_next_hop_that_steers_nothing_is_refused(r1, vrf, leaf, name, why):
    """No policy of the leaking sets the next hop of the packets, and an import
    says nothing about what other routers are told: the copies stay."""
    here = vrf_xpath(vrf, BGP)
    bound = {"vpn-leaking": {leaf: [name]}}
    content = {"address-family": {"ipv4-unicast": bound}}
    edit_refused(
        r1,
        "merge",
        here,
        {"frr-bgp:bgp": content},
        why,
        here,
        unchanged=partial(goes_like_its_source, r1, IPV4),
    )


#
# What other routers are told
#


@pytest.mark.parametrize("prefix, next_hop", SAME_FAMILY + OTHER_FAMILY)
def test_told_with_export_next_hop(r1, prefix, next_hop):
    """The peer of the VPN gets the route with the next hop of the export. A
    session that cannot carry it has r1's own address there, never one of the
    VRF's neighbors."""
    session = session_for(prefix, next_hop)
    with export_next_hop(r1, prefix, next_hop):
        expect(partial(same, partial(told, prefix, session), [next_hop]), count=20)
        if family(prefix) == "ipv4":
            other = PLAIN if session == EXTENDED else EXTENDED
            assert told(prefix, other) in ([next_hop], [other])


IPV4_ELSEWHERE, IPV6_ELSEWHERE = "192.0.2.99", "2001:db8:99::1"
# r1's end of the two sessions to r5
RED_PLAIN, RED_EXTENDED = "10.0.5.1", "2001:db8:5::1"

# The setting of blue's export or of red's import and its value, the prefix,
# and what the neighbor there gets in each session. A session gets the address
# of r1 there when nothing gives the copy a next hop, or one the session has no
# room for.
GIVEN = [
    ("export-next-hop", IPV4_ELSEWHERE, IPV4, {PLAIN: IPV4_ELSEWHERE, EXTENDED: None}),
    ("export-next-hop", IPV6_ELSEWHERE, IPV4, {PLAIN: None, EXTENDED: IPV6_ELSEWHERE}),
    # RFC 4659 3.2.1.2: a next hop of IPv4 goes with IPv6 in its mapped form
    ("export-next-hop", IPV4_ELSEWHERE, NETWORK6, {PLAIN: "::ffff:" + IPV4_ELSEWHERE}),
    ("export-policy", "metric", IPV4, {PLAIN: None, EXTENDED: None}),
    (
        "export-policy",
        "ipv4-elsewhere",
        IPV4,
        {PLAIN: IPV4_ELSEWHERE, EXTENDED: None},
    ),
    (
        "export-policy",
        "ipv6-elsewhere",
        IPV4,
        {PLAIN: None, EXTENDED: IPV6_ELSEWHERE},
    ),
    ("export-policy", "ipv6-elsewhere", IPV6, {PLAIN: IPV6_ELSEWHERE}),
    ("import-policy", "metric", IPV4, {RED_PLAIN: None, RED_EXTENDED: None}),
    ("import-policy", "metric", IPV6, {RED_EXTENDED: None}),
]


def told_in(sessions, prefix):
    "The first next hop of prefix that r4 or r5 has from each session."
    tgen = get_topogen()
    red = RED_EXTENDED in sessions
    router, vrf = (tgen.gears["r5"], "default") if red else (tgen.gears["r4"], "vpn")
    found = {}
    for path in paths(router, vrf, prefix):
        peer = path.get("peerId") or path["peer"]["peerId"]
        if peer in sessions:
            found[peer] = path["nexthops"][0]["ip"]
    return found


@pytest.mark.parametrize("leaf, value, prefix, sessions", GIVEN)
def test_told_what_the_copy_was_given(r1, leaf, value, prefix, sessions):
    "One next hop, of one family, on each kind of session."
    vrf = "red" if leaf.startswith("import") else "blue"
    here = vrf_xpath(vrf, BGP)
    leaking = "/address-family/%s-unicast/vpn-leaking" % family(prefix)
    held = value if leaf == "export-next-hop" else [value]
    content = {"%s-unicast" % family(prefix): {"vpn-leaking": {leaf: held}}}
    edit_ok(r1, "merge", here, {"frr-bgp:bgp": {"address-family": content}})
    wanted = {session: hop or session for session, hop in sessions.items()}
    if family(prefix) == "ipv6" and wanted.get(PLAIN) == PLAIN:
        wanted[PLAIN] = EXTENDED
    try:
        # what the neighbors had before can be what they are to get
        expect(partial(copy_has, r1, vrf, prefix, leaf, value))
        expect(partial(same, partial(told_in, sessions, prefix), wanted), count=15)
        # and the packets go where the route itself goes, for a network to blue
        goes = partial(goes_like_its_source, r1, prefix)
        if prefix == NETWORK6:
            goes = partial(
                same, partial(forwarding, r1, "red", prefix), [(None, "blue")]
            )
        expect(goes, count=15)
    finally:
        edit_ok(r1, "remove", here + leaking + "/" + leaf)


def copy_has(r1, vrf, prefix, leaf, value):
    "None when the copy was written with the setting. Each policy sets a metric."
    copies = paths(r1, "vpn" if vrf == "blue" else vrf, prefix)
    if not copies:
        return "no copy of " + prefix
    if leaf != "export-next-hop":
        return None if copies[0].get("metric") == 77 else "metric of %s" % copies[0]
    hops = [hop.get("ip", "") for hop in copies[0].get("nexthops", [])]
    if any(hop.endswith(value) for hop in hops):
        return None
    return "{} {}: {} has {}".format(leaf, value, prefix, hops)


#
# The check for own addresses
#


@pytest.mark.parametrize("next_hop", [None, "10.0.3.1", "10.0.1.1"])
def test_answer_about_the_next_hop_of_the_source(r1, next_hop):
    """The next hop of the source gets another gateway. The copies stay valid,
    also when the export's next hop is an address of r1 in blue."""
    with export_next_hop(r1, IPV4, next_hop):
        if next_hop:
            expect(partial(same, partial(told, IPV4, PLAIN), [next_hop]))
        expect(partial(all_valid, r1, IPV4, "blue", "vpn", "red"))
        with far_by_another_gateway(r1, "10.0.1.5"):
            wanted = [("10.0.1.5", "r1-eth0")]
            expect(partial(same, partial(forwarding, r1, "blue", IPV4), wanted))
            expect(partial(all_valid, r1, IPV4, "blue", "vpn", "red"), count=15)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s", *sys.argv[1:]]))
