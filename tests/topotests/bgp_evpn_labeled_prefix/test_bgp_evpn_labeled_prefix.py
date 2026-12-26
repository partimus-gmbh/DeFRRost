#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
EVPN IP prefix routes with a label and no encapsulation, for a VRF that
imports from the VPN.

    [r1] r1-eth0 --- x-eth0 [x]

x is ExaBGP (lib/exabgp6_peer.py) and sends r1 one route of each family over
one EVPN session, once. r1 has no VPN neighbor. The routes go through the VPN
table of r1's default instance to its VRF c1, which imports their route
target, 65000:77.

c1 has the routes whenever it imports them, whatever came first: the routes,
the import, or the VRF in the kernel. x does not send them again, and no
session is reset. That holds with retain-all-vpn-routes false, where the VPN
table keeps only what a VRF imports, and with true, the default.
"""

import json
import os
import sys
from functools import partial

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import bgp_copies, exabgp6_peer, topotest
from lib.mgmt_edit import config_loads_ok, edits_ok, vrf_xpath
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]

X = "10.0.0.9"
RD = X + ":1"
PREFIXES = {"ipv4": "192.0.2.0/24", "ipv6": "2001:db8:2::/48"}
# the route target 65000:77 and no other community, so no encapsulation
ECOM = "0002fde80000004d"

INJECTOR = []


def routes():
    "One IP prefix route of each family."
    return [
        {"type": 5, "rd": RD, "prefix": p, "vni": 100, "ecom": ECOM, "nexthop": X}
        for p in PREFIXES.values()
    ]


def build_topo(tgen):
    "r1 and x on one link."
    tgen.add_router("r1")
    tgen.add_host("x", X + "/24", "via 10.0.0.1")
    tgen.add_link(tgen.gears["r1"], tgen.gears["x"])


def vrf_device(router, there):
    "The VRF c1 of the kernel."
    if there:
        router.cmd_raises("ip link add c1 type vrf table 1001")
        router.cmd_raises("ip link set c1 up")
    else:
        router.cmd_raises("ip link del c1")


def setup_module(mod):
    if not exabgp6_peer.installed():
        pytest.skip("ExaBGP 6 is not installed")
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    vrf_device(r1, True)
    r1.load_frr_config(
        os.path.join(CWD, "r1/frr.conf"), extra_daemons=[("bgpd", "--model")]
    )
    tgen.start_router()
    x = exabgp6_peer.Peer(tgen.gears["x"], tgen.logdir, "x", X, ["10.0.0.1"])
    INJECTOR.append(x)
    x.start(routes())


def teardown_module(_mod):
    for injector in INJECTOR:
        injector.stop()
    get_topogen().stop_topology()


def _in_the_vrf(router, there):
    "None when c1 has each route, or none of them."
    found = {}
    for family, prefix in PREFIXES.items():
        out = json.loads(router.vtysh_cmd("show bgp vrf c1 %s unicast json" % family))
        found[family] = len(out.get("routes", {}).get(prefix, []))
    want = {family: 1 if there else 0 for family in PREFIXES}
    return None if found == want else "paths in c1 %s, expected %s" % (found, want)


def _received(router):
    "None when r1 has both routes of x in its EVPN table."
    out = router.vtysh_cmd("show bgp l2vpn evpn route type 5 json")
    missing = [
        prefix
        for prefix in PREFIXES.values()
        if "[%s]" % prefix.split("/")[0] not in out
    ]
    return "not received: %s" % missing if missing else None


def expect(func, *args):
    "func answers None within the time a loaded runner needs."
    _, result = topotest.run_and_expect(partial(func, *args), None, count=30, wait=1)
    assert result is None, result


def _copies(router, count):
    "None when the VPN table has count copies of the routes, as the record says."
    found = bgp_copies.copies(router)["counts"]["linksVpnProjection"]
    return None if found == count else "%s copies, expected %s" % (found, count)


def in_the_vrf(router, there, step, copies=None):
    "c1 has both routes or none, the VPN table has copies, and the audit finds no error."
    expect(_in_the_vrf, router, there)
    if copies is None:
        copies = len(PREFIXES) if there else 0
    expect(_copies, router, copies)
    bgp_copies.check(step)


def import_set(router, on):
    "c1 imports from the VPN in both families, or in none. One commit."
    edits_ok(
        router,
        [
            (
                "merge",
                vrf_xpath(
                    "c1",
                    "/frr-bgp:bgp/address-family/%s-unicast/vpn-leaking" % family,
                ),
                {"frr-bgp:vpn-leaking": {"import-from-vpn": on}},
            )
            for family in PREFIXES
        ],
    )


def keep_all_set(router, on):
    "The VPN table keeps the routes that no VRF imports, or not. One commit."
    edits_ok(
        router,
        [
            (
                "merge",
                vrf_xpath("default", "/frr-bgp:bgp/address-family/%s-vpn" % family),
                {"frr-bgp:%s-vpn" % family: {"retain-all-vpn-routes": on}},
            )
            for family in PREFIXES
        ],
    )


def test_the_configuration_loads():
    "mgmtd took r1's tree."
    config_loads_ok(get_topogen().gears["r1"])


def test_the_routes_come_to_a_vrf_that_imports():
    "The import was there first."
    r1 = get_topogen().gears["r1"]
    expect(_received, r1)
    in_the_vrf(r1, True, "the import first")


def test_the_vrf_stops_and_imports_again():
    "The routes are in the EVPN table all the time."
    r1 = get_topogen().gears["r1"]
    import_set(r1, False)
    in_the_vrf(r1, False, "the import ends")
    import_set(r1, True)
    expect(_received, r1)
    in_the_vrf(r1, True, "the import is back")


def test_the_vrf_of_the_kernel_goes_and_comes_back():
    "An interface manager that is restarted makes the VRF anew."
    r1 = get_topogen().gears["r1"]
    # by itself: the import is there before the routes are sent
    INJECTOR[0].stop()
    import_set(r1, True)
    INJECTOR[0].start(routes())
    expect(_received, r1)
    in_the_vrf(r1, True, "the routes sent again")
    vrf_device(r1, False)
    in_the_vrf(r1, False, "the VRF gone")
    vrf_device(r1, True)
    expect(_received, r1)
    in_the_vrf(r1, True, "the VRF back")


def test_the_leaf_is_switched_on():
    "The routes that nobody imports come into the VPN table, and go with the leaf."
    r1 = get_topogen().gears["r1"]
    import_set(r1, False)
    in_the_vrf(r1, False, "no import")
    keep_all_set(r1, True)
    in_the_vrf(r1, False, "every route is kept", copies=len(PREFIXES))
    keep_all_set(r1, False)
    in_the_vrf(r1, False, "no route is kept")


def test_every_route_is_kept():
    "The leaf is true: the routes are in the VPN table before c1 imports."
    r1 = get_topogen().gears["r1"]
    INJECTOR[0].stop()
    keep_all_set(r1, True)
    import_set(r1, False)
    INJECTOR[0].start(routes())
    expect(_received, r1)
    in_the_vrf(r1, False, "kept without an import", copies=len(PREFIXES))
    import_set(r1, True)
    in_the_vrf(r1, True, "kept, the import later")
    vrf_device(r1, False)
    in_the_vrf(r1, False, "kept, the VRF gone", copies=len(PREFIXES))
    vrf_device(r1, True)
    in_the_vrf(r1, True, "kept, the VRF back")


def test_the_routes_are_withdrawn():
    "No copy outlives its route."
    r1 = get_topogen().gears["r1"]
    INJECTOR[0].stop()
    in_the_vrf(r1, False, "the session down")


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
