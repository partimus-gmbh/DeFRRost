#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A numbered neighbor with the extended next hop capability turns on IPv6
router advertisements on the interface its address resolves over, when its
session starts.

r1 has two iBGP neighbors on r2: 2001:db8::2 with extended next hop and the
ipv4-unicast family, and 2001:db8:f::2 with ipv6-unicast, whose routes r1's
import route-map moves to the next hop 2001:db8::2. Those routes keep r1's
next hop cache entry of 2001:db8::2 resolved while the first neighbor is
removed and made again: the new neighbor attaches to an entry zebra has
answered already, and must still get its router advertisements.
"""

import os
import sys
import json
import functools
import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.mgmt_edit import edit_ok

pytestmark = [pytest.mark.bgpd]

ENHE_NEIGHBOR = "2001:db8::2"
NEIGHBOR_XPATH = (
    "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp"
    "/neighbor[address='%s']" % ENHE_NEIGHBOR
)
RA_KEYS = ("ndAdvertisedReachableTimeMsecs", "ndAdvertisedRetransmitIntervalMsecs")


def build_topo(tgen):
    tgen.add_router("r1")
    tgen.add_router("r2")

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for rname, router in tgen.routers().items():
        router.load_config(
            TopoRouter.RD_ZEBRA, os.path.join(CWD, "{}/zebra.conf".format(rname))
        )
        router.load_config(
            TopoRouter.RD_BGP,
            os.path.join(CWD, "{}/bgpd.conf".format(rname)),
            "--model",
        )

    tgen.start_router()
    tgen.gears["r1"].vtysh_cmd("debug bgp nht")


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def _neighbor_established(router):
    output = json.loads(router.vtysh_cmd("show bgp neighbor %s json" % ENHE_NEIGHBOR))
    expected = {ENHE_NEIGHBOR: {"bgpState": "Established"}}
    return topotest.json_cmp(output, expected)


def _nexthop_held_by_route(router):
    "The next hop cache entry of the neighbor's address is resolved and has a path."
    output = json.loads(router.vtysh_cmd("show bgp nexthop json"))
    entry = output.get("ipv6", {}).get(ENHE_NEIGHBOR)
    if entry is None:
        return "no next hop cache entry for {}: {}".format(ENHE_NEIGHBOR, output)
    if entry.get("valid") is not True or entry.get("pathCount", 0) < 1:
        return "entry not resolved or without a path: {}".format(entry)
    return None


def _route_on_neighbor_nexthop(router):
    output = json.loads(
        router.vtysh_cmd("show bgp ipv6 unicast 2001:db8:99::2/128 json")
    )
    expected = {"paths": [{"valid": True, "nexthops": [{"ip": ENHE_NEIGHBOR}]}]}
    return topotest.json_cmp(output, expected)


def _interface_ra(router, want):
    output = json.loads(router.vtysh_cmd("show interface json"))
    if "r1-eth0" not in output:
        return "no r1-eth0 in show interface: {}".format(output)
    present = all(key in output["r1-eth0"] for key in RA_KEYS)
    if present != want:
        return "router advertisements on r1-eth0: {}, want {}".format(present, want)
    return None


def _expect(func, what, count=60):
    _, result = topotest.run_and_expect(func, None, count=count, wait=1)
    assert result is None, "{}: {}".format(what, result)


def test_converge():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    _expect(functools.partial(_neighbor_established, r1), "neighbor not up")
    _expect(
        functools.partial(_route_on_neighbor_nexthop, r1),
        "route not on the neighbor's address",
    )
    _expect(functools.partial(_nexthop_held_by_route, r1), "next hop entry")
    _expect(functools.partial(_interface_ra, r1, True), "RAs at the session start")


def test_neighbor_removed_ra_stops():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    edit_ok(r1, "delete", NEIGHBOR_XPATH)

    _expect(functools.partial(_interface_ra, r1, False), "RAs after the removal")
    _expect(
        functools.partial(_nexthop_held_by_route, r1),
        "next hop entry after the removal",
    )


def test_neighbor_made_again_ra_starts():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    edit_ok(
        r1,
        "merge",
        "/frr-services:services",
        {
            "frr-services:services": {
                "l3vpn": [
                    {
                        "name": "default",
                        "frr-bgp:bgp": {
                            "neighbor": [
                                {
                                    "address": ENHE_NEIGHBOR,
                                    "remote-as": "internal",
                                    "timers": {
                                        "keepalive": 1,
                                        "holdtime": 3,
                                        "connect-retry": 1,
                                    },
                                    "capability": {"extended-next-hop": True},
                                    "address-family": {
                                        "ipv4-unicast": {"admin-state": "enable"},
                                        "ipv6-unicast": {"admin-state": "disable"},
                                    },
                                }
                            ]
                        },
                    }
                ]
            }
        },
    )

    _expect(functools.partial(_neighbor_established, r1), "neighbor not up again")
    _expect(functools.partial(_interface_ra, r1, True), "RAs at the new session start")


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
