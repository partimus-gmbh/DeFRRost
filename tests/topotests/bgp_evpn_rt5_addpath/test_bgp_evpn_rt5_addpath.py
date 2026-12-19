#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2025 Tuetuopay <tuetuopay@me.com>

"""
Tests if AddPath works for EVPN.

Here, we have two routers c1 and c2 announcing the same destination to a router r1. r1 exports the
received prefixes as EVPN type-5 routes, with the nexthop as the gateway-ip.
Using addpath, r2 should receive all paths to the destination instead of only the best one. Paths
are reflected by rr that acts as a route-reflector.
R3 will serve as an injector for the type-2 routes corresponding to c1/c2. FRR will not resolve
locally attached overlay index, so this is only a "means to an end".

Here we test:
- export using r1
- import using r2
- passthrough using rr

Topology:
                                       ┌────────┐
                                       │        │
                                       │   rr   │
                                       │        │  ┌────────┐
                        10.0.0.0/31    └───┬────┘  │        │
       ┌───────────────┐                   │    ┌──┤   r2   │
       │               │                   │    │  │        │
       │ c1 / AS 64000 ├──┐                ├────┘  └────────┘
       │               │  │    ┌────────┐  │       ┌────────┐
       └───────────────┘  └────┤        │  │       │        │
                               │   r1   ├──┴───────┤   r3   │
       ┌───────────────┐  ┌────┤        │          │        │
       │               │  │    └────────┘          └────────┘
       │ c2 / AS 64000 ├──┘             10.0.0.8/29
       │               │
       └───────────────┘
                        10.0.0.2/31
          AS 64000                          AS 64001
"""

import functools
import json
import os
import re
import sys
import pytest
from typing import Optional

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.evpn,
]

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import TopoRouter, Topogen, get_topogen
from lib.topolog import logger
from lib.topotest import json_cmp_result
from lib.mgmt_edit import (
    edit_ok,
    edits_ok,
    vrf_xpath,
)

R1_IPV4 = "/frr-vrf:vrf[name='vrf100']/frr-services:l3vpn/domain[name='dc']/evpn/ip-prefix-routes/ipv4"
IMPORT_MAP = "/neighbor[address='%s']/address-family/ipv4-unicast/import-route-map"
ADDPATH_RX = "/neighbor[address='%s']/address-family/l2vpn-evpn/addpath/receive"
NETWORK = "/address-family/ipv4-unicast/network[prefix='10.0.0.0/24']"


def vrf_entry(name, entry):
    "The document of the vrf entry name with the children entry."
    return {"frr-vrf:vrf": [dict(entry, name=name)]}


def bgp_xpath(name):
    return vrf_xpath(name, "/frr-bgp:bgp")


def bgp_merge(node, name, bgp):
    "Merge bgp into the BGP instance of vrf name."
    edit_ok(node, "merge", vrf_xpath(name), vrf_entry(name, {"frr-bgp:bgp": bgp}))


def peer_shutdown(node, name, peer, down=True):
    "Shut a peer of vrf name's BGP instance down, or bring it back."
    if down:
        down = {"address": peer, "admin-state": "disable"}
        bgp_merge(node, name, {"neighbor": [down]})
    else:
        xpath = bgp_xpath(name) + "/neighbor[address='%s']/admin-state" % peer
        edit_ok(node, "remove", xpath)


def ipv4_prefix_routes(leaves):
    "r1's vrf100 IPv4 prefix route leaves as services data."
    evpn = {"ip-prefix-routes": {"ipv4": leaves}}
    domain = {"name": "dc", "evpn": evpn}
    return vrf_entry("vrf100", {"frr-services:l3vpn": {"domain": [domain]}})


def evpn_addpath(peer, addpath):
    return {
        "neighbor": [
            {
                "address": peer,
                "address-family": {"l2vpn-evpn": {"addpath": addpath}},
            }
        ]
    }


def import_map(peer, name):
    return {
        "neighbor": [
            {
                "address": peer,
                "address-family": {"ipv4-unicast": {"import-route-map": name}},
            }
        ]
    }


# The best path of each neighboring AS needs deterministic MED.
PER_AS = dict(
    evpn_addpath("10.0.0.9", {"send": "best-per-neighbor-as"}),
    **{"best-path": {"med": {"deterministic": True}}},
)
ALL_PATHS = evpn_addpath("10.0.0.9", {"send": "all"})


def setup_module(mod):
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")

    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")

    topodef = {"s1": ("c1", "r1"), "s2": ("c2", "r1"), "s3": ("r1", "r2", "r3", "rr")}
    tgen = Topogen(topodef, mod.__name__)
    tgen.start_topology()

    # L3 SVI only
    tgen.net["r1"].cmd(
        """
        ip link add vrf100 up type vrf table 100
        ip link add br100 up master vrf100 type bridge
        ip link add vxlan100 up master br100 type vxlan id 100 dstport 4789 local 10.0.0.10 nolearning
        ip link set r1-eth0 master vrf100
        ip link set r1-eth1 master vrf100
    """
    )
    # L3 + L2 SVIs
    tgen.net["r2"].cmd(
        """
        ip link add vrf100 up type vrf table 100
        ip link add br100 up master vrf100 type bridge
        ip link add vxlan100 up master br100 type vxlan id 100 dstport 4789 local 10.0.0.11 nolearning
        ip link add br10 up master vrf100 type bridge
        ip link add vxlan10 up master br10 type vxlan id 10 dstport 4789 local 10.0.0.11 nolearning
        ip addr add 10.0.0.1/31 dev br10
        ip addr add 10.0.0.3/31 dev br10
    """
    )
    # L2 SVI only
    tgen.net["r3"].cmd(
        """
        ip link add vrf100 up type vrf table 100
        ip link add br10 up master vrf100 type bridge
        ip link add vxlan10 up master br10 type vxlan id 10 dstport 4789 local 10.0.0.12 nolearning
        ip link add dummy-c1 up master br10 type dummy
        ip link add dummy-c2 up master br10 type dummy
        ip addr add 10.0.0.1/31 dev br10
        ip addr add 10.0.0.3/31 dev br10
        bridge fdb add 00:00:00:00:00:c1 dev dummy-c1 master static
        bridge fdb add 00:00:00:00:00:c2 dev dummy-c2 master static
        ip neigh add 10.0.0.0 dev br10 lladdr 00:00:00:00:00:c1
        ip neigh add 10.0.0.2 dev br10 lladdr 00:00:00:00:00:c2
    """
    )
    # ip link add br100 up master vrf100 type bridge
    # ip link add vxlan100 up master br100 type vxlan id 100 dstport 4789 local 10.0.0.12 nolearning

    for name, router in tgen.routers().items():
        router.load_frr_config()
    tgen.start_router()


def teardown_module(mod):
    get_topogen().stop_topology()


def _converge_fn(
    router: TopoRouter, command: str, expected: dict, not_vtep: bool = False
):
    def _converge() -> Optional[json_cmp_result]:
        output: str = router.vtysh_cmd(command)
        if not_vtep:
            assert (
                output is not ""
            ), "Could not access the EVPN RIB on non-VTEP speaker."
        return topotest.json_cmp(json.loads(output), expected)

    return functools.partial(_converge)


EXPECTED_R1_IPV4_BASELINE = {
    "routes": {
        "10.0.0.0/24": [
            {
                "aspath": {"string": "64000"},
                "valid": True,
                "multipath": True,
                "nexthops": [{"ip": "10.0.0.0"}],
            },
            {
                "aspath": {"string": "64000"},
                "valid": True,
                "multipath": True,
                "nexthops": [{"ip": "10.0.0.2"}],
            },
        ],
    },
    "totalRoutes": 1,
    "totalPaths": 2,
}
EXPECTED_R2_IPV4_BASELINE = {
    "routes": {
        "10.0.0.0/24": [
            {
                "importedFrom": "10.0.0.10:1",
                "aspath": {"string": "64000"},
                "valid": True,
                "multipath": True,
                "nexthops": [{"ip": "10.0.0.0"}],
            },
            {
                "aspath": {"string": "64000"},
                "valid": True,
                "multipath": True,
                "nexthops": [{"ip": "10.0.0.2"}],
            },
        ],
    },
    "totalRoutes": 1,
    "totalPaths": 2,
}


def _ensure_baseline(tgen: Topogen):
    logger.info("Check IPv4 routes on R2")
    expected = EXPECTED_R2_IPV4_BASELINE
    f = _converge_fn(
        tgen.gears["r2"], "show bgp vrf vrf100 ipv4 unicast detail json", expected
    )
    _, result = topotest.run_and_expect(f, None, count=60, wait=1)
    assert result is None, "Multipath routes should be in overlay VRF"


def test_bgp_evpn_rt5_addpath_basic():
    """
    Basic test for the simple case. Tests taht routes are there, with expected parameters and such.
    """

    tgen: Topogen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("Check IPv4 routes on R1")
    expected = EXPECTED_R1_IPV4_BASELINE
    f = _converge_fn(
        tgen.gears["r1"], "show bgp vrf vrf100 ipv4 unicast detail json", expected
    )
    _, result = topotest.run_and_expect(f, None, count=60, wait=1)
    assert result is None, "Multipath routes should be in overlay VRF"

    logger.info("Check EVPN routes on R1")
    expected = {
        "10.0.0.10:1": {
            "[5]:[0]:[24]:[10.0.0.0]": {
                "paths": [
                    [
                        {
                            "vni": "100",
                            "gatewayIP": "10.0.0.0",
                            "aspath": {"string": "64000"},
                            "valid": True,
                            "local": True,
                            "multipath": True,
                            "nexthops": [{"ip": "10.0.0.10"}],
                        },
                    ],
                    [
                        {
                            "vni": "100",
                            "gatewayIP": "10.0.0.2",
                            "aspath": {"string": "64000"},
                            "valid": True,
                            "local": True,
                            "multipath": True,
                            "nexthops": [{"ip": "10.0.0.10"}],
                        },
                    ],
                ],
            },
        },
        "numPrefix": 1,
        "numPaths": 2,
    }
    f = _converge_fn(
        tgen.gears["r1"], "show bgp l2vpn evpn route detail type prefix json", expected
    )
    _, result = topotest.run_and_expect(f, None, count=60, wait=1)
    assert result is None, "Multipath routes should be exported to EVPN"

    logger.info("Check EVPN routes on RR")
    expected = {
        "10.0.0.10:1": {
            "[5]:[0]:[24]:[10.0.0.0]": {
                "paths": [
                    [
                        {
                            "vni": "100",
                            "gatewayIP": "10.0.0.0",
                            "aspath": {"string": "64000"},
                            "valid": True,
                            "multipath": True,
                            "nexthops": [{"ip": "10.0.0.10"}],
                        },
                    ],
                    [
                        {
                            "vni": "100",
                            "gatewayIP": "10.0.0.2",
                            "aspath": {"string": "64000"},
                            "valid": True,
                            "multipath": True,
                            "nexthops": [{"ip": "10.0.0.10"}],
                        },
                    ],
                ],
            },
        },
        "numPrefix": 1,
        "numPaths": 2,
    }
    f = _converge_fn(
        tgen.gears["rr"],
        "show bgp l2vpn evpn route detail type prefix json",
        expected,
        not_vtep=True,
    )
    _, result = topotest.run_and_expect(f, None, count=60, wait=1)
    assert result is None, "All EVPN paths should be present in RR"

    logger.info("Check EVPN routes on R2")
    expected = {
        "10.0.0.10:1": {
            "[5]:[0]:[24]:[10.0.0.0]": {
                "paths": [
                    [
                        {
                            "vni": "100",
                            "gatewayIP": "10.0.0.0",
                            "aspath": {"string": "64000"},
                            "valid": True,
                            "multipath": True,
                            "nexthops": [{"ip": "10.0.0.10"}],
                        },
                    ],
                    [
                        {
                            "vni": "100",
                            "gatewayIP": "10.0.0.2",
                            "aspath": {"string": "64000"},
                            "valid": True,
                            "multipath": True,
                            "nexthops": [{"ip": "10.0.0.10"}],
                        },
                    ],
                ],
            },
        },
        "numPrefix": 1,
        "numPaths": 2,
    }
    f = _converge_fn(
        tgen.gears["r2"], "show bgp l2vpn evpn route detail type prefix json", expected
    )
    _, result = topotest.run_and_expect(f, None, count=60, wait=1)
    assert result is None, "All EVPN paths should be present in R2"

    logger.info("Check IPv4 routes on R2")
    expected = {
        "routes": {
            "10.0.0.0/24": [
                {
                    "importedFrom": "10.0.0.10:1",
                    "aspath": {"string": "64000"},
                    "valid": True,
                    "multipath": True,
                    "nexthops": [{"ip": "10.0.0.0"}],
                },
                {
                    "aspath": {"string": "64000"},
                    "valid": True,
                    "multipath": True,
                    "nexthops": [{"ip": "10.0.0.2"}],
                },
            ],
        },
        "totalRoutes": 1,
        "totalPaths": 2,
    }
    f = _converge_fn(
        tgen.gears["r2"], "show bgp vrf vrf100 ipv4 unicast detail json", expected
    )
    _, result = topotest.run_and_expect(f, None, count=60, wait=1)
    assert result is None, "Multipath routes should be imported in overlay VRF"

    logger.info("Check FIB on R2")
    expected = {
        "10.0.0.0/24": [
            {
                "selected": True,
                "installed": True,
                "nexthops": [
                    {
                        "fib": True,
                        "ip": "10.0.0.0",
                        "interfaceName": "br10",
                        "active": True,
                    },
                    {
                        "fib": True,
                        "ip": "10.0.0.2",
                        "interfaceName": "br10",
                        "active": True,
                    },
                ],
            },
        ],
    }
    f = _converge_fn(
        tgen.gears["r2"], "show ip route vrf vrf100 10.0.0.0/24 json", expected
    )
    _, result = topotest.run_and_expect(f, None, count=60, wait=1)
    assert result is None, "Multipath routes should be installed in FIB"


def test_bgp_evpn_rt5_addpath_summary_rib_count():
    """EVPN summary counts prefixes across RDs, not RDs or AddPath paths."""
    tgen: Topogen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    rr = tgen.gears["rr"]

    logger.info("Wait for both exported Type-5 paths on RR")
    expected = {
        "10.0.0.10:1": {
            "[5]:[0]:[24]:[10.0.0.0]": {
                "paths": [
                    [{"gatewayIP": "10.0.0.0"}],
                    [{"gatewayIP": "10.0.0.2"}],
                ],
            },
        },
        "numPrefix": 1,
        "numPaths": 2,
    }
    check_routes = _converge_fn(
        rr, "show bgp l2vpn evpn route detail type prefix json", expected
    )
    _, result = topotest.run_and_expect(check_routes, None, count=130, wait=1)
    assert result is None, "Both Type-5 paths must reach RR: {}".format(result)

    def _check_summary():
        routes = json.loads(rr.vtysh_cmd("show bgp l2vpn evpn route json"))
        num_prefix = routes.get("numPrefix")
        num_paths = routes.get("numPaths")
        if not isinstance(num_prefix, int) or not isinstance(num_paths, int):
            return "EVPN route counters missing: {}".format(routes)
        num_rd = sum(isinstance(value, dict) for value in routes.values())

        # Keep the old RD count and an incorrect path count distinguishable.
        if not num_prefix > num_rd >= 2:
            return "Need multiple RDs and more prefixes than RDs: {}".format(routes)
        if num_paths <= num_prefix:
            return "Need multiple paths for an EVPN prefix: {}".format(routes)

        summary = json.loads(rr.vtysh_cmd("show bgp l2vpn evpn summary json"))
        output = rr.vtysh_cmd("show bgp l2vpn evpn summary")
        match = re.search(r"^RIB entries (\d+),", output, re.MULTILINE)
        if match is None:
            return "RIB entries missing from EVPN summary: {}".format(output)

        return topotest.json_cmp(
            {"ribCount": summary.get("ribCount"), "ribEntries": int(match.group(1))},
            {"ribCount": num_prefix, "ribEntries": num_prefix},
        )

    logger.info("Check EVPN summary RIB entries against prefixes on RR")
    _, result = topotest.run_and_expect(_check_summary, None, count=130, wait=1)
    assert result is None, "EVPN summary must count prefixes per RD: {}".format(result)


def test_bgp_evpn_rt5_addpath_withdraw():
    """
    Tests if a withdrawn route is properly un-exported from EVPN, and re-advertised back.
    This allows us to know the basic mechanism of propagation works across the RR, so we only need
    to test the edge routers in other, more complex tests.
    """

    tgen: Topogen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    _ensure_baseline(tgen)

    logger.info("Withdrawing path through C1")
    c1: TopoRouter = tgen.gears["c1"]
    edit_ok(c1, "delete", bgp_xpath("default") + NETWORK)

    expected = {
        "routes": {
            "10.0.0.0/24": [
                {
                    "aspath": {"string": "64000"},
                    "valid": True,
                    "nexthops": [{"ip": "10.0.0.2"}],
                },
            ],
        },
        "totalRoutes": 1,
        "totalPaths": 1,
    }
    f = _converge_fn(
        tgen.gears["r1"], "show bgp vrf vrf100 ipv4 unicast detail json", expected
    )
    _, result = topotest.run_and_expect(f, None, count=60, wait=1)
    assert result is None, "Route through C1 should be absent from overlay VRF"

    logger.info("Check EVPN routes on R1")
    expected = {
        "10.0.0.10:1": {
            "[5]:[0]:[24]:[10.0.0.0]": {
                "paths": [
                    [
                        {
                            "vni": "100",
                            "gatewayIP": "10.0.0.2",
                            "aspath": {"string": "64000"},
                            "valid": True,
                            "local": True,
                            "nexthops": [{"ip": "10.0.0.10"}],
                        },
                    ],
                ],
            },
        },
        "numPrefix": 1,
        "numPaths": 1,
    }
    f = _converge_fn(
        tgen.gears["r1"], "show bgp l2vpn evpn route detail type prefix json", expected
    )
    _, result = topotest.run_and_expect(f, None, count=60, wait=1)
    assert result is None, "Path through C1 should be withdrawn from EVPN"

    logger.info("Check EVPN routes on RR")
    expected = {
        "10.0.0.10:1": {
            "[5]:[0]:[24]:[10.0.0.0]": {
                "paths": [
                    [
                        {
                            "vni": "100",
                            "gatewayIP": "10.0.0.2",
                            "aspath": {"string": "64000"},
                            "valid": True,
                            "nexthops": [{"ip": "10.0.0.10"}],
                        },
                    ],
                ],
            },
        },
        "numPrefix": 1,
        "numPaths": 1,
    }
    f = _converge_fn(
        tgen.gears["rr"],
        "show bgp l2vpn evpn route detail type prefix json",
        expected,
        not_vtep=True,
    )
    _, result = topotest.run_and_expect(f, None, count=60, wait=1)
    assert result is None, "Path through C1 should be absent from EVPN on the RR"

    logger.info("Check EVPN routes on R2")
    expected = {
        "10.0.0.10:1": {
            "[5]:[0]:[24]:[10.0.0.0]": {
                "paths": [
                    [
                        {
                            "vni": "100",
                            "gatewayIP": "10.0.0.2",
                            "aspath": {"string": "64000"},
                            "valid": True,
                            "nexthops": [{"ip": "10.0.0.10"}],
                        },
                    ],
                ],
            },
        },
        "numPrefix": 1,
        "numPaths": 1,
    }
    f = _converge_fn(
        tgen.gears["r2"], "show bgp l2vpn evpn route detail type prefix json", expected
    )
    _, result = topotest.run_and_expect(f, None, count=60, wait=1)
    assert result is None, "Path through C1 should be absent from R2"

    logger.info("Check IPv4 routes on R2")
    expected = {
        "routes": {
            "10.0.0.0/24": [
                {
                    "aspath": {"string": "64000"},
                    "valid": True,
                    "nexthops": [{"ip": "10.0.0.2"}],
                },
            ],
        },
        "totalRoutes": 1,
        "totalPaths": 1,
    }
    f = _converge_fn(
        tgen.gears["r2"], "show bgp vrf vrf100 ipv4 unicast detail json", expected
    )
    _, result = topotest.run_and_expect(f, None, count=60, wait=1)
    assert result is None, "Path through C1 should be un-imported in R2"

    logger.info("Adding back path through C1")
    network = {"network": [{"prefix": "10.0.0.0/24"}]}
    bgp_merge(c1, "default", {"address-family": {"ipv4-unicast": network}})

    # ensure it is propagated back
    test_bgp_evpn_rt5_addpath_basic()


def test_bgp_evpn_rt5_addpath_transitions():
    """
    Tests a change in the advertise strategy between gateway-ip (so with addpath), and without
    overlay-index (so without addpath).
    Ensures the multipath routes are properly cleaned up, and properly advertised back.
    """

    tgen: Topogen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    _ensure_baseline(tgen)

    logger.info("Switching to bestpath advertisement")
    r1: TopoRouter = tgen.gears["r1"]
    edit_ok(r1, "remove", R1_IPV4 + "/gateway-ip")

    logger.info("Check IPv4 routes on R1")
    expected = EXPECTED_R1_IPV4_BASELINE
    f = _converge_fn(
        tgen.gears["r1"], "show bgp vrf vrf100 ipv4 unicast detail json", expected
    )
    _, result = topotest.run_and_expect(f, None, count=60, wait=1)
    assert result is None, "Multipath routes should be in overlay VRF"

    logger.info("Check EVPN routes on R1")
    expected = {
        "10.0.0.10:1": {
            "[5]:[0]:[24]:[10.0.0.0]": {
                "paths": [
                    [
                        {
                            "vni": "100",
                            "aspath": {"string": "64000"},
                            "valid": True,
                            "local": True,
                            "nexthops": [{"ip": "10.0.0.10"}],
                        },
                    ],
                ],
            },
        },
        "numPrefix": 1,
        "numPaths": 1,
    }
    f = _converge_fn(
        tgen.gears["r1"], "show bgp l2vpn evpn route detail type prefix json", expected
    )
    _, result = topotest.run_and_expect(f, None, count=60, wait=1)
    assert result is None, "Only the best path should be kept in R1"

    logger.info("Check EVPN routes on R1")
    expected = {
        "10.0.0.10:1": {
            "[5]:[0]:[24]:[10.0.0.0]": {
                "paths": [
                    [
                        {
                            "vni": "100",
                            "aspath": {"string": "64000"},
                            "valid": True,
                            "nexthops": [{"ip": "10.0.0.10"}],
                        },
                    ],
                ],
            },
        },
        "numPrefix": 1,
        "numPaths": 1,
    }
    f = _converge_fn(
        tgen.gears["r1"], "show bgp l2vpn evpn route detail type prefix json", expected
    )
    _, result = topotest.run_and_expect(f, None, count=60, wait=1)
    assert result is None, "Only the best path should be kept in R2"

    logger.info("Check IPv4 routes on R2")
    expected = {
        "routes": {
            "10.0.0.0/24": [
                {
                    "aspath": {"string": "64000"},
                    "valid": True,
                    "nexthops": [{"ip": "10.0.0.10"}],
                },
            ],
        },
        "totalRoutes": 1,
        "totalPaths": 1,
    }
    f = _converge_fn(
        tgen.gears["r2"], "show bgp vrf vrf100 ipv4 unicast detail json", expected
    )
    _, result = topotest.run_and_expect(f, None, count=60, wait=1)
    assert result is None, "Route should go through R1 now"

    logger.info("Switching back to gateway-ip")
    edit_ok(
        r1, "merge", vrf_xpath("vrf100"), ipv4_prefix_routes({"gateway-ip": "enable"})
    )

    # ensure we go back to the original state
    test_bgp_evpn_rt5_addpath_basic()


def test_bgp_evpn_rt5_addpath_route_map():
    """
    Tests that route-map addition and removal properly works, especially for route filtering and
    modification.
    """

    tgen: Topogen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    _ensure_baseline(tgen)

    logger.info("Adding drop route-map")
    r1: TopoRouter = tgen.gears["r1"]
    edit_ok(
        r1,
        "merge",
        "/frr-route-map:lib",
        {
            "frr-route-map:lib": {
                "route-map": [
                    {
                        "name": "drop-c2",
                        "entry": [
                            {
                                "sequence": 10,
                                "action": "deny",
                                "match-condition": [
                                    {
                                        "condition": "frr-bgp-route-map:ipv4-nexthop",
                                        "rmap-match-condition": {
                                            "frr-bgp-route-map:ipv4-address": "10.0.0.2"
                                        },
                                    }
                                ],
                            },
                            {"sequence": 20, "action": "permit"},
                        ],
                    }
                ]
            }
        },
    )
    edit_ok(
        r1,
        "merge",
        vrf_xpath("vrf100"),
        ipv4_prefix_routes({"export-route-map": "drop-c2"}),
    )

    logger.info("Check IPv4 routes on R1")
    expected = EXPECTED_R1_IPV4_BASELINE
    f = _converge_fn(
        tgen.gears["r1"], "show bgp vrf vrf100 ipv4 unicast detail json", expected
    )
    _, result = topotest.run_and_expect(f, None, count=60, wait=1)
    assert result is None, "R1 overlay shoud still have both paths"

    logger.info("Check EVPN routes on R1")
    expected = {
        "10.0.0.10:1": {
            "[5]:[0]:[24]:[10.0.0.0]": {
                "paths": [
                    [
                        {
                            "vni": "100",
                            "gatewayIP": "10.0.0.0",
                            "aspath": {"string": "64000"},
                            "valid": True,
                            "local": True,
                            "nexthops": [{"ip": "10.0.0.10"}],
                        },
                    ],
                ],
            },
        },
        "numPrefix": 1,
        "numPaths": 1,
    }
    f = _converge_fn(
        tgen.gears["r1"], "show bgp l2vpn evpn route detail type prefix json", expected
    )
    _, result = topotest.run_and_expect(f, None, count=60, wait=1)
    assert result is None, "Path through C2 should be withdrawn from EVPN"

    logger.info("Check IPv4 routes on R2")
    expected = {
        "routes": {
            "10.0.0.0/24": [
                {
                    "aspath": {"string": "64000"},
                    "valid": True,
                    "nexthops": [{"ip": "10.0.0.0"}],
                },
            ],
        },
        "totalRoutes": 1,
        "totalPaths": 1,
    }
    f = _converge_fn(
        tgen.gears["r2"], "show bgp vrf vrf100 ipv4 unicast detail json", expected
    )
    _, result = topotest.run_and_expect(f, None, count=60, wait=1)
    assert result is None, "Path through C2 should be un-imported in R2"

    logger.info("Changing for a preference update route-map")
    edits_ok(
        r1,
        [
            ("delete", "/frr-route-map:lib/route-map[name='drop-c2']", None),
            (
                "merge",
                "/frr-route-map:lib",
                {
                    "frr-route-map:lib": {
                        "route-map": [
                            {
                                "name": "set-pref",
                                "entry": [
                                    {
                                        "sequence": 10,
                                        "action": "permit",
                                        "match-condition": [
                                            {
                                                "condition": "frr-bgp-route-map:ipv4-nexthop",
                                                "rmap-match-condition": {
                                                    "frr-bgp-route-map:ipv4-address": "10.0.0.0"
                                                },
                                            }
                                        ],
                                        "set-action": [
                                            {
                                                "action": "frr-bgp-route-map:set-local-preference",
                                                "rmap-set-action": {
                                                    "frr-bgp-route-map:local-pref": "50"
                                                },
                                            }
                                        ],
                                    },
                                    {"sequence": 20, "action": "permit"},
                                ],
                            }
                        ]
                    }
                },
            ),
            (
                "merge",
                vrf_xpath("vrf100"),
                ipv4_prefix_routes({"export-route-map": "set-pref"}),
            ),
        ],
    )

    logger.info("Check IPv4 routes on R1")
    expected = EXPECTED_R1_IPV4_BASELINE
    f = _converge_fn(
        tgen.gears["r1"], "show bgp vrf vrf100 ipv4 unicast detail json", expected
    )
    _, result = topotest.run_and_expect(f, None, count=60, wait=1)
    assert result is None, "R1 overlay shoud still have both paths"

    logger.info("Check EVPN routes on R1")
    expected = {
        "10.0.0.10:1": {
            "[5]:[0]:[24]:[10.0.0.0]": {
                "paths": [
                    [
                        {
                            "gatewayIP": "10.0.0.2",
                            "valid": True,
                            "local": True,
                            "nexthops": [{"ip": "10.0.0.10"}],
                            "bestpath": {
                                "overall": True,
                                "selectionReason": "Local Pref",
                            },
                        },
                    ],
                    [
                        {
                            "gatewayIP": "10.0.0.0",
                            "local": True,
                            "nexthops": [{"ip": "10.0.0.10"}],
                            "locPrf": 50,
                        },
                    ],
                ],
            },
        },
        "numPrefix": 1,
        "numPaths": 2,
    }
    f = _converge_fn(
        tgen.gears["r1"], "show bgp l2vpn evpn route detail type prefix json", expected
    )
    _, result = topotest.run_and_expect(f, None, count=60, wait=1)
    assert result is None, "All paths, including non-best should be in EVPN"

    logger.info("Check EVPN routes on RR")
    expected = {
        "10.0.0.10:1": {
            "[5]:[0]:[24]:[10.0.0.0]": {
                "paths": [
                    [
                        {
                            "gatewayIP": "10.0.0.2",
                            "valid": True,
                            "nexthops": [{"ip": "10.0.0.10"}],
                            "bestpath": {
                                "overall": True,
                                "selectionReason": "Local Pref",
                            },
                        },
                    ],
                    [
                        {
                            "gatewayIP": "10.0.0.0",
                            "nexthops": [{"ip": "10.0.0.10"}],
                            "locPrf": 50,
                        },
                    ],
                ],
            },
        },
        "numPrefix": 1,
        "numPaths": 2,
    }
    f = _converge_fn(
        tgen.gears["rr"],
        "show bgp l2vpn evpn route detail type prefix json",
        expected,
        not_vtep=True,
    )
    _, result = topotest.run_and_expect(f, None, count=60, wait=1)
    assert result is None, "All paths, including non-best should be transmitted in EVPN"

    logger.info("Check EVPN routes on R2")
    expected = {
        "10.0.0.10:1": {
            "[5]:[0]:[24]:[10.0.0.0]": {
                "paths": [
                    [
                        {
                            "gatewayIP": "10.0.0.2",
                            "valid": True,
                            "nexthops": [{"ip": "10.0.0.10"}],
                            "bestpath": {
                                "overall": True,
                                "selectionReason": "Local Pref",
                            },
                        },
                    ],
                    [
                        {
                            "gatewayIP": "10.0.0.0",
                            "nexthops": [{"ip": "10.0.0.10"}],
                            "locPrf": 50,
                        },
                    ],
                ],
            },
        },
        "numPrefix": 1,
        "numPaths": 2,
    }
    f = _converge_fn(
        tgen.gears["r2"], "show bgp l2vpn evpn route detail type prefix json", expected
    )
    _, result = topotest.run_and_expect(f, None, count=60, wait=1)
    assert result is None, "All paths, including non-best should be transmitted in EVPN"

    logger.info("Check IPv4 routes on R2")
    expected = {
        "routes": {
            "10.0.0.0/24": [
                {
                    "importedFrom": "10.0.0.10:1",
                    "valid": True,
                    "nexthops": [{"ip": "10.0.0.2"}],
                    "locPrf": 100,
                    "bestpath": {"overall": True, "selectionReason": "Local Pref"},
                },
                {
                    "importedFrom": "10.0.0.10:1",
                    "nexthops": [{"ip": "10.0.0.0"}],
                    "locPrf": 50,
                },
            ],
        },
        "totalRoutes": 1,
        "totalPaths": 2,
    }
    f = _converge_fn(
        tgen.gears["r2"], "show bgp vrf vrf100 ipv4 unicast detail json", expected
    )
    _, result = topotest.run_and_expect(f, None, count=60, wait=1)
    assert (
        result is None
    ), "All paths, including non-best, should be imported in overlay VRF"

    logger.info("Remove advertise route-map and check that it is unused")
    edit_ok(r1, "remove", R1_IPV4 + "/export-route-map")

    def _check_route_map_unused():
        output = json.loads(r1.vtysh_cmd("show route-map-unused json"))
        if "set-pref" not in output.get("bgpd", {}):
            return "set-pref is still in use"
        return None

    _, result = topotest.run_and_expect(_check_route_map_unused, None, count=20, wait=1)
    assert result is None, (
        "set-pref should be unused after removing it from advertise " "ipv4 unicast"
    )

    logger.info("Cleaning up")
    edit_ok(r1, "delete", "/frr-route-map:lib/route-map[name='set-pref']")
    _ensure_baseline(tgen)


def test_bgp_evpn_rt5_addpath_session_down():
    """
    Ensures that no issues arise from a session going down, either shut or down.
    """

    tgen: Topogen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    _ensure_baseline(tgen)

    logger.info("Admin shutdown of the session with C1")
    r1: TopoRouter = tgen.gears["r1"]
    peer_shutdown(r1, "vrf100", "10.0.0.0")

    expected = {
        "routes": {
            "10.0.0.0/24": [
                {
                    "aspath": {"string": "64000"},
                    "valid": True,
                    "nexthops": [{"ip": "10.0.0.2"}],
                },
            ],
        },
        "totalRoutes": 1,
        "totalPaths": 1,
    }
    f = _converge_fn(
        tgen.gears["r1"], "show bgp vrf vrf100 ipv4 unicast detail json", expected
    )
    _, result = topotest.run_and_expect(f, None, count=60, wait=1)
    assert result is None, "Route through C1 should be absent from overlay VRF"

    logger.info("Check EVPN routes on R1")
    expected = {
        "10.0.0.10:1": {
            "[5]:[0]:[24]:[10.0.0.0]": {
                "paths": [
                    [
                        {
                            "vni": "100",
                            "gatewayIP": "10.0.0.2",
                            "aspath": {"string": "64000"},
                            "valid": True,
                            "local": True,
                            "nexthops": [{"ip": "10.0.0.10"}],
                        },
                    ],
                ],
            },
        },
        "numPrefix": 1,
        "numPaths": 1,
    }
    f = _converge_fn(
        tgen.gears["r1"], "show bgp l2vpn evpn route detail type prefix json", expected
    )
    _, result = topotest.run_and_expect(f, None, count=60, wait=1)
    assert result is None, "Path through C1 should be withdrawn from EVPN"

    logger.info("Check IPv4 routes on R2")
    expected = {
        "routes": {
            "10.0.0.0/24": [
                {
                    "aspath": {"string": "64000"},
                    "valid": True,
                    "nexthops": [{"ip": "10.0.0.2"}],
                },
            ],
        },
        "totalRoutes": 1,
        "totalPaths": 1,
    }
    f = _converge_fn(
        tgen.gears["r2"], "show bgp vrf vrf100 ipv4 unicast detail json", expected
    )
    _, result = topotest.run_and_expect(f, None, count=60, wait=1)
    assert result is None, "Path through C1 should be un-imported in R2"

    logger.info("Restore session to C1")
    peer_shutdown(r1, "vrf100", "10.0.0.0", False)
    _ensure_baseline(tgen)

    logger.info("Break session with C1")
    c1: TopoRouter = tgen.gears["c1"]
    peer_shutdown(c1, "default", "10.0.0.1")

    expected = {
        "routes": {
            "10.0.0.0/24": [
                {
                    "aspath": {"string": "64000"},
                    "valid": True,
                    "nexthops": [{"ip": "10.0.0.2"}],
                },
            ],
        },
        "totalRoutes": 1,
        "totalPaths": 1,
    }
    f = _converge_fn(
        tgen.gears["r1"], "show bgp vrf vrf100 ipv4 unicast detail json", expected
    )
    _, result = topotest.run_and_expect(f, None, count=60, wait=1)
    assert result is None, "Route through C1 should be absent from overlay VRF"

    logger.info("Check EVPN routes on R1")
    expected = {
        "10.0.0.10:1": {
            "[5]:[0]:[24]:[10.0.0.0]": {
                "paths": [
                    [
                        {
                            "vni": "100",
                            "gatewayIP": "10.0.0.2",
                            "aspath": {"string": "64000"},
                            "valid": True,
                            "local": True,
                            "nexthops": [{"ip": "10.0.0.10"}],
                        },
                    ],
                ],
            },
        },
        "numPrefix": 1,
        "numPaths": 1,
    }
    f = _converge_fn(
        tgen.gears["r1"], "show bgp l2vpn evpn route detail type prefix json", expected
    )
    _, result = topotest.run_and_expect(f, None, count=60, wait=1)
    assert result is None, "Path through C1 should be withdrawn from EVPN"

    logger.info("Check IPv4 routes on R2")
    expected = {
        "routes": {
            "10.0.0.0/24": [
                {
                    "aspath": {"string": "64000"},
                    "valid": True,
                    "nexthops": [{"ip": "10.0.0.2"}],
                },
            ],
        },
        "totalRoutes": 1,
        "totalPaths": 1,
    }
    f = _converge_fn(
        tgen.gears["r2"], "show bgp vrf vrf100 ipv4 unicast detail json", expected
    )
    _, result = topotest.run_and_expect(f, None, count=60, wait=1)
    assert result is None, "Path through C1 should be un-imported in R2"

    logger.info("Restore session with C1")
    peer_shutdown(c1, "default", "10.0.0.1", False)
    _ensure_baseline(tgen)


def test_bgp_evpn_rt5_addpath_disable_addpath_rx():
    """
    Ensures that an EVPN peer can opt out of multipath, and still recieves the best path.
    """

    tgen: Topogen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    _ensure_baseline(tgen)

    logger.info("Disable RX AddPath on R2")
    r2: TopoRouter = tgen.gears["r2"]
    bgp_merge(r2, "default", evpn_addpath("10.0.0.9", {"receive": False}))

    # 1. ensure that path through C1 wins due to a lower IP
    logger.info("Check EVPN routes on R2")
    expected = {
        "10.0.0.10:1": {
            "[5]:[0]:[24]:[10.0.0.0]": {
                "paths": [
                    [
                        {
                            "vni": "100",
                            "gatewayIP": "10.0.0.0",
                            "valid": True,
                            "nexthops": [{"ip": "10.0.0.10"}],
                        },
                    ],
                ],
            },
        },
        "numPrefix": 1,
        "numPaths": 1,
    }
    f = _converge_fn(r2, "show bgp l2vpn evpn route detail type prefix json", expected)
    _, result = topotest.run_and_expect(f, None, count=60, wait=1)
    assert result is None, "Path through C1 should be the only one left"

    logger.info("Check IPv4 routes on R2")
    expected = {
        "routes": {
            "10.0.0.0/24": [
                {
                    "valid": True,
                    "nexthops": [{"ip": "10.0.0.0"}],
                },
            ],
        },
        "totalRoutes": 1,
        "totalPaths": 1,
    }
    f = _converge_fn(r2, "show bgp vrf vrf100 ipv4 unicast detail json", expected)

    # 2. ensure an actually bestpath wins
    logger.info("Make path through C2 the preferred one")
    r1: TopoRouter = tgen.gears["r1"]
    edit_ok(
        r1,
        "merge",
        "/frr-route-map:lib",
        {
            "frr-route-map:lib": {
                "route-map": [
                    {
                        "name": "set-pref",
                        "entry": [
                            {
                                "sequence": 10,
                                "action": "permit",
                                "set-action": [
                                    {
                                        "action": "frr-bgp-route-map:set-local-preference",
                                        "rmap-set-action": {
                                            "frr-bgp-route-map:local-pref": "200"
                                        },
                                    }
                                ],
                            }
                        ],
                    }
                ]
            }
        },
    )
    bgp_merge(r1, "vrf100", import_map("10.0.0.2", "set-pref"))

    logger.info("Check IPv4 routes on R1")
    expected = {
        "routes": {
            "10.0.0.0/24": [
                {
                    "valid": True,
                    "nexthops": [{"ip": "10.0.0.2"}],
                    "locPrf": 200,
                    "bestpath": {"overall": True, "selectionReason": "Local Pref"},
                },
                {
                    "valid": True,
                    "nexthops": [{"ip": "10.0.0.0"}],
                },
            ],
        },
        "totalRoutes": 1,
        "totalPaths": 2,
    }
    f = _converge_fn(r1, "show bgp vrf vrf100 ipv4 unicast detail json", expected)
    _, result = topotest.run_and_expect(f, None, count=60, wait=1)
    assert result is None, "Path through C2 should be the best one"

    logger.info("Check EVPN routes on RR")
    expected = {"numPrefix": 1, "numPaths": 2}
    f = _converge_fn(
        tgen.gears["rr"],
        "show bgp l2vpn evpn route detail type prefix json",
        expected,
        not_vtep=True,
    )
    assert result is None, "All should still be sent by R1"

    logger.info("Check EVPN routes on R2")
    expected = {
        "10.0.0.10:1": {
            "[5]:[0]:[24]:[10.0.0.0]": {
                "paths": [
                    [
                        {
                            "vni": "100",
                            "gatewayIP": "10.0.0.2",
                            "valid": True,
                            "nexthops": [{"ip": "10.0.0.10"}],
                            "locPrf": 200,
                        },
                    ],
                ],
            },
        },
        "numPrefix": 1,
        "numPaths": 1,
    }
    f = _converge_fn(r2, "show bgp l2vpn evpn route detail type prefix json", expected)
    _, result = topotest.run_and_expect(f, None, count=60, wait=1)
    assert result is None, "Path through C2 should be the only one left"

    logger.info("Cleaning up...")
    edits_ok(
        r1,
        [
            ("remove", bgp_xpath("vrf100") + IMPORT_MAP % "10.0.0.2", None),
            ("delete", "/frr-route-map:lib/route-map[name='set-pref']", None),
        ],
    )
    edit_ok(r2, "remove", bgp_xpath("default") + ADDPATH_RX % "10.0.0.9")
    _ensure_baseline(tgen)


def test_bgp_evpn_rt5_addpath_tx_bestpath():
    """
    Ensures we can only transmit the bestpath instead of all paths.
    """

    tgen: Topogen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    _ensure_baseline(tgen)

    logger.info("Limiting paths sent by R1")
    r1: TopoRouter = tgen.gears["r1"]
    bgp_merge(r1, "default", PER_AS)

    logger.info("Checking EVPN routes on R2")
    r2: TopoRouter = tgen.gears["r2"]
    expected = {
        "10.0.0.10:1": {
            "[5]:[0]:[24]:[10.0.0.0]": {
                "paths": [
                    [
                        {
                            "aspath": {"string": "64000"},
                            "valid": True,
                            "nexthops": [{"ip": "10.0.0.10"}],
                        },
                    ],
                ],
            },
        },
        "numPrefix": 1,
        "numPaths": 1,
    }
    f = _converge_fn(r2, "show bgp l2vpn evpn route detail type prefix json", expected)
    _, result = topotest.run_and_expect(f, None, count=60, wait=1)
    assert result is None, "Only one path should be transmitted"

    logger.info("Prepending fake AS, and skewing paths")
    edit_ok(
        r1,
        "merge",
        "/frr-route-map:lib",
        {
            "frr-route-map:lib": {
                "route-map": [
                    {
                        "name": "prepend-as-65001",
                        "entry": [
                            {
                                "sequence": 10,
                                "action": "permit",
                                "set-action": [
                                    {
                                        "action": "frr-bgp-route-map:as-path-prepend",
                                        "rmap-set-action": {
                                            "frr-bgp-route-map:prepend-as-path": "65001"
                                        },
                                    },
                                    {
                                        "action": "frr-bgp-route-map:set-local-preference",
                                        "rmap-set-action": {
                                            "frr-bgp-route-map:local-pref": "100"
                                        },
                                    },
                                ],
                            }
                        ],
                    },
                    {
                        "name": "prepend-as-65002",
                        "entry": [
                            {
                                "sequence": 10,
                                "action": "permit",
                                "set-action": [
                                    {
                                        "action": "frr-bgp-route-map:as-path-prepend",
                                        "rmap-set-action": {
                                            "frr-bgp-route-map:prepend-as-path": "65002"
                                        },
                                    },
                                    {
                                        "action": "frr-bgp-route-map:set-local-preference",
                                        "rmap-set-action": {
                                            "frr-bgp-route-map:local-pref": "50"
                                        },
                                    },
                                ],
                            }
                        ],
                    },
                ]
            }
        },
    )
    bgp_merge(r1, "vrf100", import_map("10.0.0.0", "prepend-as-65001"))
    bgp_merge(r1, "vrf100", import_map("10.0.0.2", "prepend-as-65002"))

    logger.info("Check IPv4 routes on R1")
    expected = {
        "routes": {
            "10.0.0.0/24": [
                {
                    "aspath": {"string": "65001 64000"},
                    "valid": True,
                    "nexthops": [{"ip": "10.0.0.0"}],
                },
                {
                    "aspath": {"string": "65002 64000"},
                    "valid": True,
                    "nexthops": [{"ip": "10.0.0.2"}],
                },
            ],
        },
    }
    f = _converge_fn(r1, "show bgp vrf vrf100 ipv4 unicast detail json", expected)
    _, result = topotest.run_and_expect(f, None, count=60, wait=1)
    assert result is None, "Paths should have the new AS prepended, with only one best"

    logger.info("Check EVPN routes on R2")
    r2: TopoRouter = tgen.gears["r2"]
    expected = {
        "10.0.0.10:1": {
            "[5]:[0]:[24]:[10.0.0.0]": {
                "paths": [
                    [
                        {
                            "aspath": {"string": "65001 64000"},
                            "gatewayIP": "10.0.0.0",
                            "valid": True,
                            "nexthops": [{"ip": "10.0.0.10"}],
                        },
                    ],
                    [
                        {
                            "aspath": {"string": "65002 64000"},
                            "gatewayIP": "10.0.0.2",
                            "valid": True,
                            "nexthops": [{"ip": "10.0.0.10"}],
                        },
                    ],
                ],
            },
        },
        "numPrefix": 1,
        "numPaths": 2,
    }
    f = _converge_fn(r2, "show bgp l2vpn evpn route detail type prefix json", expected)
    _, result = topotest.run_and_expect(f, None, count=60, wait=1)
    assert (
        result is None
    ), "Both paths have different neighboring AS, both should be sent"

    logger.info("Cleaning up")
    edits_ok(
        r1,
        [
            ("remove", bgp_xpath("vrf100") + IMPORT_MAP % "10.0.0.0", None),
            ("remove", bgp_xpath("vrf100") + IMPORT_MAP % "10.0.0.2", None),
            ("delete", "/frr-route-map:lib/route-map[name='prepend-as-65002']", None),
            ("delete", "/frr-route-map:lib/route-map[name='prepend-as-65001']", None),
            (
                "merge",
                vrf_xpath("default"),
                vrf_entry("default", {"frr-bgp:bgp": ALL_PATHS}),
            ),
            ("remove", bgp_xpath("default") + "/best-path/med/deterministic", None),
        ],
    )
    _ensure_baseline(tgen)
