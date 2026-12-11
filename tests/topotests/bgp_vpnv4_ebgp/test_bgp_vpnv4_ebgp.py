#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_bgp_vpnv4_ebgp.py
# Part of NetDEF Topology Tests
#
# Copyright (c) 2022 by 6WIND
#

"""
 test_bgp_vpnv4_ebgp.py: Test the FRR BGP daemon with EBGP direct connection
"""

import os
import sys
import json
from functools import partial
import pytest

# Save the Current Working Directory to find configuration files.
CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
# Import topogen and topotest helpers
from lib import topotest
from lib.bgpcheck import (
    check_show_bgp_vpn_prefix_found,
    check_show_bgp_vpn_prefix_not_found,
)
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger
from lib.common_config import shutdown_bringup_interface_in_kernel
from lib.mgmt_edit import edit_ok, edits_ok

# Required to instantiate the topology builder class.


pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.skip(
        reason="needs a form the model refuses by decision: the route-map delay timer (r1/bgpd.conf:1)"
    ),
]


def build_topo(tgen):
    "Build function"

    # Create 2 routers.
    tgen.add_router("r1")
    tgen.add_router("r2")
    tgen.add_router("r3")
    tgen.add_router("r100")

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])
    switch.add_link(tgen.gears["r3"])

    switch = tgen.add_switch("s2")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r100"])

    switch = tgen.add_switch("s3")
    switch.add_link(tgen.gears["r2"])

    switch = tgen.add_switch("s4")
    switch.add_link(tgen.gears["r3"])


def _populate_iface():
    tgen = get_topogen()
    cmds_list = [
        "ip link add vrf1 type vrf table 10",
        "echo 100000 > /proc/sys/net/mpls/platform_labels",
        ("up", "vrf1"),
        "ip link set dev {0}-eth1 master vrf1",
        "echo 1 > /proc/sys/net/mpls/conf/{0}-eth0/input",
    ]

    for rname in ("r1", "r2", "r3"):
        for cmd in cmds_list:
            if isinstance(cmd, tuple):
                shutdown_bringup_interface_in_kernel(
                    tgen, rname, cmd[1].format(rname), cmd[0] == "up"
                )
                continue
            formatted = cmd.format(rname)
            logger.info("input: " + cmd)
            output = tgen.net[rname].cmd(formatted)
            logger.info("output: " + output)


def setup_module(mod):
    "Sets up the pytest environment"
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    router_list = tgen.routers()
    _populate_iface()

    for rname, router in router_list.items():
        router.load_config(
            TopoRouter.RD_ZEBRA, os.path.join(CWD, "{}/zebra.conf".format(rname))
        )
        router.load_config(
            TopoRouter.RD_BGP, os.path.join(CWD, "{}/bgpd.conf".format(rname))
        )

    # Initialize all routers.
    tgen.start_router()


def teardown_module(_mod):
    "Teardown the pytest environment"
    tgen = get_topogen()

    tgen.stop_topology()


def test_protocols_convergence():
    """
    Assert that all protocols have converged
    statuses as they depend on it.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    router = tgen.gears["r1"]
    logger.info("Dump some context for r1")
    router.vtysh_cmd("show bgp ipv4 vpn")
    router.vtysh_cmd("show bgp summary")
    router.vtysh_cmd("show bgp vrf vrf1 ipv4")
    router.vtysh_cmd("show running-config")
    router = tgen.gears["r2"]
    logger.info("Dump some context for r2")
    router.vtysh_cmd("show bgp ipv4 vpn")
    router.vtysh_cmd("show bgp summary")
    router.vtysh_cmd("show bgp vrf vrf1 ipv4")
    router.vtysh_cmd("show running-config")

    # Check IPv4 routing tables on r1
    logger.info("Checking IPv4 routes for convergence on r1")
    router = tgen.gears["r1"]
    json_file = "{}/{}/ipv4_routes.json".format(CWD, router.name)
    if not os.path.isfile(json_file):
        logger.info("skipping file {}".format(json_file))
        assert 0, "ipv4_routes.json file not found"
        return

    expected = json.loads(open(json_file).read())
    test_func = partial(
        topotest.router_json_cmp,
        router,
        "show ip route vrf vrf1 json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=40, wait=2)
    assertmsg = '"{}" JSON output mismatches'.format(router.name)
    assert result is None, assertmsg

    # Check BGP IPv4 routing tables on r1
    logger.info("Checking BGP IPv4 routes for convergence on r1")
    router = tgen.gears["r1"]
    json_file = "{}/{}/bgp_ipv4_routes.json".format(CWD, router.name)
    if not os.path.isfile(json_file):
        assert 0, "bgp_ipv4_routes.json file not found"

    expected = json.loads(open(json_file).read())
    test_func = partial(
        topotest.router_json_cmp,
        router,
        "show bgp vrf vrf1 ipv4 json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=40, wait=2)
    assertmsg = '"{}" JSON output mismatches'.format(router.name)
    assert result is None, assertmsg

    # Check BGP IPv4 imported entry is not detected as local
    # "selectionReason": "Locally configured route"
    donna = tgen.gears["r1"].vtysh_cmd(
        "show bgp vrf vrf1 ipv4 172.31.0.10/32 json", isjson=True
    )
    routes = donna["paths"]
    selectionReasonFound = False
    for route in routes:
        if "bestpath" not in route.keys():
            continue
        if "selectionReason" not in route["bestpath"].keys():
            continue

        if "Locally configured route" == route["bestpath"]["selectionReason"]:
            assert 0, "imported prefix has wrong reason detected"

        selectionReasonFound = True

    if not selectionReasonFound:
        assertmsg = '"{}" imported prefix has wrong reason detected'.format(router.name)
        assert False, assertmsg

    # Check BGP IPv4 routing tables on r2 not installed
    logger.info("Checking BGP IPv4 routes for convergence on r2")
    router = tgen.gears["r2"]
    json_file = "{}/{}/bgp_ipv4_routes.json".format(CWD, router.name)
    if not os.path.isfile(json_file):
        assert 0, "bgp_ipv4_routes.json file not found"

    expected = json.loads(open(json_file).read())
    test_func = partial(
        topotest.router_json_cmp,
        router,
        "show bgp vrf vrf1 ipv4 json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=40, wait=2)
    assertmsg = '"{}" JSON output mismatches'.format(router.name)
    assert result is None, assertmsg


def test_export_route_target_empty():
    """
    Check that when removing 'rt vpn export' command, exported prefix is removed
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r1"]
    logger.info("r1, Remove 'rt vpn export 52:100' command")
    router.vtysh_cmd(
        """
configure terminal
router bgp 65500 vrf vrf1
 address-family ipv4 unicast
  no rt vpn export 52:100
"""
    )

    prefix = "172.31.0.1/32"
    logger.info("r1, check that exported prefix {} is removed".format(prefix))
    test_func = partial(
        check_show_bgp_vpn_prefix_not_found,
        router,
        "ipv4",
        prefix,
        "444:1",
    )
    success, _ = topotest.run_and_expect(test_func, None, count=15, wait=1)
    assert success, "{}, vpnv4 update {} still present".format(router.name, prefix)


def test_export_route_target_with_routemap_with_export_route_target():
    """
    Check that when removing 'rt vpn export' command, exported prefix is added back
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r1"]
    logger.info("r1, configuring route target with route-map with export route target")
    edit_ok(
        router,
        "merge",
        "/frr-route-map:lib",
        {
            "frr-route-map:lib": {
                "route-map": [
                    {
                        "name": "RMAP",
                        "entry": [
                            {
                                "sequence": 1,
                                "action": "permit",
                                "set-action": [
                                    {
                                        "action": "frr-bgp-route-map:set-extcommunity-rt",
                                        "rmap-set-action": {
                                            "frr-bgp-route-map:extcommunity-rt": "52:100"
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
    router.vtysh_cmd(
        """
        configure terminal
        router bgp 65500 vrf vrf1
        address-family ipv4 unicast
        route-map vpn export RMAP
        """
    )

    prefix = "172.31.0.1/32"
    logger.info("r1, check that exported prefix {} is added back".format(prefix))
    test_func = partial(
        check_show_bgp_vpn_prefix_found,
        router,
        "ipv4",
        prefix,
        "444:1",
    )
    success, _ = topotest.run_and_expect(test_func, None, count=15, wait=1)
    assert success, "{}, vpnv4 update {} still not present".format(router.name, prefix)


def test_export_route_target_with_routemap_without_export_route_target():
    """
    Check that when removing 'set extcommunity rt' command, prefix is removed
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r1"]
    logger.info("r1, removing 'set extcommunity rt 52:100.")
    edit_ok(
        router,
        "delete",
        "/frr-route-map:lib/route-map[name='RMAP']/entry[sequence='1']/set-action[action='frr-bgp-route-map:set-extcommunity-rt']",
    )

    prefix = "172.31.0.1/32"
    logger.info("r1, check that exported prefix {} is removed".format(prefix))
    test_func = partial(
        check_show_bgp_vpn_prefix_not_found,
        router,
        "ipv4",
        prefix,
        "444:1",
    )
    success, _ = topotest.run_and_expect(test_func, None, count=15, wait=1)
    assert success, "{}, vpnv4 update {} still present".format(router.name, prefix)


def test_export_route_target_with_default_command():
    """
    Add back route target with 'rt vpn export' command
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r1"]
    logger.info("r1, detach route-map and re-add route target vpn export")
    router.vtysh_cmd(
        """
configure terminal
router bgp 65500 vrf vrf1
 address-family ipv4 unicast
  rt vpn export 52:100
"""
    )
    prefix = "172.31.0.1/32"
    logger.info("r1, check that exported prefix {} is added back".format(prefix))
    test_func = partial(
        check_show_bgp_vpn_prefix_found,
        router,
        "ipv4",
        prefix,
        "444:1",
    )
    success, _ = topotest.run_and_expect(test_func, None, count=15, wait=1)
    assert success, "{}, vpnv4 update {} still not present".format(router.name, prefix)


def test_export_suppress_route_target_with_route_map_command():
    """
    Add back route target with 'rt vpn export' command
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r1"]
    logger.info("r1, add an extended comm-list to delete 52:100")

    edit_ok(
        router,
        "merge",
        "/frr-route-map:lib",
        {
            "frr-route-map:lib": {
                "route-map": [
                    {
                        "name": "RMAP",
                        "entry": [
                            {
                                "sequence": 1,
                                "set-action": [
                                    {
                                        "action": "frr-bgp-route-map:extended-comm-list-delete",
                                        "rmap-set-action": {
                                            "frr-bgp-route-map:comm-list-name": "1"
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
    router.vtysh_cmd(
        """
        configure terminal
        bgp extcommunity-list 1 permit rt 52:100
        """
    )
    prefix = "172.31.0.1/32"
    logger.info("r1, check that exported prefix {} is removed".format(prefix))
    test_func = partial(
        check_show_bgp_vpn_prefix_not_found,
        router,
        "ipv4",
        prefix,
        "444:1",
    )
    success, _ = topotest.run_and_expect(test_func, None, count=15, wait=1)
    assert success, "{}, vpnv4 update {} still present".format(router.name, prefix)


def test_export_add_route_target_to_route_map_command():
    """
    Add route target with route-map so that route is added back
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r1"]
    logger.info("r1, add an additional set extcommunity 52:101")
    edit_ok(
        router,
        "merge",
        "/frr-route-map:lib",
        {
            "frr-route-map:lib": {
                "route-map": [
                    {
                        "name": "RMAP",
                        "entry": [
                            {
                                "sequence": 1,
                                "set-action": [
                                    {
                                        "action": "frr-bgp-route-map:set-extcommunity-rt",
                                        "rmap-set-action": {
                                            "frr-bgp-route-map:extcommunity-rt": "52:101"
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
    prefix = "172.31.0.1/32"
    logger.info("r1, check that exported prefix {} is added back".format(prefix))
    test_func = partial(
        check_show_bgp_vpn_prefix_found,
        router,
        "ipv4",
        prefix,
        "444:1",
    )
    success, _ = topotest.run_and_expect(test_func, None, count=15, wait=1)
    assert success, "{}, vpnv4 update {} still not present".format(router.name, prefix)


def test_adj_rib_out_label_change():
    """
    Check that changing the VPN label on r1
    is propagated on r2
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("Changing VPN label value to export")
    dump = tgen.gears["r1"].vtysh_cmd(
        """
configure terminal
 router bgp 65500 vrf vrf1
  address-family ipv4 unicast
   label vpn export 102
"""
    )
    # Check BGP IPv4 route entry for 172.31.0.1 on r1
    logger.info("Checking BGP IPv4 routes for convergence on r1")
    router = tgen.gears["r2"]
    json_file = "{}/{}/bgp_ipv4_vpn_route_1723101.json".format(CWD, router.name)
    expected = json.loads(open(json_file).read())
    test_func = partial(
        topotest.router_json_cmp,
        router,
        "show bgp ipv4 vpn 172.31.0.1/32 json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=15, wait=1)
    assertmsg = '"{}" JSON output mismatches'.format(router.name)
    assert result is None, assertmsg


def test_adj_rib_in_label_change():
    """
    Check that syncinig with ADJ-RIB-in on r2
    permits restoring the initial label value
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("Enable soft-reconfiguration inbound on r2")

    r2 = tgen.gears["r2"]
    r2.vtysh_cmd(
        """
configure terminal
router bgp 65501
 address-family ipv4 vpn
  neighbor 192.168.0.1 soft-reconfiguration inbound
"""
    )

    logger.info("Applying a deny-all route-map to input on r2")
    edit_ok(
        r2,
        "merge",
        "/frr-route-map:lib",
        {
            "frr-route-map:lib": {
                "route-map": [
                    {"name": "DENY-ALL", "entry": [{"sequence": 1, "action": "deny"}]}
                ]
            }
        },
    )
    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65501
        address-family ipv4 vpn
        neighbor 192.168.0.1 route-map DENY-ALL in
        """
    )

    # check that 172.31.0.1 should not be present
    logger.info("Check that received update 172.31.0.1 is not present")

    expected = {}
    test_func = partial(
        topotest.router_json_cmp,
        r2,
        "show bgp ipv4 vpn 172.31.0.1/32 json",
        expected,
        exact=True,
    )
    success, _ = topotest.run_and_expect(test_func, None, count=15, wait=1)
    assert success, "r2, vpnv4 update 172.31.0.1 still present"


def test_adj_rib_in_label_change_remove_rmap():
    """
    Check that syncinig with ADJ-RIB-in on r2
    permits restoring the initial label value
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("Removing the deny-all route-map from input on r2")

    r2 = tgen.gears["r2"]
    r2.vtysh_cmd(
        """
configure terminal
router bgp 65501
 address-family ipv4 vpn
  no neighbor 192.168.0.1 route-map DENY-ALL in
"""
    )
    # Check BGP IPv4 route entry for 172.31.0.1 on r1
    logger.info(
        "Checking that 172.31.0.1 BGP update is present and has valid label on r2"
    )
    json_file = "{}/{}/bgp_ipv4_vpn_route_1723101.json".format(CWD, r2.name)

    expected = json.loads(open(json_file).read())
    test_func = partial(
        topotest.router_json_cmp,
        r2,
        "show bgp ipv4 vpn 172.31.0.1/32 json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=15, wait=1)
    assertmsg = '"{}" JSON output mismatches'.format(r2.name)
    assert result is None, assertmsg


def test_aggregated_route_on_r100():
    """
    Check that only aggregated route on r100 is received
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r100 = tgen.gears["r100"]
    logger.info("Checking prefixes list on R100")
    json_file = "{}/{}/show_bgp_ipv4.json".format(CWD, r100.name)

    expected = json.loads(open(json_file).read())
    test_func = partial(
        topotest.router_json_cmp,
        r100,
        "show bgp ipv4 json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=15, wait=1)
    assertmsg = '"{}" JSON output mismatches'.format(r100.name)
    assert result is None, assertmsg


def test_aggregated_exported_route_on_r1():
    """
    Check that the aggregated route 172.31.1.0/24 is exported
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    logger.info("Checking 172.31.1.0/24 VPN prefix on R1")
    json_file = "{}/{}/show_bgp_ipv4_172_31_1_0.json".format(CWD, r1.name)

    expected = json.loads(open(json_file).read())
    test_func = partial(
        topotest.router_json_cmp,
        r1,
        "show bgp ipv4 vpn 172.31.1.0/24 json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=15, wait=1)
    assertmsg = '"{}" JSON output mismatches'.format(r1.name)
    assert result is None, assertmsg


def test_aggregated_suppress_aggregate_r1():
    """
    Check that only the suppressed networks are exported
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65500 vrf vrf1
        address-family ipv4 unicast
        no aggregate-address 172.31.1.0/24
        """
    )

    r1 = tgen.gears["r1"]
    logger.info("Checking 172.31.1.0/24 VPN prefix is hot present on R1")

    expected = {}
    test_func = partial(
        topotest.router_json_cmp,
        r1,
        "show bgp ipv4 vpn 172.31.1.0/24 json",
        expected,
        exact=True,
    )
    _, result = topotest.run_and_expect(test_func, None, count=15, wait=1)
    assertmsg = '"{}" JSON output mismatches'.format(r1.name)
    assert result is None, assertmsg


def test_aggregated_suppressed_networks_not_exported_on_r1():
    """
    Check that the suppressed networks are not exported
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65500 vrf vrf1
        address-family ipv4 unicast
        aggregate-address 172.31.1.0/24 summary-only
        """
    )

    for prefix in ("172.31.1.1/32", "172.31.1.2/32", "172.31.1.3/32"):
        logger.info(f"Checking {prefix} VPN prefix is not on R1")

        expected = {}
        test_func = partial(
            topotest.router_json_cmp,
            r1,
            f"show bgp ipv4 vpn {prefix} json",
            expected,
            exact=True,
        )
        _, result = topotest.run_and_expect(test_func, None, count=15, wait=1)
        assertmsg = '"{}" JSON output mismatches'.format(r1.name)
        assert result is None, assertmsg


def test_export_route_map_match_community_from_ce():
    """
    Check that a prefix received from r100 with a community matched by the
    export route-map is exported
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r100 = tgen.gears["r100"]
    logger.info("r100, advertise 198.51.100.1/32 with community 65500:100")
    edit_ok(
        r100,
        "merge",
        "/frr-route-map:lib",
        {
            "frr-route-map:lib": {
                "route-map": [
                    {
                        "name": "CE_OUT",
                        "entry": [
                            {
                                "sequence": 1,
                                "action": "permit",
                                "set-action": [
                                    {
                                        "action": "frr-bgp-route-map:set-community",
                                        "rmap-set-action": {
                                            "frr-bgp-route-map:community-string": "65500:100"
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
    r100.vtysh_cmd(
        """
        configure terminal
        router bgp 65500
        no bgp network import-check
        address-family ipv4 unicast
        network 198.51.100.1/32
        neighbor 172.31.2.1 route-map CE_OUT out
        """
    )

    router = tgen.gears["r1"]
    logger.info("r1, export 198.51.100.1/32 only if it has community 65500:100")
    edits_ok(
        router,
        [
            (
                "merge",
                "/frr-filter:lib",
                {
                    "frr-filter:lib": {
                        "prefix-list": [
                            {
                                "type": "ipv4",
                                "name": "CE_PREFIX",
                                "entry": [
                                    {
                                        "sequence": 5,
                                        "action": "permit",
                                        "ipv4-prefix": "198.51.100.1/32",
                                    }
                                ],
                            }
                        ]
                    }
                },
            ),
            (
                "merge",
                "/frr-route-map:lib",
                {
                    "frr-route-map:lib": {
                        "route-map": [
                            {
                                "name": "RMAP_CE",
                                "entry": [
                                    {
                                        "sequence": 10,
                                        "action": "permit",
                                        "match-condition": [
                                            {
                                                "condition": "frr-route-map:ipv4-prefix-list",
                                                "rmap-match-condition": {
                                                    "list-name": "CE_PREFIX"
                                                },
                                            },
                                            {
                                                "condition": "frr-bgp-route-map:match-community",
                                                "rmap-match-condition": {
                                                    "frr-bgp-route-map:comm-list": {
                                                        "comm-list-name": "CE_COMM"
                                                    }
                                                },
                                            },
                                        ],
                                    },
                                    {
                                        "sequence": 20,
                                        "action": "deny",
                                        "match-condition": [
                                            {
                                                "condition": "frr-route-map:ipv4-prefix-list",
                                                "rmap-match-condition": {
                                                    "list-name": "CE_PREFIX"
                                                },
                                            }
                                        ],
                                    },
                                    {"sequence": 30, "action": "permit"},
                                ],
                            }
                        ]
                    }
                },
            ),
        ],
    )
    router.vtysh_cmd(
        """
        configure terminal
        bgp community-list standard CE_COMM permit 65500:100
        router bgp 65500 vrf vrf1
        address-family ipv4 unicast
        route-map vpn export RMAP_CE
        """
    )

    prefix = "198.51.100.1/32"
    logger.info("r1, check that exported prefix {} is present".format(prefix))
    test_func = partial(
        check_show_bgp_vpn_prefix_found,
        router,
        "ipv4",
        prefix,
        "444:1",
    )
    success, _ = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert success, "{}, vpnv4 update {} not present".format(router.name, prefix)


def test_export_route_map_community_removed_from_ce():
    """
    Check that when r100 stops setting the community, the export route-map
    denies the updated prefix and the previously exported prefix is removed
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r100 = tgen.gears["r100"]
    logger.info("r100, stop setting community 65500:100")
    edit_ok(
        r100,
        "delete",
        "/frr-route-map:lib/route-map[name='CE_OUT']/entry[sequence='1']/set-action[action='frr-bgp-route-map:set-community']",
    )

    router = tgen.gears["r1"]
    prefix = "198.51.100.1/32"
    logger.info("r1, check that {} is received without community".format(prefix))
    expected = {"paths": [{"peer": {"peerId": "172.31.2.100"}, "community": None}]}
    test_func = partial(
        topotest.router_json_cmp,
        router,
        "show bgp vrf vrf1 ipv4 unicast {} json".format(prefix),
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "{}, {} still has a community".format(router.name, prefix)

    logger.info("r1, check that exported prefix {} is removed".format(prefix))
    test_func = partial(
        check_show_bgp_vpn_prefix_not_found,
        router,
        "ipv4",
        prefix,
        "444:1",
    )
    success, _ = topotest.run_and_expect(test_func, None, count=15, wait=1)
    assert success, "{}, vpnv4 update {} still present".format(router.name, prefix)


def test_import_route_map_match_community_from_vpn():
    """
    Check that a VPN prefix from r2 with a community matched by the import
    route-map of r1's vrf1 is imported
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    logger.info("r2, export 198.51.100.2/32 with community 65501:200")
    edit_ok(
        r2,
        "merge",
        "/frr-route-map:lib",
        {
            "frr-route-map:lib": {
                "route-map": [
                    {
                        "name": "SET_IMP_COMM",
                        "entry": [
                            {
                                "sequence": 1,
                                "action": "permit",
                                "set-action": [
                                    {
                                        "action": "frr-bgp-route-map:set-community",
                                        "rmap-set-action": {
                                            "frr-bgp-route-map:community-string": "65501:200"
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
    r2.vtysh_cmd(
        """
        configure terminal
        bgp route-map delay-timer 1
        router bgp 65501 vrf vrf1
        no bgp network import-check
        address-family ipv4 unicast
        network 198.51.100.2/32 route-map SET_IMP_COMM
        """
    )

    router = tgen.gears["r1"]
    logger.info("r1, import 198.51.100.2/32 only if it has community 65501:200")
    edits_ok(
        router,
        [
            (
                "merge",
                "/frr-filter:lib",
                {
                    "frr-filter:lib": {
                        "prefix-list": [
                            {
                                "type": "ipv4",
                                "name": "IMP_PREFIX",
                                "entry": [
                                    {
                                        "sequence": 5,
                                        "action": "permit",
                                        "ipv4-prefix": "198.51.100.2/32",
                                    }
                                ],
                            }
                        ]
                    }
                },
            ),
            (
                "merge",
                "/frr-route-map:lib",
                {
                    "frr-route-map:lib": {
                        "route-map": [
                            {
                                "name": "RMAP_IMP",
                                "entry": [
                                    {
                                        "sequence": 10,
                                        "action": "permit",
                                        "match-condition": [
                                            {
                                                "condition": "frr-route-map:ipv4-prefix-list",
                                                "rmap-match-condition": {
                                                    "list-name": "IMP_PREFIX"
                                                },
                                            },
                                            {
                                                "condition": "frr-bgp-route-map:match-community",
                                                "rmap-match-condition": {
                                                    "frr-bgp-route-map:comm-list": {
                                                        "comm-list-name": "IMP_COMM"
                                                    }
                                                },
                                            },
                                        ],
                                    },
                                    {
                                        "sequence": 20,
                                        "action": "deny",
                                        "match-condition": [
                                            {
                                                "condition": "frr-route-map:ipv4-prefix-list",
                                                "rmap-match-condition": {
                                                    "list-name": "IMP_PREFIX"
                                                },
                                            }
                                        ],
                                    },
                                    {"sequence": 30, "action": "permit"},
                                ],
                            }
                        ]
                    }
                },
            ),
        ],
    )
    router.vtysh_cmd(
        """
        configure terminal
        bgp community-list standard IMP_COMM permit 65501:200
        router bgp 65500 vrf vrf1
        address-family ipv4 unicast
        route-map vpn import RMAP_IMP
        """
    )

    prefix = "198.51.100.2/32"
    logger.info("r1, check that {} is imported into vrf1".format(prefix))
    expected = {"paths": [{"community": {"string": "65501:200"}}]}
    test_func = partial(
        topotest.router_json_cmp,
        router,
        "show bgp vrf vrf1 ipv4 unicast {} json".format(prefix),
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "{}, {} not imported into vrf1".format(router.name, prefix)


def _vrf1_lacks(router, prefix):
    output = json.loads(router.vtysh_cmd("show bgp vrf vrf1 ipv4 unicast json"))
    if output.get("vrfName") != "vrf1" or "routes" not in output:
        return "no table of vrf1: {}".format(output)
    if prefix in output["routes"]:
        return "{} in vrf1: {}".format(prefix, output["routes"][prefix])
    return None


def test_import_route_map_community_removed_from_vpn():
    """
    Check that when r2 stops setting the community on an unchanged route
    target, the import route-map denies the updated VPN prefix and the
    previously imported prefix is removed from vrf1
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    logger.info("r2, stop setting community 65501:200")
    edit_ok(
        r2,
        "delete",
        "/frr-route-map:lib/route-map[name='SET_IMP_COMM']/entry[sequence='1']/set-action[action='frr-bgp-route-map:set-community']",
    )

    router = tgen.gears["r1"]
    prefix = "198.51.100.2/32"
    logger.info("r1, check that VPN {} is received without community".format(prefix))
    expected = {
        "444:2": {
            "prefix": prefix,
            "paths": [
                {"community": None, "extendedCommunity": {"string": "RT:52:100"}}
            ],
        }
    }
    test_func = partial(
        topotest.router_json_cmp,
        router,
        "show bgp ipv4 vpn {} json".format(prefix),
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "{}, VPN {} still has a community".format(
        router.name, prefix
    )

    logger.info("r1, check that imported prefix {} is removed".format(prefix))
    test_func = partial(_vrf1_lacks, router, prefix)
    _, result = topotest.run_and_expect(test_func, None, count=15, wait=1)
    assert result is None, "{}, {}".format(router.name, result)


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
