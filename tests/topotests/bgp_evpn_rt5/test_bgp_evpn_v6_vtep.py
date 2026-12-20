#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_bgp_evpn_v6_vtep.py
# Part of NetDEF Topology Tests
#
# Copyright (c) 2019 by 6WIND
# Copyright (c) 2025 by cisco Systems Inc.
#

"""
 test_bgp_evpn_v6_vtep.py: Test the FRR BGP daemon with BGP IPv6 interface,
 IPv6 VTEP Address and with route advertisements in VRFs.
"""

import json
from functools import partial
import os
import sys
import pytest
import platform

# Save the Current Working Directory to find configuration files.
CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
# Import topogen and topotest helpers
from lib import topotest
from lib.bgp import verify_bgp_rib
from lib.common_config import (
    apply_raw_config,
    create_interface_in_kernel,
    shutdown_bringup_interface_in_kernel,
)
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger
from lib.mgmt_edit import (
    edit_ok,
    edits_ok,
    vrf_edits,
    vrf_xpath,
)
from lib import bgp_copies

VRF = "/frr-vrf:vrf"


def vrf_entry(name, entry):
    "The document of the vrf entry name with the children entry."
    return {"frr-vrf:vrf": [dict(entry, name=name)]}


def bgp_xpath(name):
    return vrf_xpath(name, "/frr-bgp:bgp")


def bgp_merge(node, name, bgp):
    "Merge bgp into the BGP instance of vrf name."
    edit_ok(node, "merge", vrf_xpath(name), vrf_entry(name, {"frr-bgp:bgp": bgp}))


def prefix_routes_xpath(name, family):
    return (
        VRF
        + "[name='%s']/frr-services:l3vpn/domain[name='dc']/evpn/ip-prefix-routes/%s"
        % (
            name,
            family,
        )
    )


def remove_export_maps(node, name):
    "Remove the export route-map of both families' IP prefix routes."
    edits_ok(
        node,
        [
            ("remove", prefix_routes_xpath(name, fam) + "/export-route-map", None)
            for fam in ("ipv4", "ipv6")
        ],
    )


def set_networks(node, name, family, prefixes, present=True):
    "Add or delete the network statements prefixes of vrf name."
    af = "%s-unicast" % family
    if present:
        nets = [{"prefix": p} for p in prefixes]
        bgp_merge(node, name, {"address-family": {af: {"network": nets}}})
        return
    xpath = bgp_xpath(name) + "/address-family/%s/network[prefix='%%s']" % af
    edits_ok(node, [("delete", xpath % p, None) for p in prefixes])


def evpn_peer(address, source, import_map=None, reflect=False):
    "An iBGP EVPN peer of AS 65000 sourced from address source."
    evpn = {"admin-state": "enable"}
    if import_map:
        evpn["import-route-map"] = import_map
    if reflect:
        evpn["route-reflector-client"] = True
    return {
        "address": address,
        "remote-as": 65000,
        "capability": {"extended-next-hop": True},
        "transport": {"source-address": source},
        "address-family": {"l2vpn-evpn": evpn},
    }


# Required to instantiate the topology builder class.

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.evpn,
]


def build_topo(tgen):
    "Build function"

    tgen.add_router("r1")
    tgen.add_router("r2")
    tgen.add_router("r3")

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])
    switch.add_link(tgen.gears["r3"])

    switch = tgen.add_switch("s2")
    switch.add_link(tgen.gears["r1"])

    switch = tgen.add_switch("s3")
    switch.add_link(tgen.gears["r2"])

    switch = tgen.add_switch("s4")
    switch.add_link(tgen.gears["r3"])


def _apply_link_cmd(tgen, router, cmd, *args):
    if isinstance(cmd, tuple):
        shutdown_bringup_interface_in_kernel(
            tgen, router.name, cmd[1].format(*args), cmd[0] == "up"
        )
        return
    formatted = cmd.format(*args)
    logger.info("cmd to %s: %s", router.name, formatted)
    output = router.cmd_raises(formatted)
    logger.info("result: " + output)


def setup_module(mod):
    "Sets up the pytest environment"
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")

    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    router_list = tgen.routers()

    krel = platform.release()
    if topotest.version_cmp(krel, "4.18") < 0:
        logger.info(
            'BGP EVPN RT5 tests will not run (have kernel "{}", but it requires 4.18)'.format(
                krel
            )
        )
        return pytest.skip("Skipping BGP EVPN RT5 Test. Kernel not supported")

    # create VRF vrf-101 on R1, R2, R3
    # create loop101
    cmds_vrflite = [
        "ip link add {0}-vrf-{1} type vrf table {1}",
        "ip ru add oif {0}-vrf-{1} table {1}",
        "ip ru add iif {0}-vrf-{1} table {1}",
        ("up", "{0}-vrf-{1}"),
    ]

    # L3VNI {1} of VRF {0}-vrf-{1}, VTEP address {2}
    cmds_l3vni = [
        "ip link add name bridge-{1} up type bridge stp_state 0",
        "ip link set bridge-{1} master {0}-vrf-{1}",
        ("up", "bridge-{1}"),
        "ip link add name vxlan-{1} type vxlan id {1} dstport 4789 dev {0}-eth0 local {2}",
        "ip link set dev vxlan-{1} master bridge-{1}",
        "ip link set vxlan-{1} up type bridge_slave learning off flood off mcast_flood off",
    ]

    for rname, vni, local in (
        ("r1", 101, "192:168:100::21"),
        ("r2", 101, "192:168:100::41"),
        ("r3", 102, "192:168:100::61"),
    ):
        router = tgen.gears[rname]
        for cmd in cmds_vrflite + cmds_l3vni:
            _apply_link_cmd(tgen, router, cmd, rname, vni, local)
        create_interface_in_kernel(
            tgen, rname, "loop{}".format(vni), vrf="{}-vrf-{}".format(rname, vni)
        )

    for rname, router in tgen.routers().items():
        logger.info("Loading router %s" % rname)
        router.load_frr_config(os.path.join(CWD, "{}/frr-v6-vtep.conf".format(rname)))

    # Initialize all routers.
    tgen.start_router()


def teardown_module(_mod):
    "Teardown the pytest environment"
    tgen = get_topogen()

    tgen.stop_topology()


def _test_evpn_ping_router(pingrouter, ipv4_only=False):
    """
    internal function to check ping between r1 and r2
    """
    # Check IPv4 and IPv6 connectivity between r1 and r2 ( routing vxlan evpn)
    logger.info(
        "Check Ping IPv4 from  R1(r1-vrf-101) to R2(r2-vrf-101 = 192.168.101.41)"
    )
    output = pingrouter.run("ip vrf exec r1-vrf-101 ping 192.168.101.41 -f -c 1000")
    logger.info(output)
    if "1000 packets transmitted, 1000 received" not in output:
        assertmsg = (
            "expected ping IPv4 from R1(r1-vrf-101) to R2(192.168.101.41) should be ok"
        )
        assert 0, assertmsg
    else:
        logger.info("Check Ping IPv4 from R1(r1-vrf-101) to R2(192.168.101.41) OK")

    if ipv4_only:
        return

    logger.info("Check Ping IPv6 from  R1(r1-vrf-101) to R2(r2-vrf-101 = fd00::2)")
    output = pingrouter.run("ip vrf exec r1-vrf-101 ping fd00::2 -I fd00::1 -f -c 1000")
    logger.info(output)
    if "1000 packets transmitted, 1000 received" not in output:
        assert 0, "expected ping IPv6 from R1(r1-vrf-101) to R2(fd00::2) should be ok"
    else:
        logger.info("Check Ping IPv6 from R1(r1-vrf-101) to R2(fd00::2) OK")


def test_protocols_convergence():
    """
    Assert that all protocols have converged
    statuses as they depend on it.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    # Check BGP IPv4 routing tables on r1
    logger.info("Checking BGP L2VPN EVPN routes for convergence on r1")

    for rname in ("r1", "r2"):
        router = tgen.gears[rname]
        json_file = "{}/{}/bgp_l2vpn_evpn_routes_v6_vtep.json".format(CWD, router.name)
        if not os.path.isfile(json_file):
            assert 0, "bgp_l2vpn_evpn_routes_v6_vtep.json file not found"

        expected = json.loads(open(json_file).read())
        test_func = partial(
            topotest.router_json_cmp,
            router,
            "show bgp l2vpn evpn json",
            expected,
        )
        _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
        assertmsg = '"{}" JSON output mismatches'.format(router.name)
        assert result is None, assertmsg
    bgp_copies.check("test_protocols_convergence")


def test_protocols_dump_info():
    """
    Dump EVPN information
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    # Check IPv4/IPv6 routing tables.
    output = tgen.gears["r1"].vtysh_cmd("show bgp l2vpn evpn", isjson=False)
    logger.info("==== result from show bgp l2vpn evpn")
    logger.info(output)
    output = tgen.gears["r1"].vtysh_cmd(
        "show bgp l2vpn evpn route detail", isjson=False
    )
    logger.info("==== result from show bgp l2vpn evpn route detail")
    logger.info(output)
    output = tgen.gears["r1"].vtysh_cmd("show bgp vrf r1-vrf-101 ipv4", isjson=False)
    logger.info("==== result from show bgp vrf r1-vrf-101 ipv4")
    logger.info(output)
    output = tgen.gears["r1"].vtysh_cmd("show bgp vrf r1-vrf-101 ipv6", isjson=False)
    logger.info("==== result from show bgp vrf r1-vrf-101 ipv6")
    logger.info(output)
    output = tgen.gears["r1"].vtysh_cmd("show bgp vrf r1-vrf-101", isjson=False)
    logger.info("==== result from show bgp vrf r1-vrf-101 ")
    logger.info(output)
    output = tgen.gears["r1"].vtysh_cmd("show ip route vrf r1-vrf-101", isjson=False)
    logger.info("==== result from show ip route vrf r1-vrf-101")
    logger.info(output)
    output = tgen.gears["r1"].vtysh_cmd("show ipv6 route vrf r1-vrf-101", isjson=False)
    logger.info("==== result from show ipv6 route vrf r1-vrf-101")
    logger.info(output)
    output = tgen.gears["r1"].vtysh_cmd("show evpn vni detail", isjson=False)
    logger.info("==== result from show evpn vni detail")
    logger.info(output)
    output = tgen.gears["r1"].vtysh_cmd("show evpn next-hops vni all", isjson=False)
    logger.info("==== result from show evpn next-hops vni all")
    logger.info(output)
    output = tgen.gears["r1"].vtysh_cmd("show evpn rmac vni all", isjson=False)
    logger.info("==== result from show evpn rmac vni all")
    logger.info(output)
    bgp_copies.check("test_protocols_dump_info")


def test_router_check_ip():
    """
    Check routes are correctly installed
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    expected = {
        "fd00::2/128": [
            {
                "prefix": "fd00::2/128",
                "vrfName": "r1-vrf-101",
                "nexthops": [
                    {
                        "ip": "192:168:100::41",
                    }
                ],
            }
        ]
    }
    test_func = partial(
        topotest.router_json_cmp,
        tgen.gears["r1"],
        "show ipv6 route vrf r1-vrf-101 fd00::2/128 json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, "ipv6 route check failed"
    bgp_copies.check("test_router_check_ip")


def _test_router_check_evpn_contexts(router):
    """
    Check EVPN nexthops and RMAC number  are correctly configured
    """
    expected = {
        "101": {
            "numNextHops": 1,
            "192:168:100::41": {
                "nexthopIp": "192:168:100::41",
            },
        }
    }

    test_func = partial(
        topotest.router_json_cmp, router, "show evpn next-hops vni all json", expected
    )
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, "evpn next-hops check failed"

    expected = {"101": {"numRmacs": 1}}
    test_func = partial(
        topotest.router_json_cmp, router, "show evpn rmac vni all json", expected
    )
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, "evpn rmac number check failed"


def test_router_check_evpn_contexts():
    """
    Check EVPN nexthops and RMAC number  are correctly configured
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    _test_router_check_evpn_contexts(tgen.gears["r1"])
    bgp_copies.check("test_router_check_evpn_contexts")


def test_evpn_ping():
    """
    Check ping between R1 and R2 is ok
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    _test_evpn_ping_router(tgen.gears["r1"])
    bgp_copies.check("test_evpn_ping")


def test_evpn_disable_routemap():
    """
    Check the removal of a route-map on R2. More EVPN Prefixes are expected
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    remove_export_maps(tgen.gears["r2"], "r2-vrf-101")
    router = tgen.gears["r1"]
    json_file = "{}/{}/bgp_l2vpn_evpn_routes_all_v6_vtep.json".format(CWD, router.name)
    if not os.path.isfile(json_file):
        assert 0, "bgp_l2vpn_evpn_routes_all_v6_vtep.json file not found"

    expected = json.loads(open(json_file).read())
    test_func = partial(
        topotest.router_json_cmp,
        router,
        "show bgp l2vpn evpn json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assertmsg = '"{}" JSON output mismatches'.format(router.name)
    assert result is None, assertmsg
    bgp_copies.check("test_evpn_disable_routemap")


def test_evpn_remove_ip():
    """
    Check the removal of an EVPN route is correctly handled
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("==== Remove IPv6 network on R2")
    nets = ["fd00::3/128", "fd00::2/128"]
    set_networks(tgen.gears["r2"], "r2-vrf-101", "ipv6", nets, False)
    ipv6_routes = {
        "r1": {
            "static_routes": [
                {
                    "vrf": "r1-vrf-101",
                    "network": ["fd00::2/128"],
                }
            ]
        }
    }
    result = verify_bgp_rib(tgen, "ipv6", "r1", ipv6_routes, expected=False)
    assert result is not True, "expect IPv6 route fd00::2/128 withdrawn"

    output = tgen.gears["r1"].vtysh_cmd("show evpn next-hops vni all", isjson=False)
    logger.info("==== result from show evpn next-hops vni all")
    logger.info(output)
    output = tgen.gears["r1"].vtysh_cmd("show evpn rmac vni all", isjson=False)
    logger.info("==== result from show evpn next-hops vni all")
    logger.info(output)
    bgp_copies.check("test_evpn_remove_ip")


def test_router_check_evpn_contexts_again():
    """
    Check EVPN nexthops and RMAC number  are correctly configured
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    _test_router_check_evpn_contexts(tgen.gears["r1"])
    bgp_copies.check("test_router_check_evpn_contexts_again")


def test_evpn_ping_again():
    """
    Check ping between R1 and R2 is ok
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    _test_evpn_ping_router(tgen.gears["r1"], ipv4_only=True)
    bgp_copies.check("test_evpn_ping_again")


def _test_wait_for_multipath_convergence(router):
    """
    Wait for multipath convergence on R2: bgpd has two paths of
    192.168.102.21/32, both through the VTEP 192:168:100::21, and zebra has
    one next hop for them, as paths that forward the same way are one next
    hop.
    """
    expected = {"paths": 2, "nexthops": ["192:168:100::21"]}

    def test_func():
        bgp = router.vtysh_cmd(
            "show bgp vrf r2-vrf-101 ipv4 unicast 192.168.102.21/32 json",
            isjson=True,
        )
        rib = router.vtysh_cmd(
            "show ip route vrf r2-vrf-101 192.168.102.21/32 json", isjson=True
        )
        return {
            "paths": len(bgp.get("paths", [])),
            "nexthops": [
                nh.get("ip")
                for route in rib.get("192.168.102.21/32", [])
                if route.get("selected")
                for nh in route.get("nexthops", [])
            ],
        }

    _, result = topotest.run_and_expect(test_func, expected, count=20, wait=1)
    assert result == expected, f"R2 192.168.102.21/32: {result}, expected {expected}"


def _test_rmac_present(router):
    """
    Check that the RMAC is present on R2
    """
    output = router.vtysh_cmd("show evpn rmac vni 101", isjson=False)
    logger.info("==== result from show evpn rmac vni 101")
    logger.info(output)

    expected = {"numRmacs": 1}
    test_func = partial(
        topotest.router_json_cmp,
        router,
        "show evpn rmac vni 101 json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, "evpn rmac is missing on router"


def test_evpn_multipath():
    """
    Configure a second path between R1 and R2, then flap it a couple times.
    As long as the route is present, the RMAC should be present at the same time.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    evpn_multipath = {
        "r1": {"raw_config": ["interface r1-eth0", "ipv6 address 192:168:99::21/96"]},
        "r2": {"raw_config": ["interface r2-eth0", "ipv6 address 192:168:99::41/96"]},
    }

    logger.info("==== Configure second path between R1 and R2")
    result = apply_raw_config(tgen, evpn_multipath)
    assert (
        result is True
    ), "Failed to configure second path between R1 and R2, Error: {} ".format(result)
    peer = evpn_peer("192:168:99::41", "192:168:99::21", import_map="rmap_r1")
    bgp_merge(tgen.gears["r1"], "default", {"neighbor": [peer]})
    peer = evpn_peer("192:168:99::21", "192:168:99::41")
    bgp_merge(tgen.gears["r2"], "default", {"neighbor": [peer]})

    dut = tgen.gears["r2"]
    dut_peer = tgen.gears["r1"]
    _test_wait_for_multipath_convergence(dut)
    _test_rmac_present(dut)

    for i in range(4):
        peer = "192:168:100::41" if i % 2 == 0 else "192:168:99::41"
        dut_peer.vtysh_cmd("clear bgp {0}".format(peer))
        _test_wait_for_multipath_convergence(dut)
        _test_rmac_present(dut)
    bgp_copies.check("test_evpn_multipath")


# r2 type-5 route that is still advertised after test_evpn_remove_ip
R2_RD = "65000:201"
R2_PREFIX = "[5]:[0]:[32]:[192.168.101.41]"
R2_VTEP_IP = "192:168:100::41"
R2_VRR_MAC = "00:00:5e:00:01:01"
R2_SYSTEM_IP = "2001:db8:41::1"


def _check_r2_type5_on_r1(r1, nexthop, rmac):
    """
    Return None if every path of the r2 type-5 route on r1 carries the given
    nexthop and router MAC, an error string otherwise.
    """
    output = r1.vtysh_cmd("show bgp l2vpn evpn json", isjson=True)
    paths = output.get(R2_RD, {}).get(R2_PREFIX, {}).get("paths", [])
    if not paths:
        return "{} {} not found".format(R2_RD, R2_PREFIX)

    for path in paths:
        nexthops = [nh.get("ip") for nh in path.get("nexthops", [])]
        if nexthops != [nexthop]:
            return "nexthops {}, expected {}".format(nexthops, nexthop)

        ecom = path.get("extendedCommunity", {}).get("string", "").split()
        if "Rmac:{}".format(rmac) not in ecom:
            return "extended communities {}, expected Rmac:{}".format(ecom, rmac)

    return None


def _wait_r2_type5_on_r1(tgen, nexthop, rmac):
    test_func = partial(_check_r2_type5_on_r1, tgen.gears["r1"], nexthop, rmac)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "r1: r2 type-5 route mismatch: {}".format(result)


def test_evpn_pip_anycast_fallback():
    """
    Give the r2 L3VNI an anycast (VRR) MAC so that advertise-pip takes
    effect. r2 has no usable IPv6 address on its loopback, so there is no
    system IP of the VTEP-IP family: the type-5 routes must keep the
    anycast VTEP-IP and carry the anycast MAC, not the system MAC.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    r2.cmd_raises(
        "ip link add link bridge-101 name bridge-101-v0 type macvlan mode private"
    )
    r2.cmd_raises("ip link set dev bridge-101-v0 address {}".format(R2_VRR_MAC))
    r2.cmd_raises("ip link set dev bridge-101-v0 master r2-vrf-101")
    shutdown_bringup_interface_in_kernel(tgen, "r2", "bridge-101-v0", True)

    # zebra associates the macvlan of a non VLAN-aware bridge with the L3VNI
    # only when the VxLAN interface comes up
    shutdown_bringup_interface_in_kernel(tgen, "r2", "vxlan-101", False)
    shutdown_bringup_interface_in_kernel(tgen, "r2", "vxlan-101", True)

    expected = {"advertisePip": "Enabled", "rmac": R2_VRR_MAC}
    test_func = partial(
        topotest.router_json_cmp, r2, "show bgp l2vpn evpn vni 101 json", expected
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "r2: L3VNI 101 has no anycast MAC"

    _wait_r2_type5_on_r1(tgen, R2_VTEP_IP, R2_VRR_MAC)
    bgp_copies.check("test_evpn_pip_anycast_fallback")


def test_evpn_pip_loopback_address_add():
    """
    Add the VTEP-IP and then a global address to the r2 loopback. The
    VTEP-IP must not be picked as system IP, the second address must, and
    the type-5 routes must be re-advertised with it and the system MAC.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    svi_mac = r2.cmd_raises("cat /sys/class/net/bridge-101/address").strip()

    r2.cmd_raises("ip -6 addr add {}/128 dev lo nodad".format(R2_VTEP_IP))
    r2.cmd_raises("ip -6 addr add {}/128 dev lo nodad".format(R2_SYSTEM_IP))

    expected = {"sysIP": R2_SYSTEM_IP, "sysMac": svi_mac}
    test_func = partial(
        topotest.router_json_cmp, r2, "show bgp l2vpn evpn vni 101 json", expected
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "r2: system IP not taken from the loopback"

    _wait_r2_type5_on_r1(tgen, R2_SYSTEM_IP, svi_mac)
    bgp_copies.check("test_evpn_pip_loopback_address_add")


def test_evpn_pip_loopback_address_del():
    """
    Remove the system IP from the r2 loopback. Only the VTEP-IP is left
    there, so the type-5 routes must fall back to the anycast VTEP-IP and
    MAC again.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    r2.cmd_raises("ip -6 addr del {}/128 dev lo".format(R2_SYSTEM_IP))

    _wait_r2_type5_on_r1(tgen, R2_VTEP_IP, R2_VRR_MAC)

    r2.cmd_raises("ip -6 addr del {}/128 dev lo".format(R2_VTEP_IP))
    bgp_copies.check("test_evpn_pip_loopback_address_del")


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
