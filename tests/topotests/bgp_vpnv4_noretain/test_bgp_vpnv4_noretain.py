#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_bgp_vpnv4_noretain.py
# Part of NetDEF Topology Tests
#
# Copyright 2022 6WIND S.A.
#

"""
 test_bgp_vpnv4_noretain.py: Do not keep the VPNvx entries when no
 VRF matches incoming VPNVx entries
"""

import os
import sys
import json
from functools import partial
from copy import deepcopy
import pytest

# Save the Current Working Directory to find configuration files.
CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
# Import topogen and topotest helpers
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger
from lib.common_config import shutdown_bringup_interface_in_kernel
from lib.mgmt_edit import config_loads_ok, datastore, edit_ok

# Required to instantiate the topology builder class.


pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

# r1 and r2 run bgpd --model: BGP is the YANG section of their frr.conf,
# and a change of a test is a commit of the tree
# the instance of the default VRF: the BGP of l3vpn default
BGP = "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp"
SERVICES = "/frr-services:services"

# the vpn-leaking of IPv4 unicast of r1's vrf2 as the tree has it now, None
# while vrf2 has no BGP
VRF2_VPN = [None]


def section(rname):
    "The YANG section of rname's frr.conf: the tree it starts with."
    with open(os.path.join(CWD, rname, "frr.conf")) as conf:
        return json.loads(conf.read().split("\nyang-config json\n", 1)[1])


def import_rt(address, number):
    "The import route target address:number (IPv4 address specific)."
    return {"ipv4": [{"global-admin": address, "local-admin": number}]}


def retain_commit(router, value):
    "retain-all-vpn-routes of IPv4 VPN of router's BGP of l3vpn default."
    edit_ok(
        router,
        "merge",
        BGP,
        {
            "frr-bgp:bgp": {
                "address-family": {"ipv4-vpn": {"retain-all-vpn-routes": value}}
            }
        },
    )


def vrf2_commit(router, vpn):
    """r1's vrf2 with the vpn-leaking vpn (None: vrf2 has no BGP, classic
    no router bgp 65500 vrf vrf2), the other l3vpns as frr.conf has them
    and the BGP of l3vpn default as running has it (retain_commit()
    changes it): the services replaced whole, so that a list or a leaf
    that the classic command removes is gone."""
    VRF2_VPN[0] = vpn
    services = section("r1")["frr-services:services"]
    default = [entry for entry in services["l3vpn"] if entry["name"] == "default"]
    assert len(default) == 1, services
    base = datastore(router, "running", BGP)
    assert "frr-bgp:bgp" in base, base
    default[0]["frr-bgp:bgp"] = base["frr-bgp:bgp"]
    if vpn is not None:
        services["l3vpn"].append(
            {
                "name": "vrf2",
                "frr-bgp:bgp": {
                    "autonomous-system": 65500,
                    "router-id": "192.0.2.1",
                    "address-family": {
                        "ipv4-unicast": {
                            "redistribute": [{"protocol": "connected"}],
                            "vpn-leaking": vpn,
                        }
                    },
                },
            }
        )
    edit_ok(router, "replace", SERVICES, {"frr-services:services": services})


def vrf2_vpn(**change):
    """vrf2's vpn-leaking as now with change, a value None removes the leaf
    or list (classic: its no form)."""
    vpn = deepcopy(VRF2_VPN[0])
    for key, value in change.items():
        if value is None:
            vpn.pop(key, None)
        else:
            vpn[key] = value
    return vpn


def build_topo(tgen):
    "Build function"

    tgen.add_router("r1")
    tgen.add_router("r2")

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])

    switch = tgen.add_switch("s2")
    switch.add_link(tgen.gears["r1"])

    switch = tgen.add_switch("s3")
    switch.add_link(tgen.gears["r2"])

    switch = tgen.add_switch("s4")
    switch.add_link(tgen.gears["r2"])

    switch = tgen.add_switch("s5")
    switch.add_link(tgen.gears["r1"])

    switch = tgen.add_switch("s6")
    switch.add_link(tgen.gears["r2"])

    switch = tgen.add_switch("s7")
    switch.add_link(tgen.gears["r1"])

    switch = tgen.add_switch("s8")
    switch.add_link(tgen.gears["r2"])


def _populate_iface():
    tgen = get_topogen()
    cmds_list = [
        "modprobe mpls_router",
        "echo 100000 > /proc/sys/net/mpls/platform_labels",
        "ip link add vrf1 type vrf table 10",
        ("up", "vrf1"),
        "ip link set dev {0}-eth1 master vrf1",
        "echo 1 > /proc/sys/net/mpls/conf/vrf1/input",
        "ip link add vrf2 type vrf table 20",
        ("up", "vrf2"),
        "ip link set dev {0}-eth2 master vrf2",
        "echo 1 > /proc/sys/net/mpls/conf/vrf2/input",
        "ip link add vrf3 type vrf table 30",
        ("up", "vrf3"),
        "ip link set dev {0}-eth3 master vrf3",
        "echo 1 > /proc/sys/net/mpls/conf/vrf3/input",
        "ip link add vrf4 type vrf table 40",
        ("up", "vrf4"),
        "ip link set dev {0}-eth4 master vrf4",
        "echo 1 > /proc/sys/net/mpls/conf/vrf4/input",
    ]

    for rname, local, remote in (("r1", "1", "2"), ("r2", "2", "1")):
        for cmd in cmds_list:
            if isinstance(cmd, tuple):
                shutdown_bringup_interface_in_kernel(
                    tgen,
                    rname,
                    cmd[1].format(rname, local, remote),
                    cmd[0] == "up",
                )
                continue
            formatted = cmd.format(rname, local, remote)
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
        router.load_frr_config(
            os.path.join(CWD, "{}/frr.conf".format(rname)),
            extra_daemons=[("bgpd", "--model")],
        )

    # Initialize all routers.
    tgen.start_router()


def teardown_module(_mod):
    "Teardown the pytest environment"
    tgen = get_topogen()

    tgen.stop_topology()


def router_json_cmp_exact_filter(router, cmd, expected):
    output = router.vtysh_cmd(cmd)
    logger.info("{}: {}\n{}".format(router.name, cmd, output))

    json_output = json.loads(output)

    # filter out tableVersion, version and nhVrfID
    json_output.pop("tableVersion")
    if "totalRoutes" in json_output:
        json_output.pop("totalRoutes")
    if "totalPaths" in json_output:
        json_output.pop("totalPaths")
    if "numRoutes" in json_output:
        json_output.pop("numRoutes")
    if "routes" in json_output:
        json_output["routes"].pop("numRoutes", None)
    for rd, data in json_output["routes"]["routeDistinguishers"].items():
        if isinstance(data, dict) and "numRoutes" in data:
            data.pop("numRoutes")
        for _, attrs in data.items():
            for attr in attrs:
                if "nhVrfId" in attr:
                    attr.pop("nhVrfId")
                if "version" in attr:
                    attr.pop("version")

    # filter out RD with no data (e.g. "444:3": {})
    json_tmp = deepcopy(json_output)
    for rd, data in json_tmp["routes"]["routeDistinguishers"].items():
        if len(data.keys()) == 0:
            json_output["routes"]["routeDistinguishers"].pop(rd)

    return topotest.json_cmp(json_output, expected, exact=True)


def router_vrf_json_cmp_exact_filter(router, cmd, expected):
    output = router.vtysh_cmd(cmd)
    logger.info("{}: {}\n{}".format(router.name, cmd, output))

    json_output = json.loads(output)

    print(json_output)

    # filter out tableVersion, version, nhVrfId and vrfId
    for vrf, data in json_output.items():
        if "vrfId" in data:
            data.pop("vrfId")
        if "tableVersion" in data:
            data.pop("tableVersion")
        if "totalRoutes" in data:
            data.pop("totalRoutes")
        if "totalPaths" in data:
            data.pop("totalPaths")
        if "numRoutes" in data:
            data.pop("numRoutes")
        if "routes" not in data:
            continue
        for _, attrs in data["routes"].items():
            for attr in attrs:
                if "nhVrfId" in attr:
                    attr.pop("nhVrfId")
                if "version" in attr:
                    attr.pop("version")

    # filter out VRF with no routes
    json_tmp = deepcopy(json_output)
    for vrf, data in json_tmp.items():
        if "routes" not in data or len(data["routes"].keys()) == 0:
            json_output.pop(vrf)

    return topotest.json_cmp(json_output, expected, exact=True)


def check_show_bgp_ipv4_vpn(rname, json_file):
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears[rname]

    logger.info("Checking VPNv4 routes for convergence on {}".format(rname))

    json_file = "{}/{}/{}".format(CWD, router.name, json_file)
    expected = json.loads(open(json_file).read())
    test_func = partial(
        router_json_cmp_exact_filter,
        router,
        "show bgp ipv4 vpn json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assertmsg = '"{}" JSON output mismatches'.format(router.name)
    assert result is None, assertmsg


def check_show_bgp_ipv4_vpn_peer_advertised_routes(rname, peer, json_file):
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears[rname]

    logger.info(
        "Checking VPNv4 advertised routes for on {} for peer {}".format(rname, peer)
    )

    json_file = "{}/{}/{}".format(CWD, router.name, json_file)
    expected = json.loads(open(json_file).read())
    test_func = partial(
        topotest.router_json_cmp,
        router,
        "show bgp ipv4 vpn neighbors {} advertised-routes detail json".format(peer),
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assertmsg = '"{}" JSON output mismatches'.format(router.name)
    assert result is None, assertmsg


def check_show_bgp_vrf_ipv4(rname, json_file):
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears[rname]

    logger.info("Checking VRF IPv4 routes for convergence on {}".format(rname))

    json_file = "{}/{}/{}".format(CWD, router.name, json_file)
    expected = json.loads(open(json_file).read())
    test_func = partial(
        router_vrf_json_cmp_exact_filter,
        router,
        "show bgp vrf all ipv4 unicast json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assertmsg = '"{}" JSON output mismatches'.format(router.name)
    assert result is None, assertmsg


def test_the_configuration_loads():
    "frr.conf, its YANG section with the BGP tree included, loaded without a refusal."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for router in tgen.routers().values():
        config_loads_ok(router)


def test_protocols_convergence_step0():
    """
    Assert that all protocols have converged
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # check that r2 peerings are ok
    logger.info("Checking BGP ipv4 vpn summary for r2")
    router = tgen.gears["r2"]
    json_file = "{}/{}/ipv4_vpn_summary.json".format(CWD, router.name)
    expected = json.loads(open(json_file).read())
    test_func = partial(
        topotest.router_json_cmp,
        router,
        "show bgp ipv4 vpn summary json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assertmsg = '"{}" JSON output mismatches'.format(router.name)
    assert result is None, assertmsg


def test_bgp_no_retain_step1():
    """
    Check bgp no retain route-target all on r1
    """

    rname = "r1"
    check_show_bgp_ipv4_vpn(rname, "ipv4_vpn_routes_no_retain_init.json")
    check_show_bgp_ipv4_vpn("r2", "ipv4_vpn_routes_all.json")

    check_show_bgp_vrf_ipv4(rname, "ipv4_vrf_all_routes_init.json")


def test_bgp_retain_step2():
    """
    Apply and check bgp retain route-target all on r1
    """
    rname = "r1"

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    router = tgen.gears[rname]
    # classic: bgp retain route-target all
    retain_commit(router, True)

    check_show_bgp_ipv4_vpn(rname, "ipv4_vpn_routes_all.json")
    check_show_bgp_ipv4_vpn("r2", "ipv4_vpn_routes_all.json")

    check_show_bgp_vrf_ipv4(rname, "ipv4_vrf_all_routes_init.json")


def test_bgp_no_retain_step3():
    """
    Apply and check no bgp retain route-target all on r1
    """
    rname = "r1"

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    router = tgen.gears["r1"]
    # classic: no bgp retain route-target all
    retain_commit(router, False)

    check_show_bgp_ipv4_vpn(rname, "ipv4_vpn_routes_no_retain_init.json")
    check_show_bgp_ipv4_vpn("r2", "ipv4_vpn_routes_all.json")

    check_show_bgp_vrf_ipv4(rname, "ipv4_vrf_all_routes_init.json")


def test_bgp_no_retain_add_vrf2_step4():
    """
    Add vrf2 on r1 and check bgp tables
    """

    rname = "r1"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    router = tgen.gears[rname]
    # classic: router bgp 65500 vrf vrf2 with its router-id, redistribute
    # connected, label vpn export 102, rd vpn export 192.0.2.1:200, rt vpn
    # import 192.0.2.2:200 and import vpn
    vrf2_commit(
        router,
        {
            "export-label": 102,
            "export-route-distinguisher": {
                "ipv4": {"administrator": "192.0.2.1", "assigned-number": 200}
            },
            "import-route-target": import_rt("192.0.2.2", 200),
            "import-from-vpn": True,
        },
    )

    check_show_bgp_ipv4_vpn(rname, "ipv4_vpn_routes_no_retain_init_plus_r2_vrf2.json")
    check_show_bgp_ipv4_vpn("r2", "ipv4_vpn_routes_all.json")

    check_show_bgp_vrf_ipv4(rname, "ipv4_vrf_all_routes_plus_r2_vrf2.json")


def test_bgp_no_retain_unimport_vrf2_step5():
    """
    Unimport to vrf2 on r1 and check bgp tables
    """

    rname = "r1"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    router = tgen.gears[rname]
    # classic: no import vpn
    vrf2_commit(router, vrf2_vpn(**{"import-from-vpn": None}))

    check_show_bgp_ipv4_vpn(rname, "ipv4_vpn_routes_no_retain_init.json")
    check_show_bgp_ipv4_vpn("r2", "ipv4_vpn_routes_all.json")

    check_show_bgp_vrf_ipv4(rname, "ipv4_vrf_all_routes_init.json")


def test_bgp_no_retain_import_vrf2_step6():
    """
    Re-import to vrf2 on r1 and check bgp tables
    """

    rname = "r1"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    router = tgen.gears[rname]
    # classic: import vpn
    vrf2_commit(router, vrf2_vpn(**{"import-from-vpn": True}))

    check_show_bgp_ipv4_vpn(rname, "ipv4_vpn_routes_no_retain_init_plus_r2_vrf2.json")
    check_show_bgp_ipv4_vpn("r2", "ipv4_vpn_routes_all.json")

    check_show_bgp_vrf_ipv4(rname, "ipv4_vrf_all_routes_plus_r2_vrf2.json")


def test_bgp_no_retain_import_vrf1_step7():
    """
    Import r1 vrf1 into r1 vrf2 and check bgp tables
    """

    rname = "r1"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    router = tgen.gears[rname]
    # classic: rt vpn import 192.0.2.1:100, which replaces the import list
    vrf2_commit(
        router, vrf2_vpn(**{"import-route-target": import_rt("192.0.2.1", 100)})
    )

    check_show_bgp_ipv4_vpn(rname, "ipv4_vpn_routes_no_retain_init.json")
    check_show_bgp_ipv4_vpn("r2", "ipv4_vpn_routes_all.json")

    check_show_bgp_vrf_ipv4(rname, "ipv4_vrf_all_routes_plus_r1_vrf1.json")


def test_bgp_no_retain_import_vrf3_step8():
    """
    Import r2 vrf3 into r1 vrf2 and check bgp tables
    """

    rname = "r1"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    router = tgen.gears[rname]
    # classic: rt vpn import 192.0.2.2:300, which replaces the import list
    vrf2_commit(
        router, vrf2_vpn(**{"import-route-target": import_rt("192.0.2.2", 300)})
    )

    check_show_bgp_ipv4_vpn(rname, "ipv4_vpn_routes_no_retain_init_plus_r2_vrf3.json")
    check_show_bgp_ipv4_vpn("r2", "ipv4_vpn_routes_all.json")

    check_show_bgp_vrf_ipv4(rname, "ipv4_vrf_all_routes_plus_r2_vrf3.json")


def test_bgp_no_retain_unimport_vrf3_step9():
    """
    Un-import r2 vrf3 into r1 vrf2 and check bgp tables
    """

    rname = "r1"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    router = tgen.gears[rname]
    # classic: no rt vpn import 192.0.2.2:300, which removes the whole
    # import list and leaves import vpn on, importing nothing. The model
    # refuses import-from-vpn true without an import route target (a silent
    # state), so import-from-vpn goes with the list: the same tables.
    vrf2_commit(
        router, vrf2_vpn(**{"import-route-target": None, "import-from-vpn": None})
    )

    check_show_bgp_ipv4_vpn(rname, "ipv4_vpn_routes_no_retain_init.json")
    check_show_bgp_ipv4_vpn("r2", "ipv4_vpn_routes_all.json")

    check_show_bgp_vrf_ipv4(rname, "ipv4_vrf_all_routes_init.json")


def test_bgp_no_retain_import_vrf3_step10():
    """
    Import r2 vrf3 into r1 vrf2 and check bgp tables
    """

    rname = "r1"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    router = tgen.gears[rname]
    # classic: rt vpn import 192.0.2.2:300 with import vpn still on; the
    # model writes import-from-vpn again with the list (step 9)
    vrf2_commit(
        router,
        vrf2_vpn(
            **{
                "import-route-target": import_rt("192.0.2.2", 300),
                "import-from-vpn": True,
            }
        ),
    )

    check_show_bgp_ipv4_vpn(rname, "ipv4_vpn_routes_no_retain_init_plus_r2_vrf3.json")
    check_show_bgp_ipv4_vpn("r2", "ipv4_vpn_routes_all.json")

    check_show_bgp_vrf_ipv4(rname, "ipv4_vrf_all_routes_plus_r2_vrf3.json")


def test_bgp_no_retain_remove_vrf2_step11():
    """
    Remove BGP vrf2 on r1 and check bgp tables
    """

    rname = "r1"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    router = tgen.gears[rname]
    # classic: no router bgp 65500 vrf vrf2
    vrf2_commit(router, None)

    check_show_bgp_ipv4_vpn(rname, "ipv4_vpn_routes_no_retain_init.json")
    check_show_bgp_ipv4_vpn("r2", "ipv4_vpn_routes_all.json")

    check_show_bgp_vrf_ipv4(rname, "ipv4_vrf_all_routes_init.json")


def test_bgp_retain_step12():
    """
    Configure retain and check bgp tables
    """

    rname = "r1"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    router = tgen.gears[rname]
    # classic: bgp retain route-target all
    retain_commit(router, True)

    check_show_bgp_ipv4_vpn(rname, "ipv4_vpn_routes_all.json")
    check_show_bgp_ipv4_vpn("r2", "ipv4_vpn_routes_all.json")

    check_show_bgp_vrf_ipv4(rname, "ipv4_vrf_all_routes_init.json")


def test_bgp_advertised_routes_step13():
    """
    Dump advertised routes from r1 to r2
    Check that the localpref attribute is set on the show command
    """

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    check_show_bgp_ipv4_vpn_peer_advertised_routes(
        "r1", "10.125.0.2", "ipv4_vpn_routes_advertised_10_125_0_2.json"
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
