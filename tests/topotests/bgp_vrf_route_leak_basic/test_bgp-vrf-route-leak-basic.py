#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_bgp-vrf-route-leak-basic.py
#
# Copyright (c) 2018 Cumulus Networks, Inc.
#                    Donald Sharp
#

"""
test_bgp-vrf-route-leak-basic.py.py: Test basic vrf route leaking
"""

import os
import sys
from functools import partial
import pytest
import json

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger
from lib.checkping import check_ping
from lib import bgp_copies
from lib.mgmt_edit import edit_ok, edits_ok, typed_merge, vrf_xpath

pytestmark = [pytest.mark.bgpd]


# An import of an instance from another one, by the name of the other.
IMPORT = (
    "/frr-bgp:bgp/address-family/ipv4-unicast"
    "/vpn-leaking/import-from-instance[instance='%s']"
)


def build_topo(tgen):
    "Build function"

    for routern in range(1, 3):
        tgen.add_router("r{}".format(routern))

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])


def setup_module(mod):
    "Sets up the pytest environment"
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    # For all registered routers, load the zebra configuration file
    for rname, router in tgen.routers().items():
        router.run("/bin/bash {}/setup_vrfs".format(CWD))
        router.load_frr_config(
            os.path.join(CWD, "{}/frr.conf".format(rname)), daemons=["zebra", "bgpd"]
        )

    # After loading the configurations, this function loads configured daemons.
    tgen.start_router()
    # tgen.mininet_cli()


def teardown_module(mod):
    "Teardown the pytest environment"
    tgen = get_topogen()

    # This function tears down the whole topology.
    tgen.stop_topology()


@pytest.mark.skip(
    reason="checks the text of BGP in the running configuration of vtysh, where it is not"
)
def test_router_bgp_as_pretty():
    tgen = get_topogen()
    # Don't run this test if we have any failure.
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    output = tgen.gears["r1"].vtysh_cmd("show run")
    assert "router bgp 65500\n" in output, "router bgp 65500 not found in show run"
    bgp_copies.check("test_router_bgp_as_pretty")


def test_vrf_bgp_list():
    logger.info("Ensure that BGP list does not include non existing VRFs")
    tgen = get_topogen()
    # Don't run this test if we have any failure.
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    # Configure a VRF that is not going to be used
    r1.cmd("ip link add MARIA type vrf table 1009")

    # Attempt to remove ANNA VRF that is not present
    edit_ok(r1, "remove", vrf_xpath("DONNA", IMPORT % "ANNA"))

    expect = {"vrfs": {"DONNA": {}, "default": {}, "EVA": {}}, "totalVrfs": 3}

    test_func = partial(topotest.router_json_cmp, r1, "show bgp vrfs json", expect)
    result, diff = topotest.run_and_expect(test_func, None, count=15, wait=1)
    assert result, "BGP VRF list check failed:\n{}".format(diff)
    bgp_copies.check("test_vrf_bgp_list")


def test_vrf_route_leak_donna():
    logger.info("Ensure that routes are leaked back and forth")
    tgen = get_topogen()
    # Don't run this test if we have any failure.
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    # Test DONNA VRF.
    expect = {
        "10.0.0.0/24": [
            {
                "protocol": "connected",
            }
        ],
        "10.0.1.0/24": [
            {
                "protocol": "bgp",
                "selected": True,
                "nexthops": [
                    {
                        "fib": True,
                        "interfaceName": "EVA",
                        "vrf": "EVA",
                        "active": True,
                    },
                ],
            },
        ],
        "10.0.2.0/24": [{"protocol": "connected"}],
        "10.0.3.0/24": [
            {
                "protocol": "bgp",
                "selected": True,
                "nexthops": [
                    {
                        "fib": True,
                        "interfaceName": "EVA",
                        "vrf": "EVA",
                        "active": True,
                    },
                ],
            },
        ],
        "10.0.4.0/24": [
            {
                "protocol": "bgp",
                "selected": True,
                "nexthops": [
                    {
                        "fib": True,
                        "interfaceName": "dummy0",
                        "vrf": "default",
                        "active": True,
                    },
                ],
            },
        ],
        "172.16.101.0/24": None,
    }

    test_func = partial(
        topotest.router_json_cmp, r1, "show ip route vrf DONNA json", expect
    )
    result, diff = topotest.run_and_expect(test_func, None, count=15, wait=1)
    assert result, "BGP VRF DONNA check failed:\n{}".format(diff)
    bgp_copies.check("test_vrf_route_leak_donna")


def test_vrf_route_leak_eva():
    logger.info("Ensure that routes are leaked back and forth")
    tgen = get_topogen()
    # Don't run this test if we have any failure.
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    # Test EVA VRF.
    expect = {
        "10.0.0.0/24": [
            {
                "protocol": "bgp",
                "selected": True,
                "nexthops": [
                    {
                        "fib": True,
                        "interfaceName": "DONNA",
                        "vrf": "DONNA",
                        "active": True,
                    },
                ],
            },
        ],
        "10.0.1.0/24": [
            {
                "protocol": "connected",
            }
        ],
        "10.0.2.0/24": [
            {
                "protocol": "bgp",
                "selected": True,
                "nexthops": [
                    {
                        "fib": True,
                        "interfaceName": "DONNA",
                        "vrf": "DONNA",
                        "active": True,
                    },
                ],
            },
        ],
        "10.0.3.0/24": [
            {
                "protocol": "connected",
            }
        ],
        "172.16.101.0/24": None,
    }

    test_func = partial(
        topotest.router_json_cmp, r1, "show ip route vrf EVA json", expect
    )
    result, diff = topotest.run_and_expect(test_func, None, count=15, wait=1)
    assert result, "BGP VRF EVA check failed:\n{}".format(diff)
    bgp_copies.check("test_vrf_route_leak_eva")


def test_vrf_route_leak_default():
    logger.info("Ensure that routes are leaked back and forth")
    tgen = get_topogen()
    # Don't run this test if we have any failure.
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    # Test default VRF.
    expect = {
        "10.0.0.0/24": [
            {
                "protocol": "bgp",
                "selected": True,
                "nexthops": [
                    {
                        "fib": True,
                        "interfaceName": "DONNA",
                        "vrf": "DONNA",
                        "active": True,
                    },
                ],
            },
        ],
        "10.0.2.0/24": [
            {
                "protocol": "bgp",
                "selected": True,
                "nexthops": [
                    {
                        "fib": True,
                        "interfaceName": "DONNA",
                        "vrf": "DONNA",
                        "active": True,
                    },
                ],
            },
        ],
        "10.0.4.0/24": [
            {
                "protocol": "connected",
            }
        ],
    }

    test_func = partial(topotest.router_json_cmp, r1, "show ip route json", expect)
    result, diff = topotest.run_and_expect(test_func, None, count=15, wait=1)
    assert result, "BGP VRF default check failed:\n{}".format(diff)
    bgp_copies.check("test_vrf_route_leak_default")


def test_ping():
    "Simple ping tests"

    tgen = get_topogen()

    # Don't run this test if we have any failure.
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    logger.info("Ping from default to DONNA")
    check_ping("r1", "10.0.0.1", True, 10, 0.5, source_addr="10.0.4.1")
    bgp_copies.check("test_ping")


def test_vrf_route_leak_donna_after_eva_down():
    logger.info("Ensure that route states change after EVA interface goes down")
    tgen = get_topogen()
    # Don't run this test if we have any failure.
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r1.vtysh_cmd(
        """
configure
interface EVA
 shutdown
"""
    )

    # Test DONNA VRF.
    expect = {
        "10.0.1.0/24": None,
        "10.0.3.0/24": None,
    }

    test_func = partial(
        topotest.router_json_cmp, r1, "show ip route vrf DONNA json", expect
    )
    result, diff = topotest.run_and_expect(test_func, None, count=15, wait=1)
    assert result, "BGP VRF DONNA check failed:\n{}".format(diff)

    """
    Check that "show ip route vrf DONNA json" and the JSON at key "DONNA" of
    "show ip route vrf all json" gives the same result.
    """

    def check_vrf_table(router, vrf, expect):
        output = router.vtysh_cmd("show ip route vrf all json", isjson=True)
        vrf_table = output.get(vrf, {})

        return topotest.json_cmp(vrf_table, expect)

    test_func = partial(check_vrf_table, r1, "DONNA", expect)
    result, diff = topotest.run_and_expect(test_func, None, count=15, wait=1)
    assert result, "BGP VRF DONNA check failed:\n{}".format(diff)
    bgp_copies.check("test_vrf_route_leak_donna_after_eva_down")


def test_vrf_route_leak_donna_after_eva_up():
    logger.info("Ensure that route states change after EVA interface goes up")
    tgen = get_topogen()
    # Don't run this test if we have any failure.
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r1.vtysh_cmd(
        """
configure
interface EVA
 no shutdown
"""
    )

    # Test DONNA VRF.
    expect = {
        "10.0.1.0/24": [
            {
                "protocol": "bgp",
                "selected": True,
                "nexthops": [
                    {
                        "fib": True,
                        "interfaceName": "EVA",
                        "vrf": "EVA",
                        "active": True,
                    },
                ],
            },
        ],
        "10.0.3.0/24": [
            {
                "protocol": "bgp",
                "selected": True,
                "nexthops": [
                    {
                        "fib": True,
                        "interfaceName": "EVA",
                        "vrf": "EVA",
                        "active": True,
                    },
                ],
            },
        ],
    }

    test_func = partial(
        topotest.router_json_cmp, r1, "show ip route vrf DONNA json", expect
    )
    result, diff = topotest.run_and_expect(test_func, None, count=15, wait=1)
    assert result, "BGP VRF DONNA check failed:\n{}".format(diff)
    bgp_copies.check("test_vrf_route_leak_donna_after_eva_up")


def test_vrf_route_leak_donna_add_vrf_zita():
    logger.info("Add VRF ZITA and ensure that the route from VRF ZITA is updated")
    tgen = get_topogen()
    # Don't run this test if we have any failure.
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r1.cmd("ip link add ZITA type vrf table 1003")

    # An import names an instance that exists, one with a route distinguisher:
    # ZITA's instance and the imports from it come in one commit.
    rd = {"as2": {"administrator": 65500, "assigned-number": 103}}
    zita = {
        "autonomous-system": 65500,
        "ebgp-requires-policy": False,
        "network-requires-rib-route": False,
        "address-family": {
            "ipv4-unicast": {
                "network": [{"prefix": "172.16.101.0/24"}],
                "vpn-leaking": {"export-route-distinguisher": rd},
            }
        },
    }
    imports = {"vpn-leaking": {"import-from-instance": [{"instance": "ZITA"}]}}
    importer = {"address-family": {"ipv4-unicast": imports}}
    edits_ok(
        r1,
        [
            typed_merge(r1, "ZITA", {"frr-bgp:bgp": zita}),
            typed_merge(r1, "DONNA", {"frr-bgp:bgp": importer}),
            typed_merge(r1, "EVA", {"frr-bgp:bgp": importer}),
        ],
    )

    # Test DONNA VRF.
    expect = {
        "172.16.101.0/24": None,
    }

    test_func = partial(
        topotest.router_json_cmp, r1, "show ip route vrf DONNA json", expect
    )
    result, diff = topotest.run_and_expect(test_func, None, count=15, wait=1)
    assert result, "BGP VRF DONNA check failed:\n{}".format(diff)

    expect = {
        "vrfs": {"DONNA": {}, "default": {}, "EVA": {}, "ZITA": {}},
        "totalVrfs": 4,
    }

    test_func = partial(topotest.router_json_cmp, r1, "show bgp vrfs json", expect)
    result, diff = topotest.run_and_expect(test_func, None, count=15, wait=1)
    assert result, "BGP VRF list check failed:\n{}".format(diff)
    bgp_copies.check("test_vrf_route_leak_donna_add_vrf_zita")


def test_vrf_route_leak_donna_set_zita_up():
    logger.info("Set VRF ZITA up and ensure that the route from VRF ZITA is updated")
    tgen = get_topogen()
    # Don't run this test if we have any failure.
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r1.vtysh_cmd(
        """
configure
interface ZITA
 no shutdown
"""
    )

    # Test DONNA VRF.
    expect = {
        "172.16.101.0/24": [
            {
                "protocol": "bgp",
                "selected": True,
                "nexthops": [
                    {
                        "fib": True,
                        "interfaceName": "ZITA",
                        "vrf": "ZITA",
                        "active": True,
                    },
                ],
            },
        ],
    }

    test_func = partial(
        topotest.router_json_cmp, r1, "show ip route vrf DONNA json", expect
    )
    result, diff = topotest.run_and_expect(test_func, None, count=15, wait=1)
    assert result, "BGP VRF DONNA check failed:\n{}".format(diff)
    bgp_copies.check("test_vrf_route_leak_donna_set_zita_up")


def test_vrf_route_leak_donna_delete_vrf_zita():
    logger.info("Delete VRF ZITA and ensure that the route from VRF ZITA is deleted")
    tgen = get_topogen()
    # Don't run this test if we have any failure.
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r1.cmd("ip link delete ZITA")

    # Test DONNA VRF.
    expect = {
        "172.16.101.0/24": None,
    }

    test_func = partial(
        topotest.router_json_cmp, r1, "show ip route vrf DONNA json", expect
    )
    result, diff = topotest.run_and_expect(test_func, None, count=15, wait=1)
    assert result, "BGP VRF DONNA check failed:\n{}".format(diff)
    bgp_copies.check("test_vrf_route_leak_donna_delete_vrf_zita")


def test_show_bgp_rd_json_output():
    """
    Test show bgp ipv4 vpn rd XX json output format is correct
    """

    tgen = get_topogen()
    # Don't run this test if we have any failure.
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    ouput = r1.vtysh_cmd("show bgp ipv4 vpn json", isjson=True)

    rds = ouput.get("routes", {}).get("routeDistinguishers", {}).keys()
    assert len(rds) > 1, "Missing routeDistinguishers"

    # will fail with json.decoder.JSONDecodeError if JSON is malformed
    json.loads(r1.vtysh_cmd(f"show bgp ipv4 vpn rd {list(rds)[0]} json"))
    bgp_copies.check("test_show_bgp_rd_json_output")


def test_vrf_route_leak_donna_delete_eva_instance():
    # An instance that another one imports from cannot be deleted: the import
    # goes in the same commit.
    logger.info(
        "Delete EVA's BGP instance with DONNA's import from it, other imports must stay"
    )
    tgen = get_topogen()
    # Don't run this test if we have any failure.
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    edits_ok(
        r1,
        [
            ("delete", vrf_xpath("DONNA", IMPORT % "EVA"), None),
            ("delete", vrf_xpath("EVA", "/frr-bgp:bgp"), None),
        ],
    )

    # EVA's prefixes leave DONNA, the prefix imported from the default VRF stays.
    # Removing an import withdraws every prefix DONNA imported before it
    # re-imports the ones the remaining imports still select. A withdrawn path
    # is only flagged "removed" until bgpd processes it, so do not accept such a
    # path as the kept prefix imported from the default VRF.
    expect = {
        "routes": {
            "10.0.1.0/24": None,
            "10.0.3.0/24": None,
            "10.0.4.0/24": [{"valid": True, "removed": None, "nhVrfName": "default"}],
        }
    }

    test_func = partial(
        topotest.router_json_cmp, r1, "show bgp vrf DONNA ipv4 unicast json", expect
    )
    result, diff = topotest.run_and_expect(test_func, None, count=15, wait=1)
    assert result, "BGP VRF DONNA check failed:\n{}".format(diff)

    expect = {"10.0.4.0/24": [{"protocol": "bgp", "selected": True}]}

    test_func = partial(
        topotest.router_json_cmp, r1, "show ip route vrf DONNA json", expect
    )
    result, diff = topotest.run_and_expect(test_func, None, count=15, wait=1)
    assert result, "Zebra VRF DONNA check failed:\n{}".format(diff)
    bgp_copies.check("test_vrf_route_leak_donna_delete_eva_instance")


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
