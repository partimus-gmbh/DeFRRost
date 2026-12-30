#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# Copyright (c) 2021-2024 by
# Donatas Abraitis <donatas.abraitis@gmail.com>
# Donatas Abraitis <donatas@opensourcerouting.org>
#

"""
Test if various random settings with peer-group works for
numbered and unnumbered configurations.
"""

import os
import sys
import json
import pytest
import functools
import re
import json

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.policy_statements import ROOT, at_statement, entry, policy, statement
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger
from lib.mgmt_edit import edit_ok, edit_refused, edits_ok, vrf_entry, vrf_xpath

BGP = vrf_xpath("default", "/frr-bgp:bgp")

pytestmark = [
    pytest.mark.bgpd,
]


def build_topo(tgen):
    for routern in range(1, 5):
        tgen.add_router("r{}".format(routern))

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])
    switch.add_link(tgen.gears["r3"])

    switch = tgen.add_switch("s2")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])

    switch = tgen.add_switch("s3")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r4"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    router_list = tgen.routers()

    for router in router_list.values():
        router.load_frr_config(daemons=["zebra", ("bgpd", "--model")])

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def test_bgp_peer_group():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    def _bgp_peer_group_configured():
        output = json.loads(tgen.gears["r1"].vtysh_cmd("show ip bgp neighbor json"))
        expected = {
            "r1-eth0": {
                "peerGroup": "PG",
                "bgpState": "Established",
                "neighborCapabilities": {"gracefulRestart": "advertisedAndReceived"},
            },
            "192.168.255.3": {
                "peerGroup": "PG",
                "bgpState": "Established",
                "neighborCapabilities": {"gracefulRestart": "advertisedAndReceived"},
            },
            "192.168.251.2": {
                "peerGroup": "PG1",
                "bgpState": "Established",
                "neighborCapabilities": {"gracefulRestart": "received"},
            },
            "192.168.252.2": {
                "peerGroup": "PG2",
                "bgpState": "Established",
                "neighborCapabilities": {"gracefulRestart": "advertisedAndReceived"},
            },
        }
        return topotest.json_cmp(output, expected)

    test_func = functools.partial(_bgp_peer_group_configured)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "Failed bgp convergence in r1"

    def _bgp_peer_group_check_advertised_routes():
        output = json.loads(
            tgen.gears["r3"].vtysh_cmd("show ip bgp neighbor PG advertised-routes json")
        )
        expected = {
            "advertisedRoutes": {
                "192.168.255.0/24": {
                    "valid": True,
                    "best": True,
                }
            }
        }
        return topotest.json_cmp(output, expected)

    test_func = functools.partial(_bgp_peer_group_check_advertised_routes)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "Failed checking advertised routes from r3"


def neighbor(address):
    return BGP + "/neighbor[address='%s']" % address


def merged(**content):
    "The edit that merges content into the instance."
    return "merge", BGP, {"frr-bgp:bgp": content}


def check_neighbor(address, expected):
    output = json.loads(tgen_r1().vtysh_cmd("show bgp neighbor json"))
    return topotest.json_cmp(output, {address: expected})


def wait_for_neighbor(address, **expected):
    test_func = functools.partial(check_neighbor, address, expected)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "Failed bgp convergence in r1: {}".format(result)


def tgen_r1():
    return get_topogen().gears["r1"]


def test_show_running_remote_as_peer_group():
    "A member keeps its own remote-as when its group has none."
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    bgp = vrf_entry(tgen.gears["r1"], "default")["frr-bgp:bgp"]
    held = {one["address"]: one.get("remote-as") for one in bgp["neighbor"]}
    assert held["192.168.252.2"] == 65004, "192.168.252.2 remote-as is flushed"
    wait_for_neighbor("192.168.252.2", peerGroup="PG2", remoteAs=65004)


def test_bgp_peer_group_remote_as_del_readd():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    remote_as = BGP + "/group[name='PG1']/remote-as"

    logger.info("The remote-as of PG1 stays while its member has none of its own")
    edit_refused(
        r1,
        "delete",
        remote_as,
        None,
        "remote-as: neither the neighbor nor its group PG1 sets it",
        BGP,
    )
    wait_for_neighbor("192.168.251.2", peerGroup="PG1", bgpState="Established")

    logger.info("A member with a remote-as of its own keeps it without the group's")
    edits_ok(
        r1,
        [
            merged(neighbor=[{"address": "192.168.251.2", "remote-as": "external"}]),
            ("delete", remote_as, None),
        ],
    )
    wait_for_neighbor("192.168.251.2", peerGroup="PG1", bgpState="Established")

    logger.info("Give the remote-as back to PG1, the member has none again")
    edits_ok(
        r1,
        [
            merged(group=[{"name": "PG1", "remote-as": "external"}]),
            ("delete", neighbor("192.168.251.2") + "/remote-as", None),
        ],
    )
    wait_for_neighbor("192.168.251.2", peerGroup="PG1", bgpState="Established")


def test_bgp_peer_group_with_non_peer_group_peer():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    logger.info("Change a peer r1-eth0 to be non peer group and PG2 to have two peers")
    edits_ok(
        r1,
        [
            ("delete", BGP + "/interface-neighbor[interface='r1-eth0']/group", None),
            merged(
                **{
                    "ebgp-requires-policy": False,
                    "group": [{"name": "PG2", "remote-as": "external"}],
                    "neighbor": [{"address": "192.168.251.2", "group": "PG2"}],
                    "interface-neighbor": [
                        {"interface": "r1-eth0", "remote-as": "external"}
                    ],
                    "address-family": {
                        "ipv4-unicast": {"redistribute": [{"protocol": "connected"}]}
                    },
                }
            ),
        ],
    )

    # Function to check if the route is properly advertised to all expected peers
    def _check_route_advertisement():
        output_str = r1.vtysh_cmd("show bgp ipv4 unicast 192.168.251.0/30 json")
        output = json.loads(output_str)

        # Define the expected structure based on the exact JSON format shared
        expected = {
            "advertisedTo": {
                "192.168.255.3": {"peerGroup": "PG"},
                "192.168.251.2": {"peerGroup": "PG2"},
                "192.168.252.2": {"peerGroup": "PG2"},
                "r1-eth0": {},  # Just verify existence, content will vary
            }
        }

        # Return any differences between expected and actual output
        return topotest.json_cmp(output, expected)

    # Wait for the route to be properly advertised to all peers
    test_func = functools.partial(_check_route_advertisement)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "Route 192.168.251.0/30 not properly advertised to all peers"

    # Now get the text BGP output for pattern matching
    show_bgp_adv_str = r1.vtysh_cmd("show bgp ipv4 unicast 192.168.251.0/30").rstrip()

    # Part 1: Check text output format
    # Check for "Advertised to peers:" section
    adv_to_peers_pattern = r"Advertised to peers:"
    adv_to_peers_match = re.search(adv_to_peers_pattern, show_bgp_adv_str)
    assert adv_to_peers_match is not None, "Missing 'Advertised to peers:' section"

    # Check for specific peers
    pg_peer_pattern = r"192\.168\.255\.3"
    pg_peer_match = re.search(pg_peer_pattern, show_bgp_adv_str)
    assert pg_peer_match is not None, "Missing peer 192.168.255.3"

    pg2_peer1_pattern = r"192\.168\.251\.2"
    pg2_peer1_match = re.search(pg2_peer1_pattern, show_bgp_adv_str)
    assert pg2_peer1_match is not None, "Missing peer 192.168.251.2"

    pg2_peer2_pattern = r"192\.168\.252\.2"
    pg2_peer2_match = re.search(pg2_peer2_pattern, show_bgp_adv_str)
    assert pg2_peer2_match is not None, "Missing peer 192.168.252.2"

    # Check for the non-peer-group peer
    non_pg_peer_pattern = r"r1-eth0"
    non_pg_peer_match = re.search(non_pg_peer_pattern, show_bgp_adv_str)
    assert non_pg_peer_match is not None, "Missing peer r1-eth0"

    # Verify the complete advertised peers line
    # Check that all peers appear after the "Advertised to peers:" line
    peers_line_pattern = r"Advertised to peers:[\r\n]+\s+.*(192\.168\.255\.3).*"
    peers_line_match = re.search(peers_line_pattern, show_bgp_adv_str, re.DOTALL)
    assert (
        peers_line_match is not None
    ), "The 'Advertised to peers:' section doesn't contain the peers"

    # Verify all expected peers are in the peers line, in any order
    line = re.search(r"Advertised to peers:\s+(.*)", show_bgp_adv_str)
    expected = {"192.168.255.3", "192.168.251.2", "192.168.252.2", "r1-eth0"}
    assert set(line.group(1).split()) == expected, line.group(0)

    logger.info("Rollback config change")
    edits_ok(
        r1,
        [
            merged(
                **{
                    "ebgp-requires-policy": True,
                    "neighbor": [{"address": "192.168.251.2", "group": "PG1"}],
                    "interface-neighbor": [{"interface": "r1-eth0", "group": "PG"}],
                }
            ),
            ("delete", BGP + "/group[name='PG2']/remote-as", None),
            (
                "delete",
                BGP + "/interface-neighbor[interface='r1-eth0']/remote-as",
                None,
            ),
            (
                "delete",
                BGP + "/address-family/ipv4-unicast/redistribute[protocol='connected']",
                None,
            ),
        ],
    )


def conditional(condition):
    "What show bgp neighbor says of the conditional advertisement."
    return {
        "ipv4Unicast": {
            "advertiseMap": {
                "condition": condition,
                "conditionMap": "EXIST-MAP",
                "advertiseMap": "ADV-MAP",
            }
        }
    }


def test_bgp_advertise_map_peer_group_config():
    """
    A conditional advertisement of a member of a group: both conditions reach
    bgpd, and it goes from there with its configuration.
    """
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    address = "192.168.252.2"
    leaves = (
        neighbor(address) + "/address-family/ipv4-unicast/conditional-advertisement"
    )

    edit_ok(
        r1,
        "merge",
        ROOT,
        policy(
            statement("ADV-MAP", entry(10, {})), statement("EXIST-MAP", entry(10, {}))
        ),
    )

    for condition, shown in (("exist", "EXIST"), ("non-exist", "NON_EXIST")):
        edit_ok(
            r1,
            "replace",
            leaves,
            {
                "frr-bgp:conditional-advertisement": {
                    "advertise-policy": ["ADV-MAP"],
                    "condition": condition,
                    "condition-policy": ["EXIST-MAP"],
                }
            },
        )
        wait_for_neighbor(
            address, peerGroup="PG2", addressFamilyInfo=conditional(shown)
        )

    edits_ok(
        r1,
        [
            ("delete", leaves, None),
            ("delete", at_statement("EXIST-MAP"), None),
            ("delete", at_statement("ADV-MAP"), None),
        ],
    )
    wait_for_neighbor(
        address, addressFamilyInfo={"ipv4Unicast": {"advertiseMap": None}}
    )


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
