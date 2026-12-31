#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
An action that names a community list makes its policy depend on the list, as
a condition does: an edit of the list that takes communities away, adds or
sets them, or takes large or extended communities away, reaches the routes
that the policy shaped.

The networks of a VPN family (each under the table of its RD) follow their
policy like the networks of the unicast families.

r1 (AS 65001) sends to r2 (AS 65002), where every promise is
observed:

- the five networks 10.1.0.1-5/32 through the export map OUT, one set
  clause on a list of its own per network;
- 10.2.0.1/32 of VRF RED, exported to the VPN under RD 65001:1 through
  VPNOUT, which takes the communities of CLV away;
- 10.3.0.1/32 as a VPN network under RD 65001:31 and 65001:32, both with
  the policy VNET, which rejects them at the start.

The tests run in this order:

- the start state;
- a community added to each of the six lists: the routes at r2 change, by
  the export policy and the one of the VPN export alike;
- a community taken from CLV again: the VPN export changes back;
- VNET accepts the networks: both RDs reach r2 with its community; VNET
  edited: both change; VNET rejects again: both leave r2.
"""

import functools
import json
import os

import pytest
from lib import topotest
from lib.policy_statements import (
    ROOT,
    community_list,
    communities,
    entry,
    large_community_list,
    listed,
    policy,
    statement,
    written,
)
from lib.topogen import Topogen, get_topogen
from lib.mgmt_edit import edit_ok

pytestmark = [
    pytest.mark.bgpd,
]

CWD = os.path.dirname(os.path.realpath(__file__))

VPN_NET = "10.3.0.1/32"
VPN_RDS = ["65001:31", "65001:32"]
RED_RD = "65001:1"
RED_NET = "10.2.0.1/32"


def build_topo(tgen):
    "r1-eth0 towards r2-eth0 (s1)"
    tgen.add_router("r1")
    tgen.add_router("r2")
    tgen.add_switch("s1").add_link(tgen.gears["r1"])
    tgen.gears["s1"].add_link(tgen.gears["r2"])


def setup_module(mod):
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    r1 = tgen.gears["r1"]
    r1.run("ip link add RED type vrf table 10")
    r1.run("ip link set RED up")

    for rname in ["r1", "r2"]:
        tgen.gears[rname].load_frr_config(
            os.path.join(CWD, "{}/frr.conf".format(rname)),
            daemons=["zebra", ("bgpd", "--model")],
        )
    tgen.start_router()


def teardown_module(mod):
    get_topogen().stop_topology()


def wait_for(check, what, count=60):
    "Wait for check to answer None, else fail with what."
    _, result = topotest.run_and_expect(check, None, count=count, wait=1)
    assert result is None, "{}: {}".format(what, result)


def vtysh_json(router, command):
    "The JSON answer of command, {} when it is not JSON."
    try:
        return json.loads(router.vtysh_cmd(command))
    except ValueError:
        return {}


def values_of(paths, key):
    """
    The values of the attribute key (community, largeCommunity,
    extendedCommunity) of the one path in paths, as a set: None when there
    is no path, the empty set when the path has no such attribute.
    """
    if not paths:
        return None
    return set(paths[0].get(key, {}).get("string", "").split())


def unicast_paths(router, prefix):
    return vtysh_json(router, "show bgp ipv4 unicast {} json".format(prefix)).get(
        "paths", []
    )


def vpn_paths(router, rd, prefix):
    output = vtysh_json(router, "show bgp ipv4 vpn rd {} {} json".format(rd, prefix))
    return output.get(rd, {}).get("paths", [])


def has_values(paths_of, key, want):
    "A check: the values of key of the one path paths_of() gives are want."

    def check():
        got = values_of(paths_of(), key)
        if got != want:
            return "{} {} where {} were due".format(key, got, want)
        return None

    return check


def r2_unicast(prefix, key, want):
    r2 = get_topogen().gears["r2"]
    return has_values(functools.partial(unicast_paths, r2, prefix), key, want)


def r2_vpn(rd, prefix, want):
    r2 = get_topogen().gears["r2"]
    return has_values(functools.partial(vpn_paths, r2, rd, prefix), "community", want)


def expect_out_map(state):
    """
    r2 has each of r1's five networks with the values state gives per
    prefix: (attribute, values).
    """
    for prefix, (key, want) in state.items():
        wait_for(r2_unicast(prefix, key, want), "{} at r2".format(prefix))


OUT_START = {
    "10.1.0.1/32": ("community", {"65001:2", "65001:3"}),
    "10.1.0.2/32": ("community", {"65001:1", "65001:2", "65001:3", "65001:10"}),
    "10.1.0.3/32": ("community", {"65001:30"}),
    "10.1.0.4/32": ("largeCommunity", {"65001:2:2", "65001:3:3"}),
    "10.1.0.5/32": ("extendedCommunity", {"RT:65001:2", "RT:65001:3"}),
}

OUT_EDITED = {
    "10.1.0.1/32": ("community", {"65001:3"}),
    "10.1.0.2/32": (
        "community",
        {"65001:1", "65001:2", "65001:3", "65001:10", "65001:20"},
    ),
    "10.1.0.3/32": ("community", {"65001:30", "65001:40"}),
    "10.1.0.4/32": ("largeCommunity", {"65001:3:3"}),
    "10.1.0.5/32": ("extendedCommunity", {"RT:65001:3"}),
}


def test_start():
    "r2 has the start state of every route of r1; no VPN network (VNET rejects)."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    expect_out_map(OUT_START)
    wait_for(r2_vpn(RED_RD, RED_NET, {"65001:2", "65001:3"}), "RED's export at r2")
    for rd in VPN_RDS:
        wait_for(r2_vpn(rd, VPN_NET, None), "VPN network {} denied".format(rd))


def test_set_list_edits_reach_the_peer():
    """
    One community added to each of the six lists: every route at r2 follows
    its list, through the export policy and through that of the VPN export.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    target = {"global-admin": 65001, "local-admin": 2}
    edit_ok(
        tgen.gears["r1"],
        "merge",
        ROOT,
        policy(
            community_list("CLD", "65001:2"),
            community_list("CLA", "65001:20"),
            community_list("CLR", "65001:40"),
            community_list("CLV", "65001:2"),
            large_community_list("LCL", "65001:2:2"),
            listed("extended-community-list", "ECL", route_target={"as2": [target]}),
        ),
    )
    expect_out_map(OUT_EDITED)
    wait_for(r2_vpn(RED_RD, RED_NET, {"65001:3"}), "RED's export at r2 after CLV")


def test_set_list_loses_a_community():
    "A community taken from CLV: RED's VPN export at r2 has it again."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    edit_ok(tgen.gears["r1"], *written(community_list("CLV", "65001:1")))
    wait_for(
        r2_vpn(RED_RD, RED_NET, {"65001:2", "65001:3"}), "RED's export at r2 after CLV"
    )


def test_vpn_networks_follow_their_policy():
    """
    VNET accepts the two VPN networks: both RDs reach r2 with its community.
    VNET edited: both change. VNET rejects again: both leave r2.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    edit_ok(
        r1,
        *written(
            statement(
                "VNET", entry(10, {}, {"community": {"set": communities("65001:50")}})
            )
        ),
    )
    for rd in VPN_RDS:
        wait_for(r2_vpn(rd, VPN_NET, {"65001:50"}), "{} with VNET".format(rd))

    edit_ok(
        r1,
        *written(
            statement(
                "VNET", entry(10, {}, {"community": {"set": communities("65001:60")}})
            )
        ),
    )
    for rd in VPN_RDS:
        wait_for(r2_vpn(rd, VPN_NET, {"65001:60"}), "{} with VNET edited".format(rd))

    edit_ok(r1, *written(statement("VNET", entry(10, {}, "reject"))))
    for rd in VPN_RDS:
        wait_for(r2_vpn(rd, VPN_NET, None), "{} rejected again".format(rd))


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()
