#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# Copyright (c) 2026, Palo Alto Networks, Inc.
# Enke Chen <enchen@paloaltonetworks.com>
#

"""
Test BGP default-originate config/re-evaluation separation.

This test suite verifies the behavior introduced by separating default-originate
config changes from ongoing re-evaluation:

  1. test_adjout_cache_clearing: When transitioning from "no default-originate"
     to "default-originate", stale adj-out entries for the table route are cleared.

  2. test_conditional_no_fallback: When conditional default-originate condition
     becomes unmet, the table route is NOT advertised as a fallback.

  3. test_deconfig_withdraw: Removing default-originate withdraws the
     synthesized default via subgroup_default_originate_unconfig().

  4. test_policy_of_default_originate_stays: A policy that default-originate
     names cannot be deleted, the default route stays.

  5. test_prefixlist_change_withdraw: Modifying the prefix-list so the route-map
     condition is no longer met withdraws the default.

  6. test_table_readvertise: After de-config, a real 0.0.0.0/0 in the BGP table
     is re-announced via subgroup_process_announce_selected().

  7. test_cond_withdraw_from_table: When conditional default-originate is
     configured with an unmet condition, a previously table-advertised 0.0.0.0/0
     is withdrawn.

  8. test_cond_never_sent: When the condition is never met, the synthesized
     default is never sent, even after the re-evaluation timer fires.

  9. test_peergroup_inheritance: When removing a neighbor-specific override,
     the neighbor inherits default-originate from its peer-group.

 10. test_suppress_duplicate_updates: Duplicate default-originate UPDATEs are
     suppressed when BGP table changes but synthesized attributes are unchanged.

Topology:
    r1 (AS 65001) --- EBGP --- r2 (AS 65002)

Initial state: r1 has unconditional default-originate configured, plus a table
route 0.0.0.0/0 with community 65001:100 and a trigger prefix 10.10.10.10/32.
"""

import os
import sys
import json
import functools
import time
import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.policy_statements import (
    ROOT,
    at_statement,
    entry,
    policy,
    prefix_list,
    statement,
    written,
)
from lib.topogen import Topogen, get_topogen
from lib.common_config import step
from lib.mgmt_edit import edit_ok, edit_refused, edits_ok, vrf_xpath

pytestmark = [
    pytest.mark.bgpd,
]

R1_IPV4 = "192.168.1.1"
R2_IPV4 = "192.168.1.2"

BGP = vrf_xpath("default", "/frr-bgp:bgp")
R2 = BGP + "/neighbor[address='%s']" % R2_IPV4
R2_DEFAULT = R2 + "/address-family/ipv4-unicast/default-originate"
COMMUNITY = "65001:100"


def build_topo(tgen):
    for routern in range(1, 3):
        tgen.add_router("r{}".format(routern))

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    router_list = tgen.routers()

    for _, (rname, router) in enumerate(router_list.items(), 1):
        router.load_frr_config(
            os.path.join(CWD, "{}/frr.conf".format(rname)),
            daemons=["zebra", "staticd", ("bgpd", "--model")],
        )

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------


def originate(name=None):
    """The edit that sends r2 a default route, while the policy name accepts
    a route of the table where one is given."""
    data = {"enabled": True}
    if name:
        data["policy"] = [name]
    return "replace", R2_DEFAULT, {"frr-bgp:default-originate": data}


def network_path(prefix):
    return BGP + "/address-family/ipv4-unicast/network[prefix='%s']" % prefix


def network(prefix, name=None):
    "The edit that adds the network prefix, with the policy name if one is given."
    data = {"prefix": prefix}
    if name:
        data["policy"] = [name]
    return "merge", network_path(prefix), {"frr-bgp:network": [data]}


def _bgp_established(router, neighbor):
    output = json.loads(router.vtysh_cmd("show bgp neighbor {} json".format(neighbor)))
    expected = {neighbor: {"bgpState": "Established"}}
    return topotest.json_cmp(output, expected)


def _r2_has_default():
    """Return None when r2 has 0.0.0.0/0."""
    tgen = get_topogen()
    r2 = tgen.gears["r2"]
    try:
        output = json.loads(r2.vtysh_cmd("show bgp ipv4 unicast 0.0.0.0/0 json"))
    except json.JSONDecodeError:
        return "could not parse JSON"
    if not output.get("paths"):
        return "r2 does not have 0.0.0.0/0"
    return None


def _r2_has_default_with_community():
    """Return None when r2 has 0.0.0.0/0 with community (table route)."""
    tgen = get_topogen()
    r2 = tgen.gears["r2"]
    try:
        output = json.loads(r2.vtysh_cmd("show bgp ipv4 unicast 0.0.0.0/0 json"))
    except json.JSONDecodeError:
        return "could not parse JSON"
    if not output.get("paths"):
        return "r2 does not have 0.0.0.0/0"
    community = output["paths"][0].get("community", {}).get("string", "")
    if COMMUNITY not in community:
        return "missing community {} in '{}'".format(COMMUNITY, community)
    return None


def _r2_has_default_no_community():
    """Return None when r2 has 0.0.0.0/0 without community (synthesized)."""
    tgen = get_topogen()
    r2 = tgen.gears["r2"]
    try:
        output = json.loads(r2.vtysh_cmd("show bgp ipv4 unicast 0.0.0.0/0 json"))
    except json.JSONDecodeError:
        return "could not parse JSON"
    if not output.get("paths"):
        return "r2 does not have 0.0.0.0/0"
    for path in output["paths"]:
        if path.get("community"):
            return "unexpected community: {}".format(path["community"])
    return None


def _r2_has_no_default():
    """Return None when r2 does NOT have 0.0.0.0/0."""
    tgen = get_topogen()
    r2 = tgen.gears["r2"]
    try:
        output = json.loads(r2.vtysh_cmd("show bgp ipv4 unicast 0.0.0.0/0 json"))
    except json.JSONDecodeError:
        return "could not parse JSON"
    if output.get("paths"):
        return "r2 still has 0.0.0.0/0"
    return None


def _wait_for(test_func, timeout=30):
    _, result = topotest.run_and_expect(test_func, None, count=timeout, wait=1)
    return result


def _bgp_get_duplicate_count(router, neighbor):
    """Get the duplicate prefix count for the neighbor."""
    output = json.loads(router.vtysh_cmd("show bgp neighbors {} json".format(neighbor)))
    dup_count = output[neighbor]["addressFamilyInfo"]["ipv4Unicast"][
        "receivedPrefixDup"
    ]
    return int(dup_count)


def _get_default_route_attrs(router):
    """Get key attributes of the default route for comparison."""
    output = json.loads(router.vtysh_cmd("show bgp ipv4 unicast 0.0.0.0/0 json"))
    if not output.get("paths"):
        return None
    path = output["paths"][0]
    return {
        "nexthop": path.get("nexthops", [{}])[0].get("ip"),
        "metric": path.get("metric"),
        "locPrf": path.get("locPrf"),
        "origin": path.get("origin"),
        "aspath": path.get("aspath", {}).get("string"),
    }


# ---------------------------------------------------------------------------
# Test 1: adj-out cache clearing on config transition
# ---------------------------------------------------------------------------


def test_adjout_cache_clearing():
    """
    Verify adj-out cache is cleared when default-originate is activated.

    When transitioning from "no default-originate" to "default-originate",
    stale adj-out entries for the table route should be cleared so that
    "show bgp advertised-routes" shows only the synthesized route.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    step("Wait for BGP session")
    assert _wait_for(functools.partial(_bgp_established, r1, R2_IPV4)) is None

    step("Remove default-originate so table route is advertised")
    edit_ok(r1, "delete", R2_DEFAULT)

    step("Wait for table route (with community) to be advertised")
    assert _wait_for(_r2_has_default_with_community) is None

    step("Re-add default-originate")
    edit_ok(r1, *originate())

    step("Verify adj-out shows only synthesized route")

    def _check_adjout():
        output = json.loads(
            r1.vtysh_cmd(
                "show bgp ipv4 unicast neighbors {} advertised-routes json".format(
                    R2_IPV4
                )
            )
        )
        if output.get("bgpOriginatingDefaultNetwork") != "0.0.0.0/0":
            return "bgpOriginatingDefaultNetwork not set"
        if "0.0.0.0/0" in output.get("advertisedRoutes", {}):
            return "Stale 0.0.0.0/0 in advertisedRoutes"
        return None

    assert _wait_for(_check_adjout) is None

    step("Verify R2 receives synthesized route (no community)")
    assert _wait_for(_r2_has_default_no_community) is None


# ---------------------------------------------------------------------------
# Test 2: conditional default-originate does not fall back to table route
# ---------------------------------------------------------------------------


def test_conditional_no_fallback():
    """
    Verify conditional default-originate does not fall back to table route.

    When the route-map condition becomes unmet, the synthesized default should
    be withdrawn and the table route should NOT be advertised as a fallback.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    step("Configure conditional default-originate")
    edit_ok(r1, *originate("CHECK_TRIGGER"))

    step("Verify R2 receives synthesized default (condition met)")
    assert _wait_for(_r2_has_default_no_community) is None

    step("Remove trigger prefix to make condition unmet")
    edit_ok(r1, "delete", network_path("10.10.10.10/32"))

    step("Verify R2 has NO default route (no fallback to table route)")
    assert _wait_for(_r2_has_no_default) is None

    step("Re-add trigger prefix")
    edit_ok(r1, *network("10.10.10.10/32"))

    step("Verify R2 receives synthesized default again")
    assert _wait_for(_r2_has_default_no_community) is None


# ---------------------------------------------------------------------------
# Test 3: explicit de-config withdraws the default route
# ---------------------------------------------------------------------------


def test_deconfig_withdraw():
    """
    Verify 'no neighbor X default-originate' withdraws the synthesized default.

    This exercises subgroup_default_originate_unconfig(). We test two cases:
    1. No table default - verify explicit withdrawal is sent
    2. Table default exists - verify table route is re-advertised
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    step("Remove table route so only synthesized default exists")
    edit_ok(r1, "delete", network_path("0.0.0.0/0"))

    step("Configure unconditional default-originate")
    edit_ok(r1, *originate())

    step("Verify R2 receives synthesized default (no community)")
    assert _wait_for(_r2_has_default_no_community) is None

    step("Remove default-originate (no table route to replace it)")
    edit_ok(r1, "delete", R2_DEFAULT)

    step("Verify R2 has no default (explicit withdrawal sent)")
    assert _wait_for(_r2_has_no_default) is None

    step("Restore table route and default-originate for next case")
    edits_ok(r1, [network("0.0.0.0/0", "SET_COMM"), originate()])

    step("Verify R2 receives default again")
    assert _wait_for(_r2_has_default) is None

    step("Remove default-originate (table route should be re-advertised)")
    edit_ok(r1, "delete", R2_DEFAULT)

    step("Verify table route (with community) is re-advertised")
    assert _wait_for(_r2_has_default_with_community) is None


# ---------------------------------------------------------------------------
# Test 4: the policy of default-originate cannot be deleted
# ---------------------------------------------------------------------------


def test_policy_of_default_originate_stays():
    """
    Verify a policy that default-originate names cannot be deleted.

    The commit is refused and r2 keeps the default route.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    step("Configure default-originate with a policy that nothing else names")
    edits_ok(
        r1,
        [
            ("merge", ROOT, policy(statement("ONLY_DEFAULT", entry(10, {})))),
            originate("ONLY_DEFAULT"),
        ],
    )

    step("Verify R2 receives default")
    assert _wait_for(_r2_has_default_no_community) is None

    step("Verify the policy cannot be deleted")
    edit_refused(
        r1,
        "delete",
        at_statement("ONLY_DEFAULT"),
        None,
        "ONLY_DEFAULT",
        ROOT,
        unchanged=lambda: _r2_has_default_no_community() is None,
    )


# ---------------------------------------------------------------------------
# Test 5: prefix-list modification withdraws default
# ---------------------------------------------------------------------------


def test_prefixlist_change_withdraw():
    """
    Verify modifying prefix-list so condition is unmet withdraws the default.

    This tests the scenario where the route-map still exists but its match
    condition changes.  The flag handling must correctly send the withdraw.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    step("Configure conditional default-originate with route-map")
    edit_ok(r1, *originate("CHECK_TRIGGER"))

    step("Verify R2 receives default (condition met: 10.10.10.10/32 exists)")
    assert _wait_for(_r2_has_default_no_community) is None

    step("Modify prefix-list to match non-existent prefix")
    edit_ok(
        r1,
        *written(prefix_list("TRIGGER", "10.99.99.99/32")),
    )

    step("Verify default is withdrawn (condition no longer met)")
    assert _wait_for(_r2_has_no_default) is None

    step("Restore prefix-list to match existing prefix")
    edit_ok(
        r1,
        *written(prefix_list("TRIGGER", "10.10.10.10/32")),
    )

    step("Verify default is advertised again")
    assert _wait_for(_r2_has_default_no_community) is None


# ---------------------------------------------------------------------------
# Test 6: table route is re-advertised after de-config
# ---------------------------------------------------------------------------


def test_table_readvertise():
    """
    Verify table route is re-advertised after removing default-originate.

    While default-originate is active, subgroup_announce_check() skips the
    default prefix.  When removed, subgroup_default_originate_unconfig()
    calls subgroup_process_announce_selected() to re-advertise the table route.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    step("Configure unconditional default-originate")
    edit_ok(r1, *originate())

    step("Verify R2 receives synthesized default (no community)")
    assert _wait_for(_r2_has_default_no_community) is None

    step("Remove default-originate")
    edit_ok(r1, "delete", R2_DEFAULT)

    step("Verify table route (with community) is re-advertised")
    assert _wait_for(_r2_has_default_with_community) is None


# ---------------------------------------------------------------------------
# Test 7: conditional default-originate with unmet condition withdraws table route
# ---------------------------------------------------------------------------


def test_cond_withdraw_from_table():
    """
    Verify conditional default-originate withdraws table-advertised 0.0.0.0/0.

    Starting state: no default-originate, table route 0.0.0.0/0 advertised.
    When conditional default-originate is configured with an unmet condition,
    default-originate takes over governance and withdraws the table route.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    step("Verify r2 has table route (starting state from previous test)")
    assert _wait_for(_r2_has_default_with_community) is None

    step("Configure conditional default-originate (matches 2.0.0.0/8, absent)")
    edits_ok(
        r1,
        [
            (
                "merge",
                ROOT,
                policy(prefix_list("MATCH_2_0_0_0", "2.0.0.0/8")),
            ),
            (
                "merge",
                ROOT,
                policy(
                    statement(
                        "COND_NEVER_MET",
                        entry(10, {"prefix-list": "MATCH_2_0_0_0"}),
                        default="reject",
                    )
                ),
            ),
        ],
    )
    edit_ok(r1, *originate("COND_NEVER_MET"))

    step("Verify table route is withdrawn (condition unmet)")
    assert _wait_for(_r2_has_no_default) is None


# ---------------------------------------------------------------------------
# Test 8: synthesized default never sent when condition never met
# ---------------------------------------------------------------------------


def test_cond_never_sent():
    """
    Verify synthesized default is never sent when condition is never met.

    Continuing from test_cond_withdraw_from_table: remove the table route
    so there is no table-originated default. Wait for re-evaluation timer
    and verify 0.0.0.0/0 is never advertised.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    step("Remove table route 0.0.0.0/0")
    edit_ok(r1, "delete", network_path("0.0.0.0/0"))

    step("Monitor for 3 seconds - default must never appear (timer fires at 1s)")
    # Poll periodically to catch any transient announcement that might be withdrawn
    r2 = tgen.gears["r2"]
    for _ in range(6):
        time.sleep(0.5)
        try:
            output = json.loads(r2.vtysh_cmd("show bgp ipv4 unicast 0.0.0.0/0 json"))
            if output.get("paths"):
                pytest.fail("0.0.0.0/0 was advertised when condition was never met")
        except json.JSONDecodeError:
            pass  # No route present, as expected

    step("Final verification - 0.0.0.0/0 still absent")
    assert _wait_for(_r2_has_no_default, timeout=5) is None

    step("Restore table route for any future tests")
    edit_ok(r1, *network("0.0.0.0/0", "SET_COMM"))


# ---------------------------------------------------------------------------
# Test 9: peer-group inheritance of default-originate
# ---------------------------------------------------------------------------


def test_peergroup_inheritance():
    """
    Verify removing neighbor override inherits default-originate from peer-group.

    When a neighbor has a neighbor-specific default-originate override and that
    override is removed, the neighbor should inherit the peer-group's setting
    and continue receiving the default route.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    step("Remove any existing default-originate config")
    edit_ok(r1, "delete", R2_DEFAULT)

    step("Create peer-group with default-originate")
    edit_ok(
        r1,
        "merge",
        BGP,
        {
            "frr-bgp:bgp": {
                "group": [
                    {
                        "name": "DEFORG",
                        "remote-as": "external",
                        "timers": {"keepalive": 1, "holdtime": 3, "connect-retry": 1},
                        "address-family": {
                            "ipv4-unicast": {
                                "default-originate": {"enabled": True},
                                "send-community": {"standard": True},
                            }
                        },
                    }
                ]
            }
        },
    )

    step("Add neighbor to peer-group")
    edit_ok(
        r1, "merge", R2, {"frr-bgp:neighbor": [{"address": R2_IPV4, "group": "DEFORG"}]}
    )

    step("Verify r2 receives default (from peer-group)")
    assert _wait_for(_r2_has_default) is None

    step("Add neighbor-specific override with route-map")
    edit_ok(r1, *originate("CHECK_TRIGGER"))

    step("Verify r2 still receives default (condition met)")
    assert _wait_for(_r2_has_default) is None

    step("Remove neighbor-specific override - should inherit from peer-group")
    edit_ok(r1, "delete", R2_DEFAULT)

    step("Verify r2 still receives default (inherited from peer-group)")
    assert _wait_for(_r2_has_default) is None

    step("Clean up: remove from peer-group and restore direct config")
    edits_ok(
        r1,
        [
            ("delete", R2 + "/group", None),
            ("delete", BGP + "/group[name='DEFORG']", None),
            originate(),
        ],
    )


# ---------------------------------------------------------------------------
# Test 10: duplicate default-originate UPDATEs are suppressed
# ---------------------------------------------------------------------------


def test_suppress_duplicate_updates():
    """
    Verify duplicate default-originate UPDATEs are suppressed.

    When BGP table changes trigger re-evaluation but the default route
    attributes are unchanged, no UPDATE should be sent.  The test sources
    a local route with NO_EXPORT community and changes its metric to trigger
    the re-evaluation timer.

    Note: A route-map must be configured with default-originate for the
    re-evaluation timer to trigger subgroup_default_originate().
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    step("Configure default-originate with route-map (required for timer re-eval)")
    edit_ok(
        r1,
        "merge",
        ROOT,
        policy(statement("RMAP_ALWAYS", entry(10, {}))),
    )
    edits_ok(
        r1,
        [
            (
                "merge",
                BGP,
                {
                    "frr-bgp:bgp": {
                        "default-originate": {"set-only-policy": "unconditional"}
                    }
                },
            ),
            originate("RMAP_ALWAYS"),
        ],
    )

    step("Verify R2 receives default route")
    assert _wait_for(_r2_has_default) is None

    step("Add local route with NO_EXPORT to trigger re-evaluation")
    edit_ok(r1, *network("10.99.99.99/32", "RMAP_LOCAL"))

    step("Wait for things to settle")
    time.sleep(3)

    step("Get initial state")
    dup_before = _bgp_get_duplicate_count(r2, R1_IPV4)
    attrs_before = _get_default_route_attrs(r2)
    assert attrs_before is not None, "Failed to get default route attributes"

    step("Change local route metric to trigger re-evaluation timer")
    edit_ok(
        r1,
        "merge",
        ROOT,
        policy(statement("RMAP_LOCAL", entry(10, {}, {"metric": {"set": 200}}))),
    )

    step("Wait for the policy change (5s) + re-evaluation timer (1s) + margin")
    time.sleep(4)

    step("Verify duplicate count did not increase (UPDATE was suppressed)")
    dup_after = _bgp_get_duplicate_count(r2, R1_IPV4)
    assert (
        dup_before == dup_after
    ), "Duplicate count changed from {} to {} - UPDATE was not suppressed".format(
        dup_before, dup_after
    )

    step("Verify default route attributes unchanged")
    attrs_after = _get_default_route_attrs(r2)
    assert (
        attrs_before == attrs_after
    ), "Default route attributes changed: before={}, after={}".format(
        attrs_before, attrs_after
    )

    step("Change local route metric again")
    edit_ok(
        r1,
        "merge",
        ROOT,
        policy(statement("RMAP_LOCAL", entry(10, {}, {"metric": {"set": 300}}))),
    )

    step("Wait for timers")
    time.sleep(4)

    step("Verify duplicate count still unchanged")
    dup_final = _bgp_get_duplicate_count(r2, R1_IPV4)
    assert (
        dup_before == dup_final
    ), "Duplicate count changed from {} to {} - UPDATE was not suppressed".format(
        dup_before, dup_final
    )

    step("Verify default route attributes still unchanged")
    attrs_final = _get_default_route_attrs(r2)
    assert (
        attrs_before == attrs_final
    ), "Default route attributes changed: before={}, after={}".format(
        attrs_before, attrs_final
    )

    step("Verify R2 still has default route")
    assert _wait_for(_r2_has_default) is None


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
