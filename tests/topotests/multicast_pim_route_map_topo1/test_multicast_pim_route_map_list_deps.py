#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
An edit of a prefix-list reaches the joins that a PIM route-map with a match
on it filters.

The topology and configuration are those of this suite: r2 is the RP, its
join filter pim-filter (pim6-filter for PIMv6) permits the groups of the
prefix-list allowed-pim-groups (allowed-pim6-groups). r1 joins a group the
list does not permit; then r2's list is edited to permit it.

No filter of PIM keeps a result of its map: each join or report is asked anew
when it arrives. So the (*,G) state at the RP follows the edit with r1's next
periodic join.
"""

import os
import sys
from functools import partial

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib import policy_model
from lib.topogen import Topogen, get_topogen
from lib.mgmt_edit import edit_ok

pytestmark = [pytest.mark.ospfd, pytest.mark.pimd]


def build_topo(tgen):
    "The topology of test_multicast_pim_route_map_topo1.py."
    tgen.add_router("r1")
    tgen.add_router("r2")
    tgen.add_router("r3")

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])

    switch = tgen.add_switch("s2")
    switch.add_link(tgen.gears["r3"])
    switch.add_link(tgen.gears["r2"])

    switch = tgen.add_switch("s3")
    switch.add_link(tgen.gears["r1"])

    switch = tgen.add_switch("s4")
    switch.add_link(tgen.gears["r3"])


def setup_module(mod):
    "Sets up the pytest environment"
    if not topotest.platform_has_pimv6():
        pytest.skip("platform does not support PIMv6")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for router in tgen.routers().values():
        router.load_frr_config()
    tgen.start_router()


def teardown_module():
    "Teardown the pytest environment"
    tgen = get_topogen()
    tgen.stop_topology()


def wait_for(check, what, count):
    "Wait for check to answer None, else fail with what."
    _, result = topotest.run_and_expect(check, None, count=count, wait=1)
    assert result is None, "{}: {}".format(what, result)


def joined(router, command, interface, group):
    "A check: router has the (*,group) join on interface, learned by PIM."
    expected = {interface: {group: {"*": {"protocolPim": 1}}}}
    return partial(topotest.router_json_cmp, router, command, expected)


def test_ospf_convergence():
    "r2 reaches r1's receiver network in both families."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    for command, prefix in [
        ("show ip route ospf json", "192.168.200.0/24"),
        ("show ipv6 route ospf6 json", "2001:db8:200::/64"),
    ]:
        check = partial(topotest.router_json_cmp, r2, command, {prefix: []})
        wait_for(check, "r2 has no route to {}".format(prefix), 60)


def check_list_edit(join, permitted, plist, command, group):
    """
    r1 joins group, which r2's join filter does not permit yet, and then
    permitted, which it does; plist (family, name, sequence, prefix), a new
    entry of a prefix-list of r2, permits group, and r2 then holds its join.
    """
    tgen = get_topogen()
    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    for member in (group, permitted):
        r1.vtysh_cmd(
            "configure terminal\ninterface r1-eth1\n {} {}\n".format(join, member)
        )

    # the join of group went out in front of this one, over the same link
    wait_for(
        joined(r2, command, "r2-eth0", permitted),
        "r2 does not hold the join of {}".format(permitted),
        150,
    )
    held = r2.vtysh_cmd(command, isjson=True)["r2-eth0"]
    assert (
        group not in held
    ), "r2 holds the join of {}, which its filter refuses".format(group)

    family, name, sequence, prefix = plist
    edit_ok(
        r2,
        "merge",
        policy_model.FILTERS,
        policy_model.filters(
            prefix_lists=[
                policy_model.prefix_list(
                    family, name, policy_model.prefix(sequence, "permit", prefix)
                )
            ]
        ),
    )

    # r1 joins again with its next periodic join (60 s by default)
    wait_for(
        joined(r2, command, "r2-eth0", group),
        "r2 does not hold the join of {}".format(group),
        150,
    )


def test_pim_list_edit_reaches_the_map():
    "PIMv4: allowed-pim-groups edited, 225.0.0.3 joined at r2."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    check_list_edit(
        "ip igmp join",
        "225.0.0.2",
        ("ipv4", "allowed-pim-groups", 15, "225.0.0.3/32"),
        "show ip pim join json",
        "225.0.0.3",
    )


def test_pim6_list_edit_reaches_the_map():
    "PIMv6: allowed-pim6-groups edited, ff05::300 joined at r2."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    check_list_edit(
        "ipv6 mld join",
        "ff05::200",
        ("ipv6", "allowed-pim6-groups", 15, "ff05::300/128"),
        "show ipv6 pim join json",
        "ff05::300",
    )


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()
