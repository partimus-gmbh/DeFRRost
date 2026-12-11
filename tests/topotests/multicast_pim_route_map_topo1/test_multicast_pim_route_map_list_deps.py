#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A prefix-list match of a PIM
route-map makes the map depend on the list, as the prefix-list matches of
lib and bgpd do.

The topology and configuration are those of this suite: r2 is the RP, its
join filter pim-filter (pim6-filter for PIMv6) permits the groups of the
prefix-list allowed-pim-groups (allowed-pim6-groups). r1 joins a group the
list does not permit; then r2's list is edited to permit it.

What a test can see of the dependency: no PIM consumer acts on a
route-map event, each evaluates its map when a join or report arrives and
the clause reads the list by name at that time. So the (S,G) state at the
RP follows the edit with r1's next periodic join, with or without the
dependency, and is asserted as the end state only. The dependency itself
shows in pimd's route-map debug: the edit of the list notifies the map
("Notifying <map> of dependency", lib/routemap.c), which it did not
before.
"""

import os
import sys
from functools import partial

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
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


def log_path(router, daemon):
    return os.path.join(router.gearlogdir, daemon + ".log")


def log_offset(router, daemon):
    "The size of the log of daemon: the records after it are new."
    try:
        return os.path.getsize(log_path(router, daemon))
    except FileNotFoundError:
        return 0


def log_has(router, daemon, offset, text):
    "A check: the log of daemon has a record with text after offset."

    def check():
        with open(log_path(router, daemon), "rb") as log:
            log.seek(offset)
            records = log.read().decode("utf-8", "replace")
        if text in records:
            return None
        return "{}.log has no record with {}".format(daemon, text)

    return check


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


def check_list_edit(daemon, join, plist, rmap, command, group):
    """
    r1 joins group, which r2's join filter rmap does not permit yet;
    plist (family, name, sequence, prefix), a new entry of a prefix-list
    of r2, permits it. pimd (or pim6d) of r2 notifies rmap of the
    edit of its list, and r2 then holds the join.
    """
    tgen = get_topogen()
    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    r1.vtysh_cmd("configure terminal\ninterface r1-eth1\n {}\n".format(join))

    r2.vtysh_cmd("debug route-map", daemon=daemon)
    offset = log_offset(r2, daemon)
    family, name, sequence, prefix = plist
    edit_ok(
        r2,
        "merge",
        "/frr-filter:lib",
        {
            "frr-filter:lib": {
                "prefix-list": [
                    {
                        "type": family,
                        "name": name,
                        "entry": [
                            {
                                "sequence": sequence,
                                "action": "permit",
                                family + "-prefix": prefix,
                            }
                        ],
                    }
                ]
            }
        },
    )

    wait_for(
        log_has(r2, daemon, offset, "Notifying {} of dependency".format(rmap)),
        "the edit of the list did not reach {}".format(rmap),
        30,
    )
    # r1 joins again with its next periodic join (60 s by default)
    wait_for(
        joined(r2, command, "r2-eth0", group),
        "r2 does not hold the join of {}".format(group),
        150,
    )


def test_pim_list_edit_reaches_the_map():
    "PIMv4: allowed-pim-groups edited, pim-filter notified, 225.0.0.3 joined at r2."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    check_list_edit(
        "pimd",
        "ip igmp join 225.0.0.3",
        ("ipv4", "allowed-pim-groups", 15, "225.0.0.3/32"),
        "pim-filter",
        "show ip pim join json",
        "225.0.0.3",
    )


def test_pim6_list_edit_reaches_the_map():
    "PIMv6: allowed-pim6-groups edited, pim6-filter notified, ff05::300 joined at r2."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    check_list_edit(
        "pim6d",
        "ipv6 mld join ff05::300",
        ("ipv6", "allowed-pim6-groups", 15, "ff05::300/128"),
        "pim6-filter",
        "show ipv6 pim join json",
        "ff05::300",
    )


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()
