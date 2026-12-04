# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What the filter commands of a neighbor in an address family answer and
change: distribute-list, prefix-list, filter-list, route-map,
unsuppress-map and advertise-map. Per command the exact bytes and the
result code of every answer, taken from bgpd's vty socket, and the
complete change of bgpd's running configuration (lib/vty_recorder.py).

The tables are built like the ones of test_bgp_core_api_af.py, on
af_tables.py: each is a list of steps (context, command), what is due is
the recorded table of the same name under vty_rows_filters/, taken from the code
before the commands were touched (pytest option --vty-record). Every table
starts from the configuration r1 starts with and passes alone. No table
makes a route-map, an access-list, a prefix-list or an AS path list: those
are of the process and the baseline would not take them away. So every
name a command is given names nothing, which the commands accept.

Each command is given in IPv4 unicast on the external neighbor 192.0.2.2
(set, again, removed, again, set), the internal neighbor 192.0.2.4, the
group PG and its member 192.0.2.3 (the member's own setting against the
group's), the neighbor on the interface r1-eth0 and an unknown address
(192.0.2.9); then set and removed in every other node the command is
installed in (on 192.0.2.5 and PGL in labeled-unicast, on 192.0.2.2 alone
in flowspec, where nobody is active, else on 192.0.2.2 and PG), in the node
of the instance (BGP_NODE, the hidden alias, which works on IPv4 unicast),
on 192.0.2.6 in each node that VRF RED has of these, and on 192.0.2.2 in
RED, where it is unknown.

Refusals, in every table: an unknown neighbor answers "% Specify remote-as
or peer-group commands first" with CMD_WARNING_CONFIG_FAILED (192.0.2.9,
and 192.0.2.2 in RED). The others are named at their table. Notes that are
no refusal: the route-map, unsuppress-map and advertise-map commands print
"The route-map '<name>' does not exist." for each name that names no
route-map (to a shell session only, which the recorder is), the
advertise-map the condition map's first, in both forms.

A table sees no call out of a command: no adjustment of an update group,
no timer of the conditional advertisement. The probe of the calls
(tests/bgpd/test_bgp_af_cli_filters.c) counts those.
"""

import os
import sys

import pytest
from lib import vty_recorder
from lib.mgmt_edit import config_loads_ok
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from af_tables import (
    DEF,
    FAMILIES,
    RED,
    observe,
    table_differences,
    tables_with_another_start,
)

pytestmark = [pytest.mark.bgpd]

ROWS = os.path.join(CWD, "vty_rows_filters")

# The configuration tree of bgpd when r1 had started.
STARTED = {}

# The nodes each command is installed in (install_element() in bgp_vty.c),
# besides BGP_NODE, where each has a hidden alias.
LISTS = [
    "ipv4_unicast",
    "ipv4_multicast",
    "ipv4_labeled_unicast",
    "ipv4_vpn",
    "ipv6_unicast",
    "ipv6_multicast",
    "ipv6_labeled_unicast",
    "ipv6_vpn",
]
WITH_FLOWSPEC = LISTS + ["ipv4_flowspec", "ipv6_flowspec"]
EVERY = sorted(FAMILIES)
# The nodes of VRF RED: an instance of a VRF refuses the entry of the
# others.
IN_RED = ["ipv4_unicast", "ipv4_multicast", "ipv6_unicast", "ipv6_multicast"]
IN_RED_EVERY = IN_RED + ["l2vpn_evpn", "link_state"]

V4U = DEF + [FAMILIES["ipv4_unicast"]]


def node(family, context=None):
    "The context that enters the node of family from the instance."
    return (context or DEF) + [FAMILIES[family]]


def on(where, neighbor, command):
    "The step that gives the command for the neighbor in the context where."
    return (where, "neighbor %s %s" % (neighbor, command))


def off(where, neighbor, command):
    "The step that gives the `no` form of the command."
    return (where, "no neighbor %s %s" % (neighbor, command))


def full(where, command, removal):
    """The command and its `no` form (removal) on every neighbor of IPv4
    unicast, in the order the module's docstring names."""
    return [
        on(where, "192.0.2.2", command),
        on(where, "192.0.2.2", command),
        off(where, "192.0.2.2", removal),
        off(where, "192.0.2.2", removal),
        on(where, "192.0.2.2", command),
        on(where, "192.0.2.4", command),
        off(where, "192.0.2.4", removal),
        on(where, "PG", command),
        off(where, "192.0.2.3", removal),
        on(where, "192.0.2.3", command),
        off(where, "PG", removal),
        on(where, "192.0.2.3", command),
        off(where, "192.0.2.3", removal),
        on(where, "r1-eth0", command),
        off(where, "r1-eth0", removal),
        on(where, "192.0.2.9", command),
        off(where, "192.0.2.9", removal),
    ]


def short(where, names, command, removal):
    "The command and its `no` form on each of names."
    steps = []
    for name in names:
        steps += [on(where, name, command), off(where, name, removal)]
    return steps


def everywhere(families, red_families, command, removal):
    """full() in IPv4 unicast, short() in every other node of families, in
    BGP_NODE and in the nodes red_families of RED, as the docstring says."""
    steps = full(V4U, command, removal)
    for family in families:
        if family == "ipv4_unicast":
            continue
        if "labeled" in family:
            steps += short(node(family), ["192.0.2.5", "PGL"], command, removal)
        elif "flowspec" in family:
            steps += short(node(family), ["192.0.2.2"], command, removal)
        else:
            steps += short(node(family), ["192.0.2.2", "PG"], command, removal)
    steps += short(DEF, ["192.0.2.2", "PG"], command, removal)
    for family in red_families:
        steps += short(node(family, RED), ["192.0.2.6"], command, removal)
    steps.append(on(node("ipv4_unicast", RED), "192.0.2.2", command))
    return steps


def directed(families, red_families, keyword, name):
    """A command with a direction: everywhere() for `in`, full() for `out`
    in IPv4 unicast and in BGP_NODE, and the removal by another name, which
    removes the one in place."""
    inbound = "%s %s in" % (keyword, name)
    outbound = "%s %s out" % (keyword, name)
    other = "%s OTHER out" % keyword
    return (
        everywhere(families, red_families, inbound, inbound)
        + full(V4U, outbound, outbound)
        + short(DEF, ["192.0.2.4"], outbound, outbound)
        + [
            on(V4U, "192.0.2.2", outbound),
            off(V4U, "192.0.2.2", other),
            on(V4U, "192.0.2.2", outbound),
            on(V4U, "192.0.2.2", "%s %s2 out" % (keyword, name)),
            off(V4U, "192.0.2.2", outbound),
        ]
    )


# Refused with "% Prefix/distribute list can not co-exist" and
# CMD_WARNING_CONFIG_FAILED: a distribute-list where the neighbor or group
# holds a prefix-list in that direction, and the other way round, also when
# the member holds it from its group (rows 2, 4, 7, 11, 13, 16, 17, 19, 21,
# 23, counted from 1). Kept: the group's list goes to a member that has the
# other list of its own, so the member holds both (row 10), and a new list
# of its own is refused then (row 11).
CONFLICT = [
    on(V4U, "192.0.2.2", "prefix-list P1 in"),
    on(V4U, "192.0.2.2", "distribute-list D1 in"),
    on(V4U, "192.0.2.2", "distribute-list D1 out"),
    on(V4U, "192.0.2.2", "prefix-list P1 out"),
    off(V4U, "192.0.2.2", "prefix-list P1 in"),
    on(V4U, "192.0.2.2", "distribute-list D1 in"),
    on(V4U, "192.0.2.2", "prefix-list P2 in"),
    on(V4U, "PG", "prefix-list P1 out"),
    on(V4U, "192.0.2.3", "distribute-list D3 in"),
    on(V4U, "PG", "prefix-list P1 in"),
    on(V4U, "192.0.2.3", "distribute-list D4 in"),
    off(V4U, "PG", "prefix-list P1 in"),
    on(V4U, "192.0.2.3", "distribute-list D1 out"),
    off(V4U, "PG", "prefix-list P1 out"),
    on(V4U, "PG", "distribute-list D1 out"),
    on(V4U, "PG", "prefix-list P1 out"),
    on(V4U, "192.0.2.3", "prefix-list P3 out"),
    on(DEF, "192.0.2.4", "prefix-list P1 in"),
    on(DEF, "192.0.2.4", "distribute-list D1 in"),
    on(node("ipv4_unicast", RED), "192.0.2.6", "distribute-list D1 out"),
    on(node("ipv4_unicast", RED), "192.0.2.6", "prefix-list P1 out"),
    on(node("ipv6_multicast"), "192.0.2.2", "prefix-list P1 in"),
    on(node("ipv6_multicast"), "192.0.2.2", "distribute-list D1 in"),
]

# Kept: a route-map of the name in place again changes nothing, also on the
# members of a group; one of another name replaces it.
ROUTE_MAP = directed(EVERY, IN_RED_EVERY, "route-map", "R1") + [
    on(V4U, "PG", "route-map R1 out"),
    on(V4U, "192.0.2.3", "route-map R3 out"),
    on(V4U, "PG", "route-map R1 out"),
    on(V4U, "PG", "route-map R2 out"),
    off(V4U, "192.0.2.3", "route-map R3 out"),
    off(V4U, "PG", "route-map OTHER out"),
]

# Kept: the removal takes any name and removes the one in place.
UNSUPPRESS_MAP = everywhere(LISTS, IN_RED, "unsuppress-map U1", "unsuppress-map U1") + [
    on(V4U, "192.0.2.2", "unsuppress-map U1"),
    on(V4U, "192.0.2.2", "unsuppress-map U2"),
    off(V4U, "192.0.2.2", "unsuppress-map OTHER"),
    off(V4U, "192.0.2.2", "unsuppress-map OTHER"),
]

# Kept: the removal takes any names and condition and removes the
# advertise-map in place, and does nothing without one. The removal on a
# member takes the name of the group's advertise-map and keeps its own
# condition map and condition.
ADVERTISE_EXIST = "advertise-map AM exist-map CM"
ADVERTISE_MAP = (
    everywhere(LISTS, IN_RED, ADVERTISE_EXIST, ADVERTISE_EXIST)
    + short(V4U, ["192.0.2.2"], "advertise-map AM non-exist-map CM", ADVERTISE_EXIST)
    + [
        on(V4U, "192.0.2.2", ADVERTISE_EXIST),
        on(V4U, "192.0.2.2", "advertise-map AM2 non-exist-map CM2"),
        off(V4U, "192.0.2.2", "advertise-map XA exist-map XC"),
        off(V4U, "192.0.2.2", "advertise-map XA exist-map XC"),
        on(V4U, "PG", ADVERTISE_EXIST),
        on(V4U, "192.0.2.3", "advertise-map AM3 non-exist-map CM3"),
        off(V4U, "192.0.2.3", "advertise-map AM3 non-exist-map CM3"),
        on(V4U, "192.0.2.3", "advertise-map AM3 non-exist-map CM3"),
        off(V4U, "PG", ADVERTISE_EXIST),
        off(V4U, "192.0.2.3", "advertise-map AM3 non-exist-map CM3"),
        on(V4U, "192.0.2.3", "advertise-map AM4 exist-map CM4"),
    ]
)

TABLES = {
    "distribute_list": directed(LISTS, IN_RED, "distribute-list", "D1"),
    "distribute_list_conflict": CONFLICT,
    "prefix_list": directed(WITH_FLOWSPEC, IN_RED, "prefix-list", "P1"),
    "filter_list": directed(WITH_FLOWSPEC, IN_RED, "filter-list", "F1"),
    "route_map": ROUTE_MAP,
    "unsuppress_map": UNSUPPRESS_MAP,
    "advertise_map": ADVERTISE_MAP,
}


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"

    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        router.load_frr_config()
    tgen.start_router()
    config_loads_ok(tgen.gears["r1"])
    STARTED["tree"] = observe(tgen.gears["r1"])
    yield tgen
    tgen.stop_topology()


def test_tables_start_alike(tgen):
    """Every recorded table of this module starts from the configuration r1
    starts with."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    if vty_recorder.recording():
        pytest.skip("the tables are being recorded")
    other = tables_with_another_start(ROWS, set(TABLES), STARTED["tree"])
    assert not other, "tables with another start: %s" % other


@pytest.mark.parametrize("name", sorted(TABLES))
def test_table(tgen, name):
    "The steps of the table answer and change what its recorded table says."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    bad = table_differences(
        tgen.gears["r1"],
        STARTED["tree"],
        TABLES[name],
        ROWS,
        name,
        tgen.logdir,
    )
    assert not bad, "\n".join(bad)
