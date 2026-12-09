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

The tables default_originate, weight, soo and allowas_in,
built the same way in the nodes each command is installed in (named above
the tables), with the rows each table names after them. The route-map of
default-originate gets the note of a route-map that does not exist, as
above; allowas-in looks its route-map up without a note.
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

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.skip(
        reason="tests a classic BGP command that is gone: the recorded vty answers of the classic address-family commands"
    ),
]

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


def everywhere(families, red_families, command, removal, hidden=True):
    """full() in IPv4 unicast, short() in every other node of families, in
    BGP_NODE (only when the command has its hidden alias there, hidden) and
    in the nodes red_families of RED, as the docstring says."""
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
    if hidden:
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
# member takes the group's whole condition (the 7th of the last 11 rows),
# or none when the group has none (the 10th). The running configuration
# shows neither: a member prints only an advertise-map of its own. What
# the member holds and the count of the instance are probed in
# tests/bgpd/test_bgp_af_cli_filters.c and bgp_af_settings's cond_adv test.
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

# default-originate, weight, soo and allowas-in. Their commands refuse nothing but the unknown neighbor, besides
# what is named at a table. The nodes of each, besides BGP_NODE:
# default-originate in unicast, multicast and labeled-unicast; weight there
# and in vpn (LISTS); soo there and in l2vpn evpn, with no alias in BGP_NODE;
# allowas-in there and in unreachability. RED has l2vpn evpn too.
ORIGINATE_NODES = [
    "ipv4_unicast",
    "ipv4_multicast",
    "ipv4_labeled_unicast",
    "ipv6_unicast",
    "ipv6_multicast",
    "ipv6_labeled_unicast",
]
SOO_NODES = LISTS + ["l2vpn_evpn"]
ALLOWAS_IN_NODES = LISTS + ["l2vpn_evpn", "ipv4_unreachability", "ipv6_unreachability"]
IN_RED_EVPN = IN_RED + ["l2vpn_evpn"]

# Kept: the route-map of the name in place again changes nothing; without
# a route-map the one in place is removed; the removal takes any route-map
# name and removes the setting in place; a member's own setting stays when
# its group's changes, and its removal gives it the group's again. The
# first route-map of an instance writes its default-originate timer to 5,
# which the configuration does not print (the call probe pins that): the
# last two steps put it back to 0 in both instances.
DEFAULT_ORIGINATE = (
    everywhere(ORIGINATE_NODES, IN_RED, "default-originate", "default-originate")
    + everywhere(
        ORIGINATE_NODES,
        IN_RED,
        "default-originate route-map R1",
        "default-originate route-map R1",
    )
    + [
        on(V4U, "192.0.2.2", "default-originate route-map R1"),
        on(V4U, "192.0.2.2", "default-originate route-map R1"),
        on(V4U, "192.0.2.2", "default-originate route-map R2"),
        on(V4U, "192.0.2.2", "default-originate"),
        on(V4U, "192.0.2.2", "default-originate route-map R1"),
        off(V4U, "192.0.2.2", "default-originate route-map OTHER"),
        off(V4U, "192.0.2.2", "default-originate"),
        on(V4U, "PG", "default-originate route-map R1"),
        on(V4U, "192.0.2.3", "default-originate route-map R3"),
        on(V4U, "PG", "default-originate"),
        off(V4U, "192.0.2.3", "default-originate"),
        off(V4U, "PG", "default-originate route-map R1"),
        on(DEF, "192.0.2.4", "default-originate route-map R4"),
        off(DEF, "192.0.2.4", "default-originate"),
        (DEF, "no bgp default-originate timer 5"),
        (RED, "no bgp default-originate timer 5"),
    ]
)

# Kept: the same weight again changes nothing; the removal takes any number
# and does nothing without a weight; a member's removal gives it its group's.
# Refused: 65536 by the grammar (no match).
WEIGHT = everywhere(LISTS, IN_RED, "weight 5", "weight 5") + [
    on(V4U, "192.0.2.2", "weight 5"),
    on(V4U, "192.0.2.2", "weight 0"),
    on(V4U, "192.0.2.2", "weight 65535"),
    off(V4U, "192.0.2.2", "weight 9"),
    off(V4U, "192.0.2.2", "weight"),
    on(V4U, "192.0.2.2", "weight 65536"),
    on(V4U, "PG", "weight 7"),
    on(V4U, "192.0.2.3", "weight 9"),
    on(V4U, "PG", "weight 8"),
    off(V4U, "192.0.2.3", "weight"),
    off(V4U, "PG", "weight"),
    off(V4U, "192.0.2.3", "weight"),
    on(DEF, "192.0.2.4", "weight 3"),
    off(DEF, "192.0.2.4", "weight 3"),
]

# Refused: a value that is no extended community of the Site-of-Origin
# prints "% Malformed SoO extended community" with CMD_WARNING, after the
# lookup of the neighbor (an unknown one gets its own text first): rows
# "NOT-A-SOO" on 192.0.2.2 and 192.0.2.9, and 4200000000:70000 (four
# octets of AS leave two for the number), as read in bgp_ecommunity.c and
# to be seen in the recording. The command has no alias in BGP_NODE (the
# last row, no match). Kept: the same value again changes nothing; the
# removal takes any value or none and removes the one in place; a member's
# removal gives it its group's.
SOO = everywhere(SOO_NODES, IN_RED_EVPN, "soo 65000:1", "soo 65000:1", hidden=False) + [
    on(V4U, "192.0.2.2", "soo 65000:1"),
    on(V4U, "192.0.2.2", "soo 65000:1"),
    on(V4U, "192.0.2.2", "soo 65000:2"),
    on(V4U, "192.0.2.2", "soo 10.0.0.1:3"),
    on(V4U, "192.0.2.2", "soo 4200000000:4"),
    on(V4U, "192.0.2.2", "soo NOT-A-SOO"),
    on(V4U, "192.0.2.2", "soo 4200000000:70000"),
    on(V4U, "192.0.2.9", "soo NOT-A-SOO"),
    off(V4U, "192.0.2.2", "soo 65000:9"),
    off(V4U, "192.0.2.2", "soo"),
    on(V4U, "PG", "soo 65000:5"),
    on(V4U, "192.0.2.3", "soo 65000:6"),
    on(V4U, "PG", "soo 65000:7"),
    off(V4U, "192.0.2.3", "soo"),
    off(V4U, "PG", "soo"),
    on(DEF, "192.0.2.2", "soo 65000:1"),
]

# Kept: the removal takes any route-map, number or origin and removes the
# setting in place, and does nothing without one; a member's removal gives
# it its group's. Refused: 0 and 11 by the grammar (no match), the one
# refusal of peer_allowas_in_set() is not reached.
ALLOWAS_IN = everywhere(ALLOWAS_IN_NODES, IN_RED_EVPN, "allowas-in", "allowas-in") + [
    on(V4U, "192.0.2.2", "allowas-in"),
    on(V4U, "192.0.2.2", "allowas-in 3"),
    on(V4U, "192.0.2.2", "allowas-in 5"),
    on(V4U, "192.0.2.2", "allowas-in origin"),
    on(V4U, "192.0.2.2", "allowas-in route-map AR1"),
    on(V4U, "192.0.2.2", "allowas-in route-map AR1 7"),
    on(V4U, "192.0.2.2", "allowas-in route-map AR2 origin"),
    on(V4U, "192.0.2.2", "allowas-in 10"),
    on(V4U, "192.0.2.2", "allowas-in 0"),
    on(V4U, "192.0.2.2", "allowas-in 11"),
    off(V4U, "192.0.2.2", "allowas-in route-map X 2"),
    off(V4U, "192.0.2.2", "allowas-in"),
    off(V4U, "192.0.2.2", "allowas-in route-map"),
    on(V4U, "PG", "allowas-in 4"),
    on(V4U, "192.0.2.3", "allowas-in origin"),
    on(V4U, "PG", "allowas-in route-map AR1"),
    off(V4U, "192.0.2.3", "allowas-in"),
    off(V4U, "PG", "allowas-in"),
    on(DEF, "192.0.2.4", "allowas-in 2"),
    off(DEF, "192.0.2.4", "allowas-in"),
]

TABLES = {
    "default_originate": DEFAULT_ORIGINATE,
    "weight": WEIGHT,
    "soo": SOO,
    "allowas_in": ALLOWAS_IN,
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
