# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What the flag commands of a neighbor in an address family answer and
change (lane ff, part ff1: the commands of the helper
peer_af_flag_modify_vty(), upa and accept-own), command by command: the
exact bytes and the result code of every answer, taken from bgpd's vty
socket, and the complete change of bgpd's running configuration
(lib/vty_recorder.py).

The tables are built like the ones of test_bgp_core_api_af.py, on
af_tables.py: each is a list of steps (context, command), what is due is
the recorded table of the same name under vty_rows_flags/, taken from the
code before the commands were touched (pytest option --vty-record).
Every table starts from the configuration r1 starts with and passes
alone.

Each command is given in its first node (IPv4 unicast where it has it) on
the external neighbor 192.0.2.2 (set, again, removed, again, set), the
internal neighbor 192.0.2.4, the group PG and its member 192.0.2.3 (the
member's own setting against the group's), the neighbor on the interface
r1-eth0, an unknown address (192.0.2.9), the neighbor 192.0.2.6 of VRF
RED and 192.0.2.2 there, where it is unknown. Then set and removed in
every other node the command is installed in (on 192.0.2.5 in the
labeled-unicast nodes, where the core neighbors are not active), in each
node of RED that has it, and in the node of the instance where the command
is installed there too (a hidden alias, or `send-community extended rpki`
and `next-hop-self all`, installed there and in the address-family
nodes). The refusal that every table has: an unknown neighbor answers
"% Specify remote-as or peer-group commands first" with
CMD_WARNING_CONFIG_FAILED. The others are named at their table.

A table sees no call out of a command: r1 has no session, so no session
reset, no route refresh and no clear of an Adj-RIB-In. The probe of the
calls (tests/bgpd/test_bgp_af_cli_flags.c) counts those.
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

ROWS = os.path.join(CWD, "vty_rows_flags")

# The configuration tree of bgpd when r1 had started.
STARTED = {}

# The address-family nodes, as named in af_tables.FAMILIES.
CORE = [
    "ipv4_unicast",
    "ipv4_multicast",
    "ipv4_labeled_unicast",
    "ipv4_vpn",
    "ipv6_unicast",
    "ipv6_multicast",
    "ipv6_labeled_unicast",
    "ipv6_vpn",
]
EVPN = ["l2vpn_evpn"]
FLOWSPEC = ["ipv4_flowspec", "ipv6_flowspec"]
LABELED = ["ipv4_labeled_unicast", "ipv6_labeled_unicast"]
# The nodes that RED can enter, of those above.
IN_RED = [
    "ipv4_unicast",
    "ipv4_multicast",
    "ipv6_unicast",
    "ipv6_multicast",
    "l2vpn_evpn",
]


def node(family, instance=None):
    "The context of the node of family in the instance (the default one)."
    return (instance or DEF) + [FAMILIES[family]]


def on(neighbor, command, context):
    "The step that gives the command for the neighbor."
    return (context, "neighbor %s %s" % (neighbor, command))


def off(neighbor, command, context):
    "The step that gives the `no` form of the command for the neighbor."
    return (context, "no neighbor %s %s" % (neighbor, command))


def neighbors(command, family):
    """The command and its `no` form on every neighbor of the suite in the
    node of family, in the order the module's docstring names. RED's rows
    only where RED has the node."""
    here = node(family)
    steps = [
        on("192.0.2.2", command, here),
        on("192.0.2.2", command, here),
        off("192.0.2.2", command, here),
        off("192.0.2.2", command, here),
        on("192.0.2.2", command, here),
        on("192.0.2.4", command, here),
        off("192.0.2.4", command, here),
        on("PG", command, here),
        off("192.0.2.3", command, here),
        on("192.0.2.3", command, here),
        off("PG", command, here),
        on("192.0.2.3", command, here),
        off("192.0.2.3", command, here),
        on("r1-eth0", command, here),
        off("r1-eth0", command, here),
        on("192.0.2.9", command, here),
        off("192.0.2.9", command, here),
    ]
    if family in IN_RED:
        there = node(family, RED)
        steps += [
            on("192.0.2.6", command, there),
            off("192.0.2.6", command, there),
            on("192.0.2.2", command, there),
        ]
    return steps


def table(command, families, instance=False, neighbor="192.0.2.2"):
    """The rows of neighbors() in the first of families, then a set and a
    removal on neighbor (192.0.2.5 in labeled-unicast) in every other
    node, in each further node of RED on 192.0.2.6, and with instance in
    the node of the default instance."""
    steps = neighbors(command, families[0])
    for family in families[1:]:
        name = "192.0.2.5" if family in LABELED else neighbor
        steps += [on(name, command, node(family)), off(name, command, node(family))]
    for family in families[1:]:
        if family in IN_RED:
            there = node(family, RED)
            steps += [on("192.0.2.6", command, there), off("192.0.2.6", command, there)]
    if instance:
        steps += [on(neighbor, command, DEF), off(neighbor, command, DEF)]
    return steps


HERE = node("ipv4_unicast")

# Refused for a neighbor that is not internal, in both forms: "% Invalid
# command. Not an internal neighbor" with CMD_WARNING_CONFIG_FAILED, on
# 192.0.2.2, PG and its member, r1-eth0, 192.0.2.5 and 192.0.2.6.
# Accepted on 192.0.2.4, which the rows of every other node use.
ROUTE_REFLECTOR_CLIENT = table(
    "route-reflector-client", CORE + EVPN + FLOWSPEC, True, "192.0.2.4"
)
ROUTE_REFLECTOR_CLIENT += [
    on("192.0.2.4", "route-reflector-client", HERE),
    on("192.0.2.4", "route-reflector-client", HERE),
    off("192.0.2.4", "route-reflector-client", HERE),
    off("192.0.2.4", "route-reflector-client", HERE),
]

# Refused for an internal neighbor in both forms: "% remove-private-AS
# cannot be configured for IBGP peers" on 192.0.2.4. Kept: only the plain
# form is refused, its forms with all and replace-AS are flags of their
# own and are accepted there. Each form sets its own flag, the
# configuration prints only the most specific one that is set (all
# replace-AS, replace-AS, all, plain), and a removal clears its own flag
# only, so the next one shows again.
REMOVE_PRIVATE_AS_FORMS = [
    on("192.0.2.4", "remove-private-AS all", HERE),
    on("192.0.2.4", "remove-private-AS replace-AS", HERE),
    on("192.0.2.4", "remove-private-AS all replace-AS", HERE),
    off("192.0.2.4", "remove-private-AS all replace-AS", HERE),
    off("192.0.2.4", "remove-private-AS replace-AS", HERE),
    off("192.0.2.4", "remove-private-AS all", HERE),
    on("192.0.2.2", "remove-private-AS", HERE),
    on("192.0.2.2", "remove-private-AS all", HERE),
    on("192.0.2.2", "remove-private-AS replace-AS", HERE),
    on("192.0.2.2", "remove-private-AS all replace-AS", HERE),
    off("192.0.2.2", "remove-private-AS all replace-AS", HERE),
    off("192.0.2.2", "remove-private-AS", HERE),
    off("192.0.2.2", "remove-private-AS replace-AS", HERE),
    off("192.0.2.2", "remove-private-AS all", HERE),
    on("PG", "remove-private-AS all", HERE),
    on("192.0.2.3", "remove-private-AS", HERE),
    off("PG", "remove-private-AS all", HERE),
]

# The cached sort (peer->sort) that peer_af_flag_modify() writes before its
# refusals. The empty group NFF keeps the sort its remote AS gave it when
# the remote AS is removed (`no neighbor NFF remote-as` computes no sort),
# while the computed sort of an empty group without an AS is neither
# internal nor external (BGP_PEER_INTERNAL). Expected by reading, the
# rows record it:
# - cached external: route-reflector-client and its removal are refused
#   ("% Invalid command. Not an internal neighbor"), and the path-attribute
#   behind each is refused because the sort was written ("% Can discard
#   path-attribute LOCAL_PREF only for eBGP, ignoring.").
# - cached internal: remove-private-AS and as-override, set and removed,
#   are accepted, because the computed sort is not internal; a check of
#   the cached sort in front would refuse them. route-reflector-client is
#   refused, where the cached sort would accept it.
CACHED_SORT = [
    (DEF, "neighbor NFF peer-group"),
    (DEF, "neighbor NFF remote-as 65002"),
    (DEF, "no neighbor NFF remote-as 65002"),
    on("NFF", "route-reflector-client", HERE),
    (DEF, "neighbor NFF path-attribute discard 5"),
    (DEF, "neighbor NFF remote-as 65002"),
    (DEF, "no neighbor NFF remote-as 65002"),
    off("NFF", "route-reflector-client", HERE),
    (DEF, "neighbor NFF path-attribute discard 5"),
    (DEF, "neighbor NFF remote-as 65001"),
    (DEF, "no neighbor NFF remote-as 65001"),
    on("NFF", "remove-private-AS", HERE),
    (DEF, "neighbor NFF remote-as 65001"),
    (DEF, "no neighbor NFF remote-as 65001"),
    off("NFF", "remove-private-AS", HERE),
    (DEF, "neighbor NFF remote-as 65001"),
    (DEF, "no neighbor NFF remote-as 65001"),
    on("NFF", "as-override", HERE),
    (DEF, "neighbor NFF remote-as 65001"),
    (DEF, "no neighbor NFF remote-as 65001"),
    off("NFF", "as-override", HERE),
    (DEF, "neighbor NFF remote-as 65001"),
    (DEF, "no neighbor NFF remote-as 65001"),
    on("NFF", "route-reflector-client", HERE),
    (DEF, "neighbor NFF path-attribute discard 5"),
]

# Kept: in l2vpn evpn next-hop-self and its force form clear the
# next-hop-unchanged flag of the neighbor, and their removal sets it
# (peer_af_flag_modify()); for a neighbor without the flag the removal
# returns before that, for the group's conf it does not.
EVPN_NEXT_HOP = [
    on("192.0.2.2", "next-hop-self", node("l2vpn_evpn")),
    off("192.0.2.2", "next-hop-self", node("l2vpn_evpn")),
    off("192.0.2.4", "next-hop-self", node("l2vpn_evpn")),
    off("PG", "next-hop-self", node("l2vpn_evpn")),
    on("PG", "next-hop-self force", node("l2vpn_evpn")),
    off("PG", "next-hop-self force", node("l2vpn_evpn")),
]

# Kept: route-server-client sets the next-hop-unchanged flag with it and
# its removal clears it, also when `attribute-unchanged next-hop` had set
# it before.
ROUTE_SERVER_CLIENT_NEXT_HOP = [
    on("192.0.2.2", "attribute-unchanged next-hop", HERE),
    on("192.0.2.2", "route-server-client", HERE),
    off("192.0.2.2", "route-server-client", HERE),
    on("192.0.2.4", "route-server-client", HERE),
    on("192.0.2.4", "attribute-unchanged next-hop", HERE),
    off("192.0.2.4", "route-server-client", HERE),
]

# Kept: send-community is set by default (the configuration prints its
# removal); the rpki line is not printed while all three kinds are
# removed, though its flag stays.
SEND_COMMUNITY_RPKI = [
    on("192.0.2.2", "send-community extended rpki", HERE),
    off("192.0.2.2", "send-community", HERE),
    off("192.0.2.2", "send-community all", HERE),
    on("192.0.2.2", "send-community", HERE),
    off("192.0.2.2", "send-community extended rpki", HERE),
    on("192.0.2.2", "send-community extended rpki", DEF),
    off("192.0.2.2", "send-community all", HERE),
    on("192.0.2.2", "send-community all", HERE),
]

TABLES = {
    "next_hop_self": table("next-hop-self", CORE + EVPN, True),
    "next_hop_self_force": table("next-hop-self force", CORE + EVPN, True),
    # Kept: installed in the address-family nodes and in the node of the
    # instance, but its removal only in the node of the instance: the
    # removal in an address-family node is no command there.
    "next_hop_self_all": table("next-hop-self all", CORE, True),
    "evpn_next_hop": EVPN_NEXT_HOP,
    # Refused on 192.0.2.4 in both forms: "% as-override cannot be
    # configured for IBGP peers".
    "as_override": table("as-override", CORE, True),
    # Refused on 192.0.2.4 in both forms: "% remove-private-AS cannot be
    # configured for IBGP peers". The other forms are not refused.
    "remove_private_as": table("remove-private-AS", CORE, True),
    "remove_private_as_all": table("remove-private-AS all", CORE, True),
    "remove_private_as_replace_as": table("remove-private-AS replace-AS", CORE, True),
    "remove_private_as_all_replace_as": table(
        "remove-private-AS all replace-AS", CORE, True
    ),
    "remove_private_as_forms": REMOVE_PRIVATE_AS_FORMS,
    "send_community": table("send-community", CORE, True),
    "send_community_extended_rpki": table("send-community extended rpki", CORE, True),
    "send_community_rpki": SEND_COMMUNITY_RPKI,
    "soft_reconfiguration": table(
        "soft-reconfiguration inbound", CORE + EVPN + FLOWSPEC, True
    ),
    "route_reflector_client": ROUTE_REFLECTOR_CLIENT,
    "cached_sort": CACHED_SORT,
    "route_server_client": table("route-server-client", CORE + EVPN + FLOWSPEC, True),
    "route_server_client_next_hop": ROUTE_SERVER_CLIENT_NEXT_HOP,
    "nexthop_local_unchanged": table("nexthop-local unchanged", ["ipv6_unicast"]),
    "disable_addpath_rx": table("disable-addpath-rx", CORE + EVPN),
    "upa": table(
        "upa",
        [
            "ipv4_unicast",
            "ipv4_multicast",
            "ipv4_labeled_unicast",
            "ipv6_unicast",
            "ipv6_multicast",
            "ipv6_labeled_unicast",
        ],
        True,
    ),
    "accept_own": table("accept-own", ["ipv4_vpn", "ipv6_vpn"]),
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
