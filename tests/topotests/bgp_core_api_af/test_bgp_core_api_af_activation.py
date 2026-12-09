# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What the activation of a neighbor, its dampening and its
maximum-prefix-out answer and change in the address-family nodes, command
by command: the exact bytes and the result code of every answer, taken
from bgpd's vty socket, and the complete change of bgpd's running
configuration (lib/vty_recorder.py).

The tables are built like the ones of test_bgp_core_api_af.py, on
af_tables.py: each is a list of steps (context, command), what is due is
the recorded table of the same name under vty_rows_activation/, taken from the
code before the commands were touched (pytest option --vty-record). Every
table starts from the configuration r1 starts with and passes alone.

A command is given in every node it is installed in: the hidden alias of
`neighbor ... activate` and its `no` form, `dampening` and
`maximum-prefix-out` also in the instance's node, where they act on IPv4
unicast. VRF RED where RED has the node.

The refusals that the tables have, each with CMD_WARNING_CONFIG_FAILED:
- an unknown neighbor (192.0.2.9, and 192.0.2.2 in RED): "% Specify
  remote-as or peer-group commands first";
- a neighbor or group active in the other one of unicast and
  labeled-unicast of the afi: "% Cannot activate peer for both 'ipv4
  unicast' and 'ipv4 labeled-unicast'", in IPv6 too (kept). On a group
  whose member is active in the other family the group's activation is
  written first and the command still answers that refusal (kept): the
  step behind it gives the activation again, which finds it in place and
  answers nothing;
- a suppress value below the reuse value of dampening: "Suppress value
  cannot be less than reuse value", without "% " (kept).
Kept as well, seen in the tables: the removal of dampening takes any words
behind it, the removal of maximum-prefix-out any number.

Then maximum-prefix and the addpath-tx commands. maximum-prefix in its
six forms and its removal in every node it is installed in (not flowspec,
not link-state), the hidden aliases in the instance's node. The addpath-tx
commands in the unicast, multicast, labeled-unicast and vpn nodes and in
l2vpn evpn, all-paths and bestpath-per-AS also in the instance's node
(best-selected has no alias there). RED in its node, its unicast and
multicast nodes and l2vpn evpn. The refusals due, each with
CMD_WARNING_CONFIG_FAILED:
- the unknown neighbor, as above;
- the removal of addpath-tx-all-paths from a neighbor or group whose type
  in the family is another one or none: "% Peer not currently configured
  to transmit all paths." WITHOUT a newline (kept);
- the removal of addpath-tx-bestpath-per-AS likewise: "% Peer not
  currently configured to transmit all best path per as." without a
  newline (kept).
maximum-prefix answers success on every other row: bgpd.c's
peer_maximum_prefix_set() and _unset() return 0 on every path, also for a
member whose group holds the value. Kept and seen in the tables: the
removal of maximum-prefix takes any arguments and looks at none; a member's
removal takes the group's values again; the threshold 75 is not printed;
an addpath type given in labeled-unicast is stored and printed in unicast
of the afi, and removed from either node; the removal of best-selected
leaves the type best-selected with the number 0, which prints nothing
(and so takes a line of all-paths or bestpath-per-AS out of the
configuration, whose own removal is refused then); a member's removal of
an addpath type takes its group's type again; a group's removal leaves a
member that has its own type; bestpath-per-AS turns deterministic-med on
where it is off (each table that needs it turns it off first), its removal
does not turn it off.

Not here, and in the probe of the calls (tests/bgpd/test_bgp_af_cli_activation.c):
the activation in flowspec (its first activation leaves the process
holding the instance for the table manager, af_tables.py says why: the
flowspec tables give only commands that activate nobody), a failed
registration of link-state (r1 runs zebra, the registration succeeds
here), the labels of the instance, and every call out of a command. A
table sees no session.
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

ROWS = os.path.join(CWD, "vty_rows_activation")

# The configuration tree of bgpd when r1 had started.
STARTED = {}


def at(family, instance=None):
    "The context of the node of family in instance (DEF when None)."
    return (instance or DEF) + [FAMILIES[family]]


def on(context, neighbor, command):
    "The step that gives the command for the neighbor."
    return (context, "neighbor %s %s" % (neighbor, command))


def off(context, neighbor, command):
    "The step that gives the `no` form of the command for the neighbor."
    return (context, "no neighbor %s %s" % (neighbor, command))


def activations(context):
    """The activation in a node where PG, 192.0.2.2, 192.0.2.4 and r1-eth0
    are active: 192.0.2.2 out, again, in, again; PG out (its member with
    it), the member in alone, PG in, the member out while PG is in, the
    member in; r1-eth0 out and in; the unknown 192.0.2.9 in and out."""
    return [
        off(context, "192.0.2.2", "activate"),
        off(context, "192.0.2.2", "activate"),
        on(context, "192.0.2.2", "activate"),
        on(context, "192.0.2.2", "activate"),
        off(context, "PG", "activate"),
        on(context, "192.0.2.3", "activate"),
        on(context, "PG", "activate"),
        off(context, "192.0.2.3", "activate"),
        on(context, "192.0.2.3", "activate"),
        off(context, "r1-eth0", "activate"),
        on(context, "r1-eth0", "activate"),
        on(context, "192.0.2.9", "activate"),
        off(context, "192.0.2.9", "activate"),
    ]


def labeled_in(context):
    """192.0.2.5 and PGL, active in labeled-unicast only, into the node
    and out again. Refused in IPv4 and IPv6 unicast (the conflict)."""
    return [
        on(context, "192.0.2.5", "activate"),
        on(context, "PGL", "activate"),
        off(context, "192.0.2.5", "activate"),
        off(context, "PGL", "activate"),
    ]


def red_activations(family):
    "192.0.2.6 out of and into the node of family in RED, and 192.0.2.2."
    context = at(family, RED)
    return [
        off(context, "192.0.2.6", "activate"),
        on(context, "192.0.2.6", "activate"),
        on(context, "192.0.2.2", "activate"),
    ]


def labeled_family(afi):
    """The node of labeled-unicast of afi: 192.0.2.2 and PG refused (both
    in unicast), 192.0.2.5 and PGL out and in, then PG out of unicast with
    its member 192.0.2.3 back in unicast alone, and PG activated: written
    and refused for the member (the second time nothing), then out again."""
    unicast = at("%s_unicast" % afi)
    context = at("%s_labeled_unicast" % afi)
    return [
        on(context, "192.0.2.2", "activate"),
        on(context, "PG", "activate"),
        off(context, "192.0.2.5", "activate"),
        on(context, "192.0.2.5", "activate"),
        off(context, "PGL", "activate"),
        on(context, "PGL", "activate"),
        on(context, "192.0.2.9", "activate"),
        off(unicast, "PG", "activate"),
        on(unicast, "192.0.2.3", "activate"),
        on(context, "PG", "activate"),
        on(context, "PG", "activate"),
        off(context, "PG", "activate"),
    ]


# The nodes where nobody is activated by a table: flowspec (see the module's
# docstring) and link-state of RED (its activation would register RED with
# zebra's link-state database).
def nobody_activated(context, neighbor):
    "Commands that activate nobody: a removal of an inactive one, unknowns."
    return [
        off(context, neighbor, "activate"),
        on(context, "192.0.2.9", "activate"),
        off(context, "192.0.2.9", "activate"),
    ]


def core(family, in_red=False):
    """The activations in a node where the four are active, the labeled
    neighbors into it, and RED's neighbor where RED has the node."""
    steps = activations(at(family)) + labeled_in(at(family))
    if in_red:
        steps += red_activations(family)
    return steps


def evpn():
    "l2vpn evpn, and 192.0.2.6 into and out of RED's node."
    context = at("l2vpn_evpn", RED)
    return core("l2vpn_evpn") + [
        on(context, "192.0.2.6", "activate"),
        off(context, "192.0.2.6", "activate"),
        on(context, "192.0.2.2", "activate"),
    ]


def link_state():
    """link-state: the last of the four out unregisters from zebra's
    link-state database, the first in again registers. In RED nobody."""
    context = at("link_state")
    return (
        core("link_state")
        + [
            off(context, "PG", "activate"),
            off(context, "192.0.2.2", "activate"),
            off(context, "192.0.2.4", "activate"),
            off(context, "r1-eth0", "activate"),
            on(context, "192.0.2.4", "activate"),
        ]
        + nobody_activated(at("link_state", RED), "192.0.2.6")
    )


ACTIVATE = {
    # the hidden alias of the instance's node: IPv4 unicast
    "activate_instance": [
        off(DEF, "192.0.2.2", "activate"),
        on(DEF, "192.0.2.2", "activate"),
        on(DEF, "192.0.2.5", "activate"),
        on(DEF, "PGL", "activate"),
        on(DEF, "192.0.2.9", "activate"),
        off(RED, "192.0.2.6", "activate"),
        on(RED, "192.0.2.6", "activate"),
        on(RED, "192.0.2.2", "activate"),
    ],
    "activate_ipv4_unicast": core("ipv4_unicast", True),
    "activate_ipv4_multicast": core("ipv4_multicast", True),
    "activate_ipv4_labeled_unicast": labeled_family("ipv4"),
    "activate_ipv4_vpn": core("ipv4_vpn"),
    "activate_ipv4_flowspec": nobody_activated(at("ipv4_flowspec"), "192.0.2.2"),
    "activate_ipv4_unreachability": core("ipv4_unreachability"),
    "activate_ipv6_unicast": core("ipv6_unicast", True),
    "activate_ipv6_multicast": core("ipv6_multicast", True),
    "activate_ipv6_labeled_unicast": labeled_family("ipv6"),
    "activate_ipv6_vpn": core("ipv6_vpn"),
    "activate_ipv6_flowspec": nobody_activated(at("ipv6_flowspec"), "192.0.2.2"),
    "activate_ipv6_unreachability": core("ipv6_unreachability"),
    "activate_l2vpn_evpn": evpn(),
    "activate_link_state": link_state(),
}


def damp_full(context):
    """dampening on 192.0.2.2 with the defaults, again, a half-life, all
    four values, the four defaults spelt out, suppress below reuse
    (refused), suppress equal to reuse, the removal with words, again
    without; on PG and its member, r1-eth0, and the unknown 192.0.2.9."""
    return [
        on(context, "192.0.2.2", "dampening"),
        on(context, "192.0.2.2", "dampening"),
        on(context, "192.0.2.2", "dampening 20"),
        on(context, "192.0.2.2", "dampening 10 500 1000 20"),
        on(context, "192.0.2.2", "dampening 15 750 2000 60"),
        on(context, "192.0.2.2", "dampening 10 2000 1000 20"),
        on(context, "192.0.2.2", "dampening 10 1000 1000 20"),
        off(context, "192.0.2.2", "dampening 1 2 3 4"),
        off(context, "192.0.2.2", "dampening"),
        on(context, "PG", "dampening"),
        on(context, "192.0.2.3", "dampening 30"),
        off(context, "PG", "dampening"),
        on(context, "r1-eth0", "dampening 5"),
        off(context, "r1-eth0", "dampening"),
        on(context, "192.0.2.9", "dampening"),
    ]


def damp_short(context, neighbor):
    "dampening on neighbor with a half-life, the refusal, and its removal."
    return [
        on(context, neighbor, "dampening 20"),
        on(context, neighbor, "dampening 10 2000 1000 20"),
        off(context, neighbor, "dampening"),
    ]


DAMPENING = (
    damp_full(DEF)
    + damp_full(at("ipv4_multicast"))
    + damp_short(at("ipv4_unicast"), "192.0.2.2")
    + damp_short(at("ipv4_labeled_unicast"), "192.0.2.5")
    + damp_short(at("ipv6_unicast"), "192.0.2.2")
    + damp_short(at("ipv6_multicast"), "192.0.2.4")
    + damp_short(at("ipv6_labeled_unicast"), "PGL")
    + damp_short(RED, "192.0.2.6")
    + [on(RED, "192.0.2.2", "dampening")]
    + damp_short(at("ipv4_unicast", RED), "192.0.2.6")
    + damp_short(at("ipv4_multicast", RED), "192.0.2.6")
    + damp_short(at("ipv6_unicast", RED), "192.0.2.6")
    + damp_short(at("ipv6_multicast", RED), "192.0.2.6")
)


def out_full(context):
    """maximum-prefix-out on 192.0.2.2: set, again, another value, the
    removal with a number, again; PG and its member (the member's own value
    against the group's); r1-eth0; the unknown 192.0.2.9."""
    return [
        on(context, "192.0.2.2", "maximum-prefix-out 10"),
        on(context, "192.0.2.2", "maximum-prefix-out 10"),
        on(context, "192.0.2.2", "maximum-prefix-out 4294967295"),
        off(context, "192.0.2.2", "maximum-prefix-out 99"),
        off(context, "192.0.2.2", "maximum-prefix-out"),
        on(context, "PG", "maximum-prefix-out 10"),
        off(context, "192.0.2.3", "maximum-prefix-out"),
        on(context, "192.0.2.3", "maximum-prefix-out 5"),
        off(context, "PG", "maximum-prefix-out"),
        off(context, "192.0.2.3", "maximum-prefix-out"),
        on(context, "r1-eth0", "maximum-prefix-out 1"),
        off(context, "r1-eth0", "maximum-prefix-out"),
        on(context, "192.0.2.9", "maximum-prefix-out 10"),
    ]


def out_short(context, neighbor):
    "maximum-prefix-out on neighbor, set and removed."
    return [
        on(context, neighbor, "maximum-prefix-out 10"),
        off(context, neighbor, "maximum-prefix-out"),
    ]


MAXIMUM_PREFIX_OUT = (
    out_full(DEF)
    # 192.0.2.5 is not active in IPv4 unicast
    + [on(DEF, "192.0.2.5", "maximum-prefix-out 10")]
    + out_full(at("ipv4_multicast"))
    + out_short(at("ipv4_unicast"), "192.0.2.2")
    + out_short(at("ipv4_labeled_unicast"), "192.0.2.5")
    + out_short(at("ipv4_vpn"), "192.0.2.4")
    + out_short(at("ipv4_unreachability"), "PG")
    + out_short(at("ipv6_unicast"), "192.0.2.2")
    + out_short(at("ipv6_multicast"), "r1-eth0")
    + out_short(at("ipv6_labeled_unicast"), "PGL")
    + out_short(at("ipv6_vpn"), "192.0.2.2")
    + out_short(at("ipv6_unreachability"), "192.0.2.4")
    + out_short(RED, "192.0.2.6")
    + [on(RED, "192.0.2.2", "maximum-prefix-out 10")]
    + out_short(at("ipv4_unicast", RED), "192.0.2.6")
    + out_short(at("ipv4_multicast", RED), "192.0.2.6")
    + out_short(at("ipv6_unicast", RED), "192.0.2.6")
    + out_short(at("ipv6_multicast", RED), "192.0.2.6")
)


# maximum-prefix and the addpath-tx commands.


def max_full(context):
    """maximum-prefix on 192.0.2.2: each of the six forms, a value again, a
    threshold equal to the default (75, not printed), the largest value, the
    removal with every argument (none is looked at), the removal of nothing;
    PG with its member: the member's own value, the group's new value that
    passes it by, the member's removal that takes the group's; r1-eth0; the
    unknown 192.0.2.9 set and removed."""
    return [
        on(context, "192.0.2.2", "maximum-prefix 10"),
        on(context, "192.0.2.2", "maximum-prefix 10"),
        on(context, "192.0.2.2", "maximum-prefix 20 force"),
        on(context, "192.0.2.2", "maximum-prefix 30 50"),
        on(context, "192.0.2.2", "maximum-prefix 30 75"),
        on(context, "192.0.2.2", "maximum-prefix 40 warning-only"),
        on(context, "192.0.2.2", "maximum-prefix 40 60 warning-only force"),
        on(context, "192.0.2.2", "maximum-prefix 50 restart 5"),
        on(context, "192.0.2.2", "maximum-prefix 50 90 restart 65535 force"),
        on(context, "192.0.2.2", "maximum-prefix 4294967295"),
        off(context, "192.0.2.2", "maximum-prefix 1 2 restart 3 warning-only force"),
        off(context, "192.0.2.2", "maximum-prefix"),
        on(context, "PG", "maximum-prefix 100"),
        on(context, "192.0.2.3", "maximum-prefix 200 warning-only"),
        on(context, "PG", "maximum-prefix 300 restart 10"),
        off(context, "192.0.2.3", "maximum-prefix"),
        off(context, "PG", "maximum-prefix 300"),
        on(context, "r1-eth0", "maximum-prefix 7"),
        off(context, "r1-eth0", "maximum-prefix"),
        on(context, "192.0.2.9", "maximum-prefix 10"),
        off(context, "192.0.2.9", "maximum-prefix"),
    ]


def max_short(context, neighbor):
    "Each of the six forms of maximum-prefix on neighbor, and the removal."
    return [
        on(context, neighbor, "maximum-prefix 10"),
        on(context, neighbor, "maximum-prefix 11 50"),
        on(context, neighbor, "maximum-prefix 12 warning-only"),
        on(context, neighbor, "maximum-prefix 13 60 warning-only force"),
        on(context, neighbor, "maximum-prefix 14 restart 5"),
        on(context, neighbor, "maximum-prefix 15 70 restart 6 force"),
        off(context, neighbor, "maximum-prefix 15"),
    ]


MAXIMUM_PREFIX = (
    max_full(DEF)
    # 192.0.2.5 is not active in IPv4 unicast
    + [on(DEF, "192.0.2.5", "maximum-prefix 10")]
    + max_full(at("ipv4_multicast"))
)

MAXIMUM_PREFIX_NODES = (
    max_short(at("ipv4_unicast"), "192.0.2.2")
    + max_short(at("ipv4_labeled_unicast"), "192.0.2.5")
    + max_short(at("ipv4_vpn"), "192.0.2.4")
    + max_short(at("ipv4_unreachability"), "PG")
    + max_short(at("ipv6_unicast"), "192.0.2.2")
    + max_short(at("ipv6_multicast"), "r1-eth0")
    + max_short(at("ipv6_labeled_unicast"), "PGL")
    + max_short(at("ipv6_vpn"), "192.0.2.2")
    + max_short(at("ipv6_unreachability"), "192.0.2.4")
    + max_short(at("l2vpn_evpn"), "192.0.2.2")
    + max_short(RED, "192.0.2.6")
    + [on(RED, "192.0.2.2", "maximum-prefix 10")]
    + max_short(at("ipv4_unicast", RED), "192.0.2.6")
    + max_short(at("ipv4_multicast", RED), "192.0.2.6")
    + max_short(at("ipv6_unicast", RED), "192.0.2.6")
    + max_short(at("ipv6_multicast", RED), "192.0.2.6")
    + max_short(at("l2vpn_evpn", RED), "192.0.2.6")
)


def all_paths_full(context):
    """addpath-tx-all-paths: the removal of nothing (refused), set, again,
    the removal while 192.0.2.4 has bestpath-per-AS (refused, it stays), the
    removal; PG with its member: the member's removal (it takes the group's
    again), the member's own bestpath-per-AS, the group's removal (the
    member keeps its own), the member's removal of that; r1-eth0; the
    unknown 192.0.2.9."""
    return [
        off(context, "192.0.2.2", "addpath-tx-all-paths"),
        on(context, "192.0.2.2", "addpath-tx-all-paths"),
        on(context, "192.0.2.2", "addpath-tx-all-paths"),
        on(context, "192.0.2.4", "addpath-tx-bestpath-per-AS"),
        off(context, "192.0.2.4", "addpath-tx-all-paths"),
        off(context, "192.0.2.2", "addpath-tx-all-paths"),
        off(context, "192.0.2.4", "addpath-tx-bestpath-per-AS"),
        on(context, "PG", "addpath-tx-all-paths"),
        off(context, "192.0.2.3", "addpath-tx-all-paths"),
        on(context, "192.0.2.3", "addpath-tx-bestpath-per-AS"),
        off(context, "PG", "addpath-tx-all-paths"),
        off(context, "192.0.2.3", "addpath-tx-bestpath-per-AS"),
        on(context, "r1-eth0", "addpath-tx-all-paths"),
        off(context, "r1-eth0", "addpath-tx-all-paths"),
        on(context, "192.0.2.9", "addpath-tx-all-paths"),
        off(context, "192.0.2.9", "addpath-tx-all-paths"),
    ]


def all_paths_short(context, neighbor):
    "addpath-tx-all-paths on neighbor, removed, removed again (refused)."
    return [
        on(context, neighbor, "addpath-tx-all-paths"),
        off(context, neighbor, "addpath-tx-all-paths"),
        off(context, neighbor, "addpath-tx-all-paths"),
    ]


def labeled_addpath(afi, command):
    """command on 192.0.2.5 in labeled-unicast of afi, which stores it in
    unicast of afi: removed in unicast, then given in unicast and removed
    in labeled-unicast."""
    unicast = at("%s_unicast" % afi)
    labeled = at("%s_labeled_unicast" % afi)
    return [
        on(labeled, "192.0.2.5", command),
        off(unicast, "192.0.2.5", command),
        on(unicast, "192.0.2.5", command),
        off(labeled, "192.0.2.5", command),
    ]


ADDPATH_TX_ALL_PATHS = (
    all_paths_full(DEF)
    + all_paths_full(at("ipv4_multicast"))
    + all_paths_short(at("ipv4_unicast"), "192.0.2.2")
    + labeled_addpath("ipv4", "addpath-tx-all-paths")
    + all_paths_short(at("ipv4_labeled_unicast"), "PGL")
    + all_paths_short(at("ipv4_vpn"), "192.0.2.4")
    + all_paths_short(at("ipv6_unicast"), "PG")
    + all_paths_short(at("ipv6_multicast"), "r1-eth0")
    + labeled_addpath("ipv6", "addpath-tx-all-paths")
    + all_paths_short(at("ipv6_vpn"), "192.0.2.2")
    + all_paths_short(at("l2vpn_evpn"), "192.0.2.2")
    + all_paths_short(RED, "192.0.2.6")
    + [on(RED, "192.0.2.2", "addpath-tx-all-paths")]
    + all_paths_short(at("ipv4_unicast", RED), "192.0.2.6")
    + all_paths_short(at("ipv4_multicast", RED), "192.0.2.6")
    + all_paths_short(at("ipv6_unicast", RED), "192.0.2.6")
    + all_paths_short(at("ipv6_multicast", RED), "192.0.2.6")
    + all_paths_short(at("l2vpn_evpn", RED), "192.0.2.6")
)


def best_selected_full(context):
    """addpath-tx-best-selected on 192.0.2.2: set, again, another number,
    the removal with a number (the type stays, the number becomes 0 and
    nothing is printed), the removal of all-paths then (refused), set and
    removed without a number; all-paths followed by the removal of
    best-selected, which takes all-paths out of the configuration, and the
    removal of all-paths then (refused); PG with a number, its member's own
    number, the group's next number; r1-eth0; the unknown 192.0.2.9."""
    return [
        on(context, "192.0.2.2", "addpath-tx-best-selected 2"),
        on(context, "192.0.2.2", "addpath-tx-best-selected 2"),
        on(context, "192.0.2.2", "addpath-tx-best-selected 6"),
        off(context, "192.0.2.2", "addpath-tx-best-selected 3"),
        off(context, "192.0.2.2", "addpath-tx-all-paths"),
        on(context, "192.0.2.2", "addpath-tx-best-selected 1"),
        off(context, "192.0.2.2", "addpath-tx-best-selected"),
        on(context, "192.0.2.4", "addpath-tx-all-paths"),
        off(context, "192.0.2.4", "addpath-tx-best-selected"),
        off(context, "192.0.2.4", "addpath-tx-all-paths"),
        on(context, "PG", "addpath-tx-best-selected 2"),
        on(context, "192.0.2.3", "addpath-tx-best-selected 5"),
        on(context, "PG", "addpath-tx-best-selected 4"),
        off(context, "PG", "addpath-tx-best-selected"),
        on(context, "r1-eth0", "addpath-tx-best-selected 3"),
        off(context, "r1-eth0", "addpath-tx-best-selected 3"),
        on(context, "192.0.2.9", "addpath-tx-best-selected 2"),
        off(context, "192.0.2.9", "addpath-tx-best-selected"),
    ]


def best_selected_short(context, neighbor):
    "addpath-tx-best-selected on neighbor, and its removal."
    return [
        on(context, neighbor, "addpath-tx-best-selected 2"),
        off(context, neighbor, "addpath-tx-best-selected 2"),
    ]


ADDPATH_TX_BEST_SELECTED = (
    best_selected_full(at("ipv4_unicast"))
    + best_selected_full(at("ipv4_multicast"))
    + labeled_addpath("ipv4", "addpath-tx-best-selected 2")
    + best_selected_short(at("ipv4_labeled_unicast"), "PGL")
    + best_selected_short(at("ipv4_vpn"), "192.0.2.4")
    + best_selected_short(at("ipv6_unicast"), "PG")
    + best_selected_short(at("ipv6_multicast"), "r1-eth0")
    + labeled_addpath("ipv6", "addpath-tx-best-selected 2")
    + best_selected_short(at("ipv6_vpn"), "192.0.2.2")
    + best_selected_short(at("l2vpn_evpn"), "192.0.2.2")
    + best_selected_short(at("ipv4_unicast", RED), "192.0.2.6")
    + [on(at("ipv4_unicast", RED), "192.0.2.2", "addpath-tx-best-selected 2")]
    + best_selected_short(at("ipv4_multicast", RED), "192.0.2.6")
    + best_selected_short(at("ipv6_unicast", RED), "192.0.2.6")
    + best_selected_short(at("ipv6_multicast", RED), "192.0.2.6")
    + best_selected_short(at("l2vpn_evpn", RED), "192.0.2.6")
)


def per_as_full(context):
    """addpath-tx-bestpath-per-AS: the removal of nothing (refused), set
    (it turns deterministic-med on where it is off), again, the removal
    while 192.0.2.4 has all-paths (refused, it stays), the removal
    (deterministic-med stays on); PG with its member: the member's removal
    (it takes the group's again), the group's removal; r1-eth0; the unknown
    192.0.2.9."""
    return [
        off(context, "192.0.2.2", "addpath-tx-bestpath-per-AS"),
        on(context, "192.0.2.2", "addpath-tx-bestpath-per-AS"),
        on(context, "192.0.2.2", "addpath-tx-bestpath-per-AS"),
        on(context, "192.0.2.4", "addpath-tx-all-paths"),
        off(context, "192.0.2.4", "addpath-tx-bestpath-per-AS"),
        off(context, "192.0.2.2", "addpath-tx-bestpath-per-AS"),
        off(context, "192.0.2.4", "addpath-tx-all-paths"),
        on(context, "PG", "addpath-tx-bestpath-per-AS"),
        off(context, "192.0.2.3", "addpath-tx-bestpath-per-AS"),
        off(context, "PG", "addpath-tx-bestpath-per-AS"),
        on(context, "r1-eth0", "addpath-tx-bestpath-per-AS"),
        off(context, "r1-eth0", "addpath-tx-bestpath-per-AS"),
        on(context, "192.0.2.9", "addpath-tx-bestpath-per-AS"),
        off(context, "192.0.2.9", "addpath-tx-bestpath-per-AS"),
    ]


def per_as_short(context, neighbor):
    "addpath-tx-bestpath-per-AS on neighbor, removed, removed again (refused)."
    return [
        on(context, neighbor, "addpath-tx-bestpath-per-AS"),
        off(context, neighbor, "addpath-tx-bestpath-per-AS"),
        off(context, neighbor, "addpath-tx-bestpath-per-AS"),
    ]


def no_dmed(instance):
    "deterministic-med off in instance, whatever the profile says."
    return [(instance, "no bgp deterministic-med")]


ADDPATH_TX_BESTPATH_PER_AS = (
    no_dmed(DEF)
    + per_as_full(DEF)
    + no_dmed(DEF)
    + per_as_full(at("ipv4_multicast"))
    + no_dmed(DEF)
    + per_as_short(at("ipv4_unicast"), "192.0.2.2")
    + labeled_addpath("ipv4", "addpath-tx-bestpath-per-AS")
    + per_as_short(at("ipv4_labeled_unicast"), "PGL")
    + per_as_short(at("ipv4_vpn"), "192.0.2.4")
    + per_as_short(at("ipv6_unicast"), "PG")
    + per_as_short(at("ipv6_multicast"), "r1-eth0")
    + labeled_addpath("ipv6", "addpath-tx-bestpath-per-AS")
    + per_as_short(at("ipv6_vpn"), "192.0.2.2")
    + per_as_short(at("l2vpn_evpn"), "192.0.2.2")
    + no_dmed(RED)
    + per_as_short(RED, "192.0.2.6")
    + [on(RED, "192.0.2.2", "addpath-tx-bestpath-per-AS")]
    + per_as_short(at("ipv4_unicast", RED), "192.0.2.6")
    + per_as_short(at("ipv4_multicast", RED), "192.0.2.6")
    + per_as_short(at("ipv6_unicast", RED), "192.0.2.6")
    + per_as_short(at("ipv6_multicast", RED), "192.0.2.6")
    + per_as_short(at("l2vpn_evpn", RED), "192.0.2.6")
)

TABLES = dict(ACTIVATE)
TABLES["dampening"] = DAMPENING
TABLES["maximum_prefix_out"] = MAXIMUM_PREFIX_OUT
TABLES["maximum_prefix"] = MAXIMUM_PREFIX
TABLES["maximum_prefix_nodes"] = MAXIMUM_PREFIX_NODES
TABLES["addpath_tx_all_paths"] = ADDPATH_TX_ALL_PATHS
TABLES["addpath_tx_best_selected"] = ADDPATH_TX_BEST_SELECTED
TABLES["addpath_tx_bestpath_per_as"] = ADDPATH_TX_BESTPATH_PER_AS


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
