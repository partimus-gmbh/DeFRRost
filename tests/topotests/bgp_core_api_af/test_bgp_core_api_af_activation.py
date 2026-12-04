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

pytestmark = [pytest.mark.bgpd]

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

TABLES = dict(ACTIVATE)
TABLES["dampening"] = DAMPENING
TABLES["maximum_prefix_out"] = MAXIMUM_PREFIX_OUT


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
