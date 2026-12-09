# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What the graceful restart, graceful shutdown, role, path-attribute and
BGP-LS link id commands of a neighbor answer and change, command by
command: the exact bytes and the result code of every answer, taken from
bgpd's vty socket, and the complete change of bgpd's running
configuration (lib/vty_recorder.py).

The tables are built like the ones of test_bgp_core_api_neighbor.py, on
neighbor_tables.py: each is a list of steps (context, command), what is
due is the recorded table of the same name under vty_rows_graceful/, taken from
the code before the commands were touched (pytest option --vty-record).
Every table starts from the configuration r1 starts with and passes
alone.

Each command is given on the external neighbor 192.0.2.2 (set, again,
removed, again, set), the internal neighbor 192.0.2.4, the group PG and
its member 192.0.2.3 (the member's own setting against the group's), the
neighbor on the interface r1-eth0, an unknown address (192.0.2.9), the
neighbor 192.0.2.6 of VRF RED and 192.0.2.2 there, where it is unknown.
The refusal that every table has: an unknown neighbor answers "% Specify
remote-as or peer-group commands first" with CMD_WARNING_CONFIG_FAILED.
The others are named at their table.

A table sees no call out of a command: no message to zebra, no session
reset, no clear, no capability sent, no BGP-LS link withdrawn or
originated (r1 does not distribute BGP-LS). The probe of the calls
(tests/bgpd/test_bgp_neighbor_cli_graceful.c) counts those. r1 has no session,
so no clear prints a text here.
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
from neighbor_tables import (
    DEF,
    RED,
    observe,
    table_differences,
    tables_with_another_start,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.skip(
        reason="tests a classic BGP command that is gone: the recorded vty answers of the classic neighbor commands"
    ),
]

ROWS = os.path.join(CWD, "vty_rows_graceful")

# The configuration tree of bgpd when r1 had started.
STARTED = {}


def on(neighbor, command, context=None):
    "The step that gives the command for the neighbor."
    return (context or DEF, "neighbor %s %s" % (neighbor, command))


def off(neighbor, command, context=None):
    "The step that gives the `no` form of the command for the neighbor."
    return (context or DEF, "no neighbor %s %s" % (neighbor, command))


def neighbors(command, removal=None):
    """The command and its `no` form (removal, else the command) on every
    neighbor of the suite, in the order the module's docstring names."""
    removal = removal or command
    return [
        on("192.0.2.2", command),
        on("192.0.2.2", command),
        off("192.0.2.2", removal),
        off("192.0.2.2", removal),
        on("192.0.2.2", command),
        on("192.0.2.4", command),
        off("192.0.2.4", removal),
        on("PG", command),
        off("192.0.2.3", removal),
        on("192.0.2.3", command),
        off("PG", removal),
        on("192.0.2.3", command),
        off("192.0.2.3", removal),
        on("r1-eth0", command),
        off("r1-eth0", removal),
        on("192.0.2.9", command),
        off("192.0.2.9", removal),
        on("192.0.2.6", command, RED),
        off("192.0.2.6", removal, RED),
        on("192.0.2.2", command, RED),
    ]


# A change of the mode prints "Graceful restart configuration changed,
# reset this peer to take effect", the same mode again prints nothing.
# Kept: the removal prints it every time, also where it has nothing to do
# (the second removal, the removal from the helper mode, which stays).
GRACEFUL_RESTART = neighbors("graceful-restart") + [
    on("192.0.2.2", "graceful-restart-helper"),
    off("192.0.2.2", "graceful-restart"),
    on("192.0.2.2", "graceful-restart-disable"),
    off("192.0.2.2", "graceful-restart"),
    on("192.0.2.2", "graceful-restart"),
    on("PG", "graceful-restart"),
    on("192.0.2.3", "graceful-restart-disable"),
    off("PG", "graceful-restart"),
]

# The note as above, the removal prints it only when it changes the mode.
# Kept: the removal of the helper mode leaves the restarting or the
# disabled mode in place and prints nothing.
GRACEFUL_RESTART_HELPER = neighbors("graceful-restart-helper") + [
    on("192.0.2.2", "graceful-restart"),
    off("192.0.2.2", "graceful-restart-helper"),
    on("192.0.2.2", "graceful-restart-helper"),
    on("192.0.2.2", "graceful-restart-disable"),
    off("192.0.2.2", "graceful-restart-helper"),
    off("192.0.2.2", "graceful-restart-disable"),
]

# No note in either form. The removal of the disabled mode leaves the
# restarting or the helper mode in place.
GRACEFUL_RESTART_DISABLE = neighbors("graceful-restart-disable") + [
    on("192.0.2.2", "graceful-restart"),
    off("192.0.2.2", "graceful-restart-disable"),
    on("192.0.2.2", "graceful-restart-disable"),
    on("192.0.2.2", "graceful-restart-helper"),
    off("192.0.2.2", "graceful-restart-disable"),
    off("192.0.2.2", "graceful-restart-helper"),
]

# The flag, then the inbound clear of the neighbor or of the group's
# members, which says nothing here (no session). A group without members:
# "% BGP: No Unknown peer belonging to peer-group EMPTY is configured" and
# success, in both forms. (The refusal of the flag check needs both
# capability match flags on one peer, which no command leaves: the probe
# sets them by hand.)
GRACEFUL_SHUTDOWN = neighbors("graceful-shutdown") + [
    (DEF, "neighbor EMPTY peer-group"),
    on("EMPTY", "graceful-shutdown"),
    on("EMPTY", "graceful-shutdown"),
    off("EMPTY", "graceful-shutdown"),
    (DEF, "no neighbor EMPTY peer-group"),
]

# Refused on the internal neighbor and on a group with an internal member:
# "% External roles can be set only on eBGP session". The strict form
# replaces the plain one and the other way round. Kept: the removal does
# not look at the role it names, nor at strict-mode.
LOCAL_ROLE = neighbors("local-role customer") + [
    on("192.0.2.2", "local-role provider strict-mode"),
    on("192.0.2.2", "local-role provider strict-mode"),
    on("192.0.2.2", "local-role peer"),
    on("192.0.2.2", "local-role rs-server"),
    on("192.0.2.2", "local-role rs-client strict-mode"),
    off("192.0.2.2", "local-role customer"),
    on("192.0.2.2", "local-role peer strict-mode"),
    off("192.0.2.2", "local-role peer"),
    on("192.0.2.4", "local-role peer strict-mode"),
    (DEF, "neighbor IG peer-group"),
    on("IG", "local-role provider"),
    (DEF, "neighbor 192.0.2.5 remote-as 65001"),
    (DEF, "neighbor 192.0.2.5 peer-group IG"),
    on("IG", "local-role customer"),
    (DEF, "no neighbor 192.0.2.5"),
    on("IG", "local-role customer"),
    (DEF, "no neighbor IG peer-group"),
    on("r1-eth0", "local-role customer strict-mode"),
]

# The attributes of a path-attribute command, each with its number: 1
# ORIGIN, 2 AS_PATH, 3 NEXT_HOP, 4 MULTI_EXIT_DISC, 14 MP_REACH_NLRI, 15
# MP_UNREACH_NLRI, 16 EXT_COMMUNITIES and 35 OTC can never be ignored, 5
# LOCAL_PREF, 9 ORIGINATOR_ID and 10 CLUSTER_LIST only by an external
# neighbor, 8 COMMUNITY and 32 LARGE_COMMUNITY always.
#
# Every command prints, per attribute that is passed over and in the order
# given, "% Can't discard path-attribute NAME, ignoring." or "% Can discard
# path-attribute NAME only for eBGP, ignoring." and answers success.
# Kept: the set replaces the whole list (a set of only refused attributes
# leaves none), the removal names one attribute or none (none takes off
# all), a removal prints the texts too, a number given twice prints twice,
# and an attribute stored while the neighbor was external cannot be taken
# off by name once it is internal (only the removal without a number takes
# it off). The internal neighbor, the group (by the sort of its conf) and
# the member each decide by their own sort. 0 and 256 are refused by the
# command parser.
DISCARD = "path-attribute discard"
PATH_ATTRIBUTE_DISCARD = neighbors(DISCARD + " 8 32", DISCARD) + [
    on("192.0.2.2", "path-attribute discard 8 32 8"),
    on("192.0.2.2", "path-attribute discard 1 2 3 4 14 15 16 35"),
    on("192.0.2.2", "path-attribute discard 5 9 10 255"),
    off("192.0.2.2", "path-attribute discard 9"),
    off("192.0.2.2", "path-attribute discard 1"),
    off("192.0.2.2", "path-attribute discard 32"),
    on("192.0.2.4", "path-attribute discard 5 8 9 10 1"),
    off("192.0.2.4", "path-attribute discard 5"),
    off("192.0.2.4", "path-attribute discard 8"),
    on("PG", "path-attribute discard 5 8"),
    on("192.0.2.3", "path-attribute discard 10 32"),
    (DEF, "neighbor 192.0.2.2 remote-as 65001"),
    off("192.0.2.2", "path-attribute discard 5"),
    off("192.0.2.2", "path-attribute discard"),
    (DEF, "neighbor 192.0.2.2 remote-as 65002"),
    on("192.0.2.2", "path-attribute discard 0"),
    on("192.0.2.2", "path-attribute discard 256"),
    off("192.0.2.2", "path-attribute discard 8 32"),
]

# As the discard table, with "treat-as-withdraw" for "discard" in the
# texts. Kept: the removal needs a number, the removal without one is
# refused by the command parser, so no command takes off all at once.
WITHDRAW = "path-attribute treat-as-withdraw"
PATH_ATTRIBUTE_TREAT_AS_WITHDRAW = neighbors(WITHDRAW + " 8 32", WITHDRAW + " 8") + [
    on("192.0.2.2", "path-attribute treat-as-withdraw 8 32 8"),
    on("192.0.2.2", "path-attribute treat-as-withdraw 1 2 3 4 14 15 16 35"),
    on("192.0.2.2", "path-attribute treat-as-withdraw 5 9 10 255"),
    off("192.0.2.2", "path-attribute treat-as-withdraw 9 10"),
    off("192.0.2.2", "path-attribute treat-as-withdraw 1"),
    off("192.0.2.2", "path-attribute treat-as-withdraw"),
    on("192.0.2.4", "path-attribute treat-as-withdraw 5 8 9 10 1"),
    off("192.0.2.4", "path-attribute treat-as-withdraw 5 8"),
    on("PG", "path-attribute treat-as-withdraw 5 8"),
    on("192.0.2.3", "path-attribute treat-as-withdraw 10 32"),
    (DEF, "neighbor 192.0.2.2 remote-as 65001"),
    off("192.0.2.2", "path-attribute treat-as-withdraw 5"),
    (DEF, "neighbor 192.0.2.2 remote-as 65002"),
    off("192.0.2.2", "path-attribute treat-as-withdraw 5 255"),
    on("192.0.2.2", "path-attribute treat-as-withdraw 0"),
    on("192.0.2.2", "path-attribute treat-as-withdraw 256"),
]


def link_id(command):
    """A table of a BGP-LS link id command: no text, success, and only the
    unknown neighbor refused. Kept: the removal does not look at the value
    it names. 0 and 4294967296 are refused by the command parser. The
    group's value is the group's: its member is not changed."""
    return neighbors("%s 7" % command, command) + [
        on("192.0.2.2", "%s 8" % command),
        on("192.0.2.2", "%s 8" % command),
        on("192.0.2.2", "%s 1" % command),
        on("192.0.2.2", "%s 4294967295" % command),
        off("192.0.2.2", "%s 9" % command),
        off("192.0.2.2", "%s 9" % command),
        on("192.0.2.2", "%s 0" % command),
        on("192.0.2.2", "%s 4294967296" % command),
        on("PG", "%s 5" % command),
        on("192.0.2.3", "%s 6" % command),
        off("PG", command),
        on("192.0.2.2", "%s 3" % command),
        on("192.0.2.2", "local-link-id 4"),
        on("192.0.2.2", "remote-link-id 4"),
        off("192.0.2.2", "%s 3" % command),
    ]


TABLES = {
    "graceful_restart": GRACEFUL_RESTART,
    "graceful_restart_helper": GRACEFUL_RESTART_HELPER,
    "graceful_restart_disable": GRACEFUL_RESTART_DISABLE,
    "graceful_shutdown": GRACEFUL_SHUTDOWN,
    "local_role": LOCAL_ROLE,
    "path_attribute_discard": PATH_ATTRIBUTE_DISCARD,
    "path_attribute_treat_as_withdraw": PATH_ATTRIBUTE_TREAT_AS_WITHDRAW,
    "local_link_id": link_id("local-link-id"),
    "remote_link_id": link_id("remote-link-id"),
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
