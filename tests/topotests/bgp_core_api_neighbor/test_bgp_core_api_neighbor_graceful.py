# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What the graceful restart, graceful shutdown and role commands of a
neighbor answer and change, command by command: the exact bytes and the
result code of every answer, taken from bgpd's vty socket, and the
complete change of bgpd's running configuration (lib/vty_recorder.py).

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
reset, no clear, no capability sent. The probe of the calls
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

pytestmark = [pytest.mark.bgpd]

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

TABLES = {
    "graceful_restart": GRACEFUL_RESTART,
    "graceful_restart_helper": GRACEFUL_RESTART_HELPER,
    "graceful_restart_disable": GRACEFUL_RESTART_DISABLE,
    "graceful_shutdown": GRACEFUL_SHUTDOWN,
    "local_role": LOCAL_ROLE,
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
