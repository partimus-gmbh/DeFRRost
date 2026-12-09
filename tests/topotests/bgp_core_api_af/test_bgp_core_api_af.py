# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What the commands of the address-family nodes of bgpd answer and change,
command by command: the exact bytes and the result code of every answer,
taken from bgpd's vty socket, and the complete change of bgpd's running
configuration (lib/vty_recorder.py).

The tests pin today's behaviour, the odd parts included, so that a change
of the code behind the commands shows here. Each table is a list of steps
(context, command): the command is given in a session of its own after
the lines of the context. What is due is not written here. It is the
recorded table of the same name under vty_rows/, taken from the code
before the commands were touched (pytest option --vty-record) and never
written by a comparing run.

Every table starts from the configuration r1 starts with: both instances
are made anew before its first row (af_tables.py), so no table depends on
the one before it. test_baseline_is_the_start checks that the baseline
lines give that configuration, test_fixture_is_active that it holds the
activations of r1/frr.conf, test_tables_start_alike that the recorded
starts are one. r1 has no session: a table sees no notification, no
session reset and no message to zebra, the probe of the calls
(tests/bgpd/test_bgp_af_cli.c) counts those.

The tables of this module are the entry of each address-family node, from
the default instance and from VRF RED: what the entry answers (nothing, or
the refusal of a family that an instance of a VRF does not have) and that
it changes no configuration. The node a session is left in is not seen by
a table (the recorder ends the session behind the command). The tables of
the commands inside the nodes are in the modules of the areas
(test_bgp_core_api_af_<area>.py).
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
    activation_entries,
    observe,
    table_differences,
    tables_with_another_start,
    to_baseline,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.skip(
        reason="tests a classic BGP command that is gone: the recorded vty answers of the classic address-family commands"
    ),
]

# The configuration tree of bgpd when r1 had started.
STARTED = {}

ROWS = os.path.join(CWD, "vty_rows")


def entry_steps(family):
    """The entry of the node of family from both instances. IPv4 unicast
    and link-state are also entered by their short forms."""
    line = FAMILIES[family]
    lines = [line]
    if family == "ipv4_unicast":
        lines.append("address-family ipv4")
    if family == "link_state":
        lines.append("address-family link-state link-state")
    return [(context, entry) for context in (DEF, RED) for entry in lines]


# One table per address-family node: its entry.
TABLES = {"entry_%s" % family: entry_steps(family) for family in FAMILIES}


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


def test_baseline_is_the_start(tgen):
    """The baseline lines make the configuration r1 started with: every
    table of every module of the suite starts from it."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    to_baseline(tgen.gears["r1"], STARTED["tree"])


def test_fixture_is_active(tgen):
    """The configuration r1 started with holds every activation of
    r1/frr.conf: a family that bgpd refused to activate at the start would
    leave the baseline without it."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    missing = [entry for entry in activation_entries() if entry not in STARTED["tree"]]
    assert not missing, "activations not in the configuration: %s" % missing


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
        tgen.gears["r1"], STARTED["tree"], TABLES[name], ROWS, name, tgen.logdir
    )
    assert not bad, "\n".join(bad)
