# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What the commands about the identity and the advertisement of a BGP
instance answer and change, command by command: the removal of the
router-id, the confederation, max-med, the advertisement delay of an
instance and four flags. The exact bytes and the result code of every
answer, taken from bgpd's vty socket, and the complete change of bgpd's
running configuration (lib/vty_recorder.py).

The tables are built like the ones of test_bgp_core_api_instance.py, on
instance_tables.py: each is a list of steps (context, command), what is
due is the recorded table of the same name under vty_rows_identity/, taken from
the code before the commands were touched (pytest option --vty-record).
Every table starts from the configuration r1 starts with and passes
alone. Every command runs in the default instance and in the instance of
a VRF. None of them is installed outside an instance.

A table sees no call out of a command: no timer that is cancelled, no
walk over the peers, no update of max-med. The probe of the calls
(tests/bgpd/test_bgp_instance_cli_identity.c) counts those.
"""

import os
import sys

import pytest
from lib import vty_recorder
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from instance_tables import (
    DEF,
    RED,
    observe,
    table_differences,
    tables_with_another_start,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.skip(
        reason="tests a classic BGP command that is gone: the recorded vty answers of the classic instance commands"
    ),
]

ROWS = os.path.join(CWD, "vty_rows_identity")

# The configuration tree of bgpd when r1 had started.
STARTED = {}


def both(commands):
    "The commands in the default instance and then in the instance of the VRF."
    return [(context, command) for context in (DEF, RED) for command in commands]


def on_off(command):
    """A command without arguments and its `no` form: each given twice, and
    the command once more, so that both changes happen and both forms
    meet the value they would store."""
    return both([command, command, "no " + command, "no " + command, command])


ROUTER_ID = "bgp router-id"
CONFED_ID = "bgp confederation identifier"
CONFED_PEERS = "bgp confederation peers"
MAXMED_ADMIN = "bgp max-med administrative"
MAXMED_ONSTARTUP = "bgp max-med on-startup"
ADV_DELAY = "advertisement-delay"
LU = "bgp labeled-unicast"

TABLES = {
    # The instances start with the router-id 10.0.0.1. The removal with
    # an address is refused unless the address is the configured one, and
    # 0.0.0.0 is the one of an instance without a configured router-id.
    "router_id_unset": both(
        [
            "no " + ROUTER_ID + " 10.0.0.2",
            "no " + ROUTER_ID + " 10.0.0.1",
            "no " + ROUTER_ID + " 10.0.0.1",
            "no " + ROUTER_ID + " 0.0.0.0",
            "no " + ROUTER_ID,
            "no " + ROUTER_ID,
            ROUTER_ID + " 10.0.0.5",
            "no " + ROUTER_ID,
            ROUTER_ID + " 10.0.0.5",
            "no " + ROUTER_ID + " 10.0.0.5",
            # no addresses: refused by the parser
            "no " + ROUTER_ID + " 10.0.0",
            "no " + ROUTER_ID + " 10.0.0.256",
        ]
    ),
    # The identifier twice, others, both ends of the range, one step
    # outside it, and the dotted spelling, which is stored as it was
    # typed: 1.5 is 65541.
    "confederation_identifier": both(
        [
            CONFED_ID + " 65010",
            CONFED_ID + " 65010",
            CONFED_ID + " 65011",
            CONFED_ID + " 1",
            CONFED_ID + " 4294967295",
            CONFED_ID + " 0",
            CONFED_ID + " 4294967296",
            CONFED_ID + " 1.5",
            CONFED_ID + " 1.5",
            CONFED_ID + " 65541",
            CONFED_ID + " 0.5",
            CONFED_ID + " 0.0",
            CONFED_ID + " abc",
            CONFED_ID,
        ]
    ),
    # Members one by one and several in a line, the AS of the instance,
    # a member twice, a line with one AS the parser refuses, removals of
    # members and of an AS that is none. Then, with an identifier, the AS
    # of the neighbor.
    "confederation_peers": both(
        [
            CONFED_PEERS + " 65020",
            CONFED_PEERS + " 65020",
            CONFED_PEERS + " 65021 65022",
            CONFED_PEERS + " 65001",
            CONFED_PEERS + " 65023 65020 65023",
            CONFED_PEERS + " 0",
            CONFED_PEERS + " 65024 0",
            CONFED_PEERS + " 1.5",
            CONFED_PEERS + " 4294967295",
            CONFED_PEERS + " 4294967296",
            CONFED_PEERS,
            "no " + CONFED_PEERS + " 65021",
            "no " + CONFED_PEERS + " 65021",
            "no " + CONFED_PEERS + " 65020 65022 65099",
            "no " + CONFED_PEERS + " 65541",
            "no " + CONFED_PEERS + " 65024 0",
            "no " + CONFED_PEERS,
            CONFED_ID + " 65010",
            CONFED_PEERS + " 65002",
            CONFED_PEERS + " 65002",
            "no " + CONFED_PEERS + " 65002",
            "no " + CONFED_PEERS + " 65002",
        ]
    ),
    # 4294967294 is the value the form without a number stores, and it is
    # not printed.
    "maxmed_admin": both(
        [
            MAXMED_ADMIN,
            MAXMED_ADMIN,
            MAXMED_ADMIN + " 0",
            MAXMED_ADMIN + " 0",
            MAXMED_ADMIN + " 4294967295",
            MAXMED_ADMIN + " 4294967294",
            MAXMED_ADMIN + " 4294967296",
            MAXMED_ADMIN + " 100",
            MAXMED_ADMIN,
            MAXMED_ADMIN + " 100",
            "no " + MAXMED_ADMIN,
            "no " + MAXMED_ADMIN,
            MAXMED_ADMIN + " 100",
            "no " + MAXMED_ADMIN + " 55",
            MAXMED_ADMIN + " 100",
            "no " + MAXMED_ADMIN + " 4294967296",
            "no " + MAXMED_ADMIN + " 100",
            MAXMED_ADMIN + " x",
        ]
    ),
    "maxmed_onstartup": both(
        [
            MAXMED_ONSTARTUP + " 5",
            MAXMED_ONSTARTUP + " 5",
            MAXMED_ONSTARTUP + " 86400",
            MAXMED_ONSTARTUP + " 4",
            MAXMED_ONSTARTUP + " 86401",
            MAXMED_ONSTARTUP + " 600 0",
            MAXMED_ONSTARTUP + " 600 0",
            MAXMED_ONSTARTUP + " 700 4294967295",
            MAXMED_ONSTARTUP + " 700 4294967294",
            MAXMED_ONSTARTUP + " 600 4294967296",
            MAXMED_ONSTARTUP + " 600 77",
            MAXMED_ONSTARTUP + " 600",
            MAXMED_ONSTARTUP,
            "no " + MAXMED_ONSTARTUP,
            "no " + MAXMED_ONSTARTUP,
            MAXMED_ONSTARTUP + " 600 77",
            "no " + MAXMED_ONSTARTUP + " 5",
            MAXMED_ONSTARTUP + " 600 77",
            "no " + MAXMED_ONSTARTUP + " 5 99",
            MAXMED_ONSTARTUP + " 600 77",
            "no " + MAXMED_ONSTARTUP + " 4",
            "no " + MAXMED_ONSTARTUP + " 600 4294967296",
            "no " + MAXMED_ONSTARTUP + " 600 77",
        ]
    ),
    "advertisement_delay": both(
        [
            ADV_DELAY + " 15",
            ADV_DELAY + " 15",
            ADV_DELAY + " 1",
            ADV_DELAY + " 3600",
            ADV_DELAY + " 0",
            ADV_DELAY + " 3601",
            ADV_DELAY,
            "no " + ADV_DELAY,
            "no " + ADV_DELAY,
            ADV_DELAY + " 15",
            "no " + ADV_DELAY + " 99",
            ADV_DELAY + " 15",
            "no " + ADV_DELAY + " 0",
            "no " + ADV_DELAY + " 3601",
            "no " + ADV_DELAY + " 15",
        ]
    ),
    "use_underlays_nexthop_weight": on_off("use-underlays-nexthop-weight"),
    "enforce_first_as": on_off("bgp enforce-first-as"),
    "default_originate_setonly": on_off("bgp default-originate set-only-unconditional"),
    # One keyword for both address families and one for each. The forms
    # meet every combination of the two, and the keywords are given
    # shortened too.
    "lu_explicit_null": both(
        [
            LU + " explicit-null",
            LU + " explicit-null",
            "no " + LU + " ipv4-explicit-null",
            "no " + LU + " ipv4-explicit-null",
            LU + " ipv4-explicit-null",
            "no " + LU + " explicit-null",
            "no " + LU + " explicit-null",
            LU + " ipv6-explicit-null",
            LU + " ipv6-explicit-null",
            LU + " ipv4-explicit-null",
            "no " + LU + " ipv6-explicit-null",
            "no " + LU + " ipv4-explicit-null",
            LU + " ipv4-explicit-null",
            LU + " ipv4-explicit-null",
            "no " + LU + " ipv6-explicit-null",
            LU + " ipv6",
            "no " + LU + " ipv4",
            LU + " e",
            "no " + LU + " e",
            LU + " i",
            LU + " implicit-null",
            LU,
        ]
    ),
}


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"

    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        router.load_frr_config()
    tgen.start_router()
    STARTED["tree"] = observe(tgen.gears["r1"])
    yield tgen
    tgen.stop_topology()


def test_tables_start_alike(tgen):
    """Every recorded table of this module starts from the same
    configuration: the one r1 starts with."""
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
