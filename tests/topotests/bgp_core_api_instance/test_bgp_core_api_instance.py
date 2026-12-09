# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What the simplest configuration commands of a BGP instance answer and
change, command by command: the exact bytes and the result code of every
answer, taken from bgpd's vty socket, and the complete change of bgpd's
running configuration (lib/vty_recorder.py).

The tests pin today's behaviour, the odd parts included, so that a change
of the code behind the commands shows here. Each table is a list of steps
(context, command): the command is given in a session of its own after
the lines of the context. What is due is not written here. It is the
recorded table of the same name under vty_rows/, taken from the code
before the commands were touched (pytest option --vty-record) and never
written by a comparing run.

Every table of this module starts from the configuration r1 starts with:
both instances are made anew before its first row (instance_tables.py), so no table
depends on the one before it: test_tables_start_alike checks that the
recorded starts are one. Within a table the commands repeat on what the
rows before left.

Every command runs in the default instance and in the instance of a VRF,
and outside an instance where it is installed there too: it then has no
instance to work on and says so. Each instance has a neighbor, so a
command that walks the peers has one to walk. A table sees no session
reset, no best path run and no message to zebra: the probe of the calls
(tests/bgpd/test_bgp_instance_cli.c) counts the calls of those functions.
The two tables without zebra are one scenario in a module of its own
(test_rib_stale_time_no_zebra.py): they run one after the other on a
router whose zebra is gone, and cannot be selected one by one.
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


MULTIPATH_RELAX = "bgp bestpath as-path multipath-relax"
MIN_HOLDTIME = "bgp minimum-holdtime"
RIB_STALE_TIME = "bgp graceful-restart rib-stale-time"
DMED = "bgp deterministic-med"
ADDPATH = "addpath-tx-bestpath-per-AS"


def dmed_addpath(instance, neighbor):
    """`no bgp deterministic-med` while a neighbor of the instance sends the
    best path per AS, which needs it: refused with its text, and accepted
    once the neighbor no longer does."""
    family = instance + ["address-family ipv4 unicast"]
    return [
        (instance, "no " + DMED),
        (family, "neighbor %s %s" % (neighbor, ADDPATH)),
        (instance, "no " + DMED),
        (instance, "no " + DMED),
        (instance, DMED),
        (family, "no neighbor %s %s" % (neighbor, ADDPATH)),
        (instance, "no " + DMED),
        (instance, "no " + DMED),
    ]


TABLES = {
    "show_hostname": on_off("bgp default show-hostname"),
    "show_nexthop_hostname": on_off("bgp default show-nexthop-hostname"),
    "ebgp_requires_policy": on_off("bgp ebgp-requires-policy"),
    "fast_external_failover": on_off("bgp fast-external-failover"),
    "disable_eor": on_off("bgp graceful-restart disable-eor"),
    "log_neighbor_changes": on_off("bgp log-neighbor-changes"),
    "always_compare_med": on_off("bgp always-compare-med"),
    "aspath_confed": on_off("bgp bestpath as-path confed"),
    "aspath_ignore": on_off("bgp bestpath as-path ignore"),
    "compare_routerid": on_off("bgp bestpath compare-routerid"),
    "peer_type_multipath_relax": on_off("bgp bestpath peer-type multipath-relax"),
    "fast_convergence": on_off("bgp fast-convergence"),
    "reject_as_sets": on_off("bgp reject-as-sets"),
    "deterministic_med": on_off("bgp deterministic-med"),
    "aspath_multipath_relax": both(
        [
            "no " + MULTIPATH_RELAX,
            MULTIPATH_RELAX,
            "no " + MULTIPATH_RELAX,
            "no " + MULTIPATH_RELAX,
            MULTIPATH_RELAX + " as-set",
            "no " + MULTIPATH_RELAX + " as-set",
            MULTIPATH_RELAX + " as-set",
            "no " + MULTIPATH_RELAX + " no-as-set",
            MULTIPATH_RELAX + " no-as-set",
            # a keyword the command does not have: refused by the parser
            "no " + MULTIPATH_RELAX + " as-sets",
            "no " + MULTIPATH_RELAX + " as-set",
        ]
    ),
    "minimum_holdtime": both(
        [
            "no " + MIN_HOLDTIME,
            MIN_HOLDTIME + " 30",
            "no " + MIN_HOLDTIME,
            "no " + MIN_HOLDTIME,
            MIN_HOLDTIME + " 30",
            "no " + MIN_HOLDTIME + " 30",
            MIN_HOLDTIME + " 30",
            "no " + MIN_HOLDTIME + " 99",
            "no " + MIN_HOLDTIME + " 0",
        ]
    ),
    "rib_stale_time": both(
        [
            "no " + RIB_STALE_TIME,
            RIB_STALE_TIME + " 120",
            "no " + RIB_STALE_TIME,
            "no " + RIB_STALE_TIME,
            RIB_STALE_TIME + " 120",
            "no " + RIB_STALE_TIME + " 120",
            RIB_STALE_TIME + " 120",
            "no " + RIB_STALE_TIME + " 99",
            "no " + RIB_STALE_TIME + " 0",
        ]
    ),
    # The forms that store a value or a keyword: given twice, with another
    # value, at both ends of the range and one step outside it (refused by
    # the parser).
    "minimum_holdtime_set": both(
        [
            MIN_HOLDTIME + " 30",
            MIN_HOLDTIME + " 30",
            MIN_HOLDTIME + " 45",
            MIN_HOLDTIME + " 1",
            MIN_HOLDTIME + " 65535",
            MIN_HOLDTIME + " 0",
            MIN_HOLDTIME + " 65536",
            MIN_HOLDTIME,
        ]
    ),
    "rib_stale_time_set": both(
        [
            RIB_STALE_TIME + " 120",
            RIB_STALE_TIME + " 120",
            RIB_STALE_TIME + " 600",
            RIB_STALE_TIME + " 1",
            RIB_STALE_TIME + " 3600",
            RIB_STALE_TIME + " 500",
            RIB_STALE_TIME + " 0",
            RIB_STALE_TIME + " 3601",
            RIB_STALE_TIME,
        ]
    ),
    "aspath_multipath_relax_set": both(
        [
            MULTIPATH_RELAX,
            MULTIPATH_RELAX,
            MULTIPATH_RELAX + " as-set",
            MULTIPATH_RELAX + " as-set",
            MULTIPATH_RELAX,
            MULTIPATH_RELAX + " as-set",
            MULTIPATH_RELAX + " no-as-set",
            MULTIPATH_RELAX + " no-as-set",
            MULTIPATH_RELAX + " as-sets",
        ]
    ),
    "deterministic_med_addpath": dmed_addpath(DEF, "192.0.2.2")
    + dmed_addpath(RED, "192.0.2.6"),
    # The one command of these that is installed outside an instance too
    # (CONFIG_NODE): without an instance it has no object to work on.
    "rib_stale_time_set_no_instance": [
        ([], RIB_STALE_TIME + " 120"),
        ([], RIB_STALE_TIME + " 120"),
        ([], RIB_STALE_TIME + " 0"),
        (DEF, RIB_STALE_TIME + " 120"),
        ([], RIB_STALE_TIME + " 300"),
        (DEF, RIB_STALE_TIME + " 300"),
    ],
    "rib_stale_time_no_instance": [
        ([], "no " + RIB_STALE_TIME),
        ([], "no " + RIB_STALE_TIME),
        ([], "no " + RIB_STALE_TIME + " 120"),
        ([], "no " + RIB_STALE_TIME + " 0"),
        (DEF, RIB_STALE_TIME + " 120"),
        ([], "no " + RIB_STALE_TIME),
        (DEF, "no " + RIB_STALE_TIME),
    ],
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
    """Every recorded table of the suite, the one without zebra included,
    starts from the same configuration: the one r1 starts with."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    if vty_recorder.recording():
        pytest.skip("the tables are being recorded")
    names = set(TABLES) | {"rib_stale_time_no_zebra", "rib_stale_time_set_no_zebra"}
    other = tables_with_another_start(
        os.path.join(CWD, "vty_rows"), names, STARTED["tree"]
    )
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
        os.path.join(CWD, "vty_rows"),
        name,
        tgen.logdir,
    )
    assert not bad, "\n".join(bad)
