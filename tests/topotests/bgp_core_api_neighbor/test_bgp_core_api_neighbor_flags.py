# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What the session-level flag commands of a neighbor answer and change,
command by command: the exact bytes and the result code of every answer,
taken from bgpd's vty socket, and the complete change of bgpd's running
configuration (lib/vty_recorder.py).

The tables are built like the ones of test_bgp_core_api_neighbor.py, on
neighbor_tables.py: each is a list of steps (context, command), what is
due is the recorded table of the same name under vty_rows_flags/, taken from
the code before the commands were touched (pytest option --vty-record).
Every table starts from the configuration r1 starts with and passes
alone.

Each command is given on the external neighbor 192.0.2.2 (set, again,
removed, again, set), the internal neighbor 192.0.2.4, the group PG and
its member 192.0.2.3 (the member's own setting against the group's), the
neighbor on the interface r1-eth0, an unknown address (192.0.2.9), the
neighbor 192.0.2.6 of VRF RED and 192.0.2.2 there, where it is unknown.
The refusals that every table has: an unknown neighbor answers "% Specify
remote-as or peer-group commands first" with CMD_WARNING_CONFIG_FAILED.
The others are named at their table.

A table sees no call out of a command: no capability sent, no session
reset, no notification, no router advertisement. The probe of the calls
(tests/bgpd/test_bgp_neighbor_cli_flags.c) counts those.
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

ROWS = os.path.join(CWD, "vty_rows_flags")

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


# Refused on r1-eth0 in both forms and both spellings: "r1-eth0 is directly
# connected peer, cannot accept disable-connected-check".
CONNECTED_CHECK = (
    neighbors("disable-connected-check")
    + neighbors("enforce-multihop")
    + [
        on("r1-eth0", "enforce-multihop"),
        off("r1-eth0", "disable-connected-check"),
    ]
)

# Refused whenever both would be set, also for a member that has one of
# them from its group: "% Can't set override-capability and
# strict-capability-match at the same time".
CAPABILITY_MATCH = (
    neighbors("override-capability")
    + neighbors("strict-capability-match")
    + [
        on("192.0.2.2", "override-capability"),
        on("192.0.2.2", "strict-capability-match"),
        off("192.0.2.2", "override-capability"),
        on("192.0.2.2", "strict-capability-match"),
        on("192.0.2.2", "override-capability"),
        off("192.0.2.2", "strict-capability-match"),
        on("PG", "override-capability"),
        on("192.0.2.3", "strict-capability-match"),
        on("PG", "strict-capability-match"),
        off("PG", "override-capability"),
        on("PG", "strict-capability-match"),
        on("192.0.2.3", "override-capability"),
    ]
)

# The message is stored before the flag. Without one the message in place
# stays, the removal drops it whatever words it is given.
SHUTDOWN = neighbors("shutdown") + [
    on("192.0.2.2", "shutdown message going down now"),
    on("192.0.2.2", "shutdown"),
    on("192.0.2.2", "shutdown message other"),
    off("192.0.2.2", "shutdown message something else"),
    on("192.0.2.2", "shutdown"),
    on("192.0.2.2", "shutdown message m"),
    off("192.0.2.2", "shutdown"),
    on("192.0.2.2", "shutdown message " + "x" * 256),
    on("PG", "shutdown message group"),
    on("192.0.2.3", "shutdown message member"),
    off("PG", "shutdown"),
    off("192.0.2.3", "shutdown message member"),
    on("r1-eth0", "shutdown message interface"),
    on("192.0.2.9", "shutdown message unknown"),
    on("192.0.2.6", "shutdown message red", RED),
]

# The values are stored before the flag: rtt always, the count only when
# given. The removal stores 0 and 1 whatever it is given. Values out of
# range are refused by the parser.
SHUTDOWN_RTT = neighbors("shutdown rtt 100") + [
    on("192.0.2.2", "shutdown rtt 100 count 5"),
    on("192.0.2.2", "shutdown rtt 200"),
    on("192.0.2.2", "shutdown rtt 1 count 1"),
    on("192.0.2.2", "shutdown rtt 65535 count 255"),
    on("192.0.2.2", "shutdown rtt 0"),
    on("192.0.2.2", "shutdown rtt 65536"),
    on("192.0.2.2", "shutdown rtt 10 count 0"),
    on("192.0.2.2", "shutdown rtt 10 count 256"),
    off("192.0.2.2", "shutdown rtt 5 count 3"),
    on("192.0.2.2", "shutdown rtt 50"),
    off("192.0.2.2", "shutdown rtt 50"),
    on("PG", "shutdown rtt 300 count 4"),
    on("192.0.2.3", "shutdown rtt 400"),
    off("PG", "shutdown rtt"),
]

# Each form changes the flag of its encoding only.
SOFTWARE_VERSION = (
    neighbors("capability software-version")
    + neighbors("capability software-version latest-encoding")
    + [
        on("192.0.2.2", "capability software-version"),
        on("192.0.2.2", "capability software-version latest-encoding"),
        off("192.0.2.2", "capability software-version"),
        off("192.0.2.2", "capability software-version latest-encoding"),
        on("192.0.2.2", "capability software-version latest-encoding"),
        off("192.0.2.2", "capability software-version"),
    ]
)

# Refused without an update-source: "% Missing update-source". The
# update-source of the group does not count for its member (the check reads
# the member's own override). The removal needs none.
IP_TRANSPARENT = neighbors("ip-transparent") + [
    on("192.0.2.2", "update-source 192.0.2.1"),
    on("192.0.2.2", "ip-transparent"),
    on("192.0.2.2", "ip-transparent"),
    off("192.0.2.2", "update-source"),
    off("192.0.2.2", "ip-transparent"),
    on("192.0.2.2", "ip-transparent"),
    on("PG", "update-source 192.0.2.1"),
    on("PG", "ip-transparent"),
    on("192.0.2.3", "ip-transparent"),
    on("192.0.2.3", "update-source 192.0.2.1"),
    on("192.0.2.3", "ip-transparent"),
    off("PG", "ip-transparent"),
    on("r1-eth0", "update-source 192.0.2.1"),
    on("r1-eth0", "ip-transparent"),
]

TABLES = {
    # The helper of the flag commands, no refusal of its own.
    "passive": neighbors("passive"),
    "capability_dynamic": neighbors("capability dynamic"),
    "dont_capability_negotiate": neighbors("dont-capability-negotiate"),
    "aigp": neighbors("aigp"),
    "extended_link_bandwidth": neighbors("extended-link-bandwidth"),
    "send_nexthop_characteristics": neighbors("send-nexthop-characteristics"),
    "disable_link_bw_encoding_ieee": neighbors("disable-link-bw-encoding-ieee"),
    "extended_optional_parameters": neighbors("extended-optional-parameters"),
    "enforce_first_as": neighbors("enforce-first-as"),
    "sender_as_path_loop_detection": neighbors("sender-as-path-loop-detection"),
    "disable_connected_check": CONNECTED_CHECK,
    "capability_match": CAPABILITY_MATCH,
    "shutdown": SHUTDOWN,
    "shutdown_rtt": SHUTDOWN_RTT,
    # Set on every neighbor and group by default (an inverted flag).
    "capability_fqdn": neighbors("capability fqdn"),
    "capability_link_local": neighbors("capability link-local"),
    "capability_software_version": SOFTWARE_VERSION,
    # On r1-eth0 the command does nothing and succeeds, its removal is
    # refused: "Peer r1-eth0 cannot have capability extended-nexthop turned
    # off".
    "capability_extended_nexthop": neighbors("capability extended-nexthop"),
    # The answer is the code of bgpd.c, 0 on every path: no text, success.
    "rpki_strict": neighbors("rpki strict"),
    "ip_transparent": IP_TRANSPARENT,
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
