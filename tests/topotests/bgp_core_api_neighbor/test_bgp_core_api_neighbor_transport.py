# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What the transport, timer and identity commands of a neighbor answer and
change, command by command: the exact bytes and the result code of every
answer, taken from bgpd's vty socket, and the complete change of bgpd's
running configuration (lib/vty_recorder.py).

The tables are built like the ones of test_bgp_core_api_neighbor_flags.py, on
neighbor_tables.py: each is a list of steps (context, command), what is
due is the recorded table of the same name under vty_rows_transport/, taken from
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
A value outside the range of its token is refused by the parser. The
other refusals are named at their table.

A table sees no call out of a command: no session reset, no event of a
session, no new announcement. The probe of the calls
(tests/bgpd/test_bgp_neighbor_cli_transport.c) counts those.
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

ROWS = os.path.join(CWD, "vty_rows_transport")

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


# Refused on r1-eth0 (the set forms only): "% Operation not allowed on a
# directly connected neighbor". Refused beside ttl-security, on the
# neighbor, on a member whose group has it and on a group one of whose
# members has it, also in the bare form: "% ebgp-multihop and ttl-security
# cannot be configured together". The removal ignores the count it is
# given.
EBGP_MULTIHOP = (
    neighbors("ebgp-multihop")
    + neighbors("ebgp-multihop 5", "ebgp-multihop")
    + [
        on("192.0.2.2", "ebgp-multihop 1"),
        on("192.0.2.2", "ebgp-multihop 255"),
        on("192.0.2.2", "ebgp-multihop 0"),
        on("192.0.2.2", "ebgp-multihop 256"),
        off("192.0.2.2", "ebgp-multihop 7"),
        on("r1-eth0", "ebgp-multihop 2"),
        on("192.0.2.2", "ttl-security hops 2"),
        on("192.0.2.2", "ebgp-multihop 3"),
        on("192.0.2.2", "ebgp-multihop"),
        off("192.0.2.2", "ttl-security hops 2"),
        on("192.0.2.2", "ebgp-multihop 3"),
        on("192.0.2.3", "ttl-security hops 2"),
        on("PG", "ebgp-multihop"),
        on("PG", "ebgp-multihop 4"),
        off("192.0.2.3", "ttl-security hops 2"),
        on("PG", "ebgp-multihop 4"),
        on("192.0.2.3", "ebgp-multihop 6"),
        off("PG", "ebgp-multihop"),
        on("PG", "ttl-security hops 2"),
        on("192.0.2.3", "ebgp-multihop 6"),
    ]
)

# Refused on r1-eth0 above one hop: "r1-eth0 is directly connected peer,
# hops cannot exceed 1" (without "% "). Refused beside a configured
# ebgp-multihop of the neighbor or of its group: "% ebgp-multihop and
# ttl-security cannot be configured together". Accepted on the internal
# neighbor 192.0.2.4. The removal needs a count and ignores it.
TTL_SECURITY = neighbors("ttl-security hops 2") + [
    on("192.0.2.2", "ttl-security hops 1"),
    on("192.0.2.2", "ttl-security hops 254"),
    on("192.0.2.2", "ttl-security hops 0"),
    on("192.0.2.2", "ttl-security hops 255"),
    off("192.0.2.2", "ttl-security hops 9"),
    off("192.0.2.2", "ttl-security"),
    on("r1-eth0", "ttl-security hops 1"),
    on("r1-eth0", "ttl-security hops 2"),
    off("r1-eth0", "ttl-security hops 1"),
    on("192.0.2.2", "ebgp-multihop 3"),
    on("192.0.2.2", "ttl-security hops 2"),
    off("192.0.2.2", "ebgp-multihop"),
    on("192.0.2.2", "ttl-security hops 2"),
    on("PG", "ebgp-multihop 3"),
    on("192.0.2.3", "ttl-security hops 2"),
    off("PG", "ebgp-multihop"),
    on("PG", "ttl-security hops 3"),
    on("192.0.2.3", "ttl-security hops 4"),
    off("192.0.2.3", "ttl-security hops 4"),
    off("PG", "ttl-security hops 3"),
]

# On r1-eth0 both forms answer CMD_WARNING without a text and change
# nothing. A prefix is refused: "% Invalid update-source, remove prefix
# length " (with the space before the line feed). An address and an
# interface name replace each other. The removal ignores what it is given.
UPDATE_SOURCE = neighbors("update-source 192.0.2.1", "update-source") + [
    on("192.0.2.2", "update-source 2001:db8::1"),
    on("192.0.2.2", "update-source lo"),
    on("192.0.2.2", "update-source lo"),
    on("192.0.2.2", "update-source 192.0.2.1"),
    on("192.0.2.2", "update-source 192.0.2.1/32"),
    on("192.0.2.2", "update-source 10.0.0.0/8"),
    off("192.0.2.2", "update-source lo"),
    on("PG", "update-source lo"),
    on("192.0.2.3", "update-source 192.0.2.1"),
    off("192.0.2.3", "update-source"),
    on("r1-eth0", "update-source lo"),
    off("r1-eth0", "update-source lo"),
]

# No refusal of its own. Kept: the removal sets the port of the service
# "bgp" (179 on r1, not printed) and keeps the flag of the port, and
# "port 179" prints nothing either.
PORT = neighbors("port 1179", "port") + [
    on("192.0.2.2", "port 0"),
    on("192.0.2.2", "port 65535"),
    on("192.0.2.2", "port 65536"),
    on("192.0.2.2", "port 179"),
    on("192.0.2.2", "port 2000"),
    off("192.0.2.2", "port 3000"),
]

# Addresses only (the token takes no name). Refused for an unknown address
# with two texts, the lookup's and the helper's: "% Specify remote-as or
# peer-group commands first" and "% BGP invalid peer 192.0.2.9". The
# removal drops whatever name is there, whatever name it is given.
INTERFACE = [
    on("192.0.2.2", "interface eth1"),
    on("192.0.2.2", "interface eth1"),
    on("192.0.2.2", "interface eth2"),
    off("192.0.2.2", "interface eth9"),
    off("192.0.2.2", "interface eth9"),
    on("192.0.2.2", "interface eth1"),
    on("192.0.2.4", "interface eth1"),
    off("192.0.2.4", "interface eth1"),
    on("192.0.2.3", "interface eth1"),
    off("192.0.2.3", "interface eth1"),
    on("192.0.2.9", "interface eth1"),
    off("192.0.2.9", "interface eth1"),
    on("192.0.2.6", "interface eth1", RED),
    off("192.0.2.6", "interface eth1", RED),
    on("192.0.2.2", "interface eth1", RED),
]

# Every answer starts with " Warning: Reset BGP session for tcp-mss value to
# take effect", also the refusal of an unknown neighbor, which follows it.
TCP_MSS = neighbors("tcp-mss 1400", "tcp-mss") + [
    on("192.0.2.2", "tcp-mss 1"),
    on("192.0.2.2", "tcp-mss 65535"),
    on("192.0.2.2", "tcp-mss 0"),
    off("192.0.2.2", "tcp-mss 500"),
]

# Refused for a holdtime of 1 or 2: "% Invalid value". Kept: the keepalive
# is stored as at most a third of the holdtime ("timers 100 30" is held as
# 10 and 30).
TIMERS = neighbors("timers 10 30", "timers") + [
    on("192.0.2.2", "timers 0 0"),
    on("192.0.2.2", "timers 100 30"),
    on("192.0.2.2", "timers 10 1"),
    on("192.0.2.2", "timers 10 2"),
    on("192.0.2.2", "timers 10 3"),
    on("192.0.2.2", "timers 65535 65535"),
    on("192.0.2.2", "timers 65536 30"),
    off("192.0.2.2", "timers 1 2"),
    on("PG", "timers 20 60"),
    on("192.0.2.3", "timers 100 9"),
    off("192.0.2.3", "timers"),
]

# No refusal of its own.
TIMERS_CONNECT = neighbors("timers connect 30", "timers connect") + [
    on("192.0.2.2", "timers connect 1"),
    on("192.0.2.2", "timers connect 65535"),
    on("192.0.2.2", "timers connect 0"),
    off("192.0.2.2", "timers connect 5"),
]

# No refusal of its own.
ADVERTISEMENT_INTERVAL = neighbors(
    "advertisement-interval 10", "advertisement-interval"
) + [
    on("192.0.2.2", "advertisement-interval 0"),
    on("192.0.2.2", "advertisement-interval 600"),
    on("192.0.2.2", "advertisement-interval 601"),
    off("192.0.2.2", "advertisement-interval 5"),
]

# No refusal of its own: the removal takes (0-65535) and ignores it.
TIMERS_DELAYOPEN = neighbors("timers delayopen 30", "timers delayopen") + [
    on("192.0.2.2", "timers delayopen 1"),
    on("192.0.2.2", "timers delayopen 240"),
    on("192.0.2.2", "timers delayopen 0"),
    on("192.0.2.2", "timers delayopen 241"),
    off("192.0.2.2", "timers delayopen 0"),
    off("192.0.2.2", "timers delayopen 65536"),
]

# Refused for the AS of the instance, also in VRF RED and on the group:
# "% Cannot have local-as same as BGP AS number". AS 0, "0.0" and a number
# above 4294967295 are refused by the parser. The text "% Invalid neighbor
# local-as value: ..." of the handlers cannot be reached: the parser and
# the handler read the AS with the same function (asn_str2asn_internal()).
# By reading, to be confirmed by the recording: "65010x" is accepted as
# AS 65010 and printed as "65010x" (a plain number may be followed by
# anything); "1.10" (asdot) is printed as given, and "65546", the same AS
# spelt plain, is set again with that spelling; the removal ignores the AS
# and options it is given; on the member 192.0.2.3 whose group has a local
# AS, the member's own "local-as 65010" is not printed (no mark of its own
# is set); on the internal neighbor 192.0.2.4 a local AS is accepted.
LOCAL_AS = neighbors("local-as 65010", "local-as") + [
    on("192.0.2.2", "local-as 65001"),
    on("192.0.2.6", "local-as 65001", RED),
    on("PG", "local-as 65001"),
    on("192.0.2.2", "local-as 65010 no-prepend"),
    on("192.0.2.2", "local-as 65010 no-prepend replace-as"),
    on("192.0.2.2", "local-as 65010 no-prepend replace-as dual-as"),
    on("192.0.2.2", "local-as 65010 no-prepend replace-as dual-as"),
    on("192.0.2.2", "local-as 65010"),
    on("192.0.2.2", "local-as 65020 no-prepend replace-as"),
    off("192.0.2.2", "local-as 65099 no-prepend replace-as dual-as"),
    on("192.0.2.2", "local-as 1.10"),
    on("192.0.2.2", "local-as 65546"),
    on("192.0.2.2", "local-as 65010x"),
    on("192.0.2.2", "local-as 4294967295"),
    on("192.0.2.2", "local-as 4294967296"),
    on("192.0.2.2", "local-as 0"),
    on("192.0.2.2", "local-as 0.0"),
    on("192.0.2.2", "local-as 65002"),
    off("192.0.2.2", "local-as 65002"),
    on("PG", "local-as 65020 no-prepend"),
    on("192.0.2.3", "local-as 65010"),
    off("192.0.2.3", "local-as"),
    on("PG", "local-as 65030"),
    off("PG", "local-as"),
]

# No refusal of its own. Kept: no limit of length (the help says "Up to 80
# characters"), the words are joined by single spaces, the removal with a
# text ignores the text, and a group's description is not printed for its
# members.
DESCRIPTION = neighbors("description a peer", "description") + [
    on("192.0.2.2", "description first"),
    on("192.0.2.2", "description second   with  spaces"),
    on("192.0.2.2", "description " + "x" * 100),
    off("192.0.2.2", "description another text"),
    off("192.0.2.2", "description"),
    on("PG", "description the group"),
    on("192.0.2.3", "description the member"),
    off("PG", "description"),
]

# No refusal of its own. By reading, to be confirmed by the recording:
# "solo" on the member 192.0.2.3 is accepted and not printed (the flag is
# written without its mark), and the group's solo is printed for the group
# only.
SOLO = neighbors("solo") + [
    on("PG", "solo"),
    off("192.0.2.3", "solo"),
    on("192.0.2.3", "solo"),
    off("PG", "solo"),
]

# No refusal of its own. Only a neighbor whose cached sort is external
# takes it: on the internal neighbor 192.0.2.4 it is accepted and changes
# nothing. What the group PG and the neighbor on r1-eth0 have cached was
# not established by reading: the rows record it. A group's oad is not
# given to its members. By reading (nothing else in bgpd writes the
# sub-sort): a later remote-as that makes 192.0.2.2 internal keeps its oad
# printed, and after the removal oad is accepted there and changes nothing.
OAD = neighbors("oad") + [
    on("PG", "oad"),
    on("192.0.2.3", "oad"),
    off("PG", "oad"),
    on("192.0.2.2", "oad"),
    on("192.0.2.2", "remote-as 65001"),
    off("192.0.2.2", "oad"),
    on("192.0.2.2", "oad"),
]

TABLES = {
    "ebgp_multihop": EBGP_MULTIHOP,
    "ttl_security": TTL_SECURITY,
    "update_source": UPDATE_SOURCE,
    "port": PORT,
    "interface": INTERFACE,
    "tcp_mss": TCP_MSS,
    "timers": TIMERS,
    "timers_connect": TIMERS_CONNECT,
    "advertisement_interval": ADVERTISEMENT_INTERVAL,
    "timers_delayopen": TIMERS_DELAYOPEN,
    "local_as": LOCAL_AS,
    "description": DESCRIPTION,
    "solo": SOLO,
    "oad": OAD,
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
