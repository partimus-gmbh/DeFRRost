# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What the update delay, the timers and further commands of a BGP instance
answer and change, command by command: the subgroup coalesce time, the
suppression of duplicate updates, the packet quanta, the outbound policy
of a route reflector, `timers bgp`, the update delay of an instance and
the one given outside an instance, the address families a neighbor is in
by default and the router advertisements for IPv6. The exact bytes and
the result code of every answer, taken from bgpd's vty socket, and the
complete change of bgpd's running configuration (lib/vty_recorder.py).

The tables are built like the ones of test_bgp_core_api_instance.py, on
instance_tables.py: each is a list of steps (context, command), what is
due is the recorded table of the same name under vty_rows_timers/, taken from
the code before the commands were touched (pytest option --vty-record).
Every table starts from the configuration r1 starts with and passes
alone. A command of an instance runs in the default instance and in the
instance of a VRF, and once outside an instance, where it is not
installed. A command that is given outside an instance runs there, and
once inside an instance, where the session leaves the instance for it.

Two tables change what the baseline does not put back, the update delay
and the router advertisements of the process (GLOBAL_STATE): each takes
it back in its own last rows.

A table sees no call out of a command: the probe of the calls
(tests/bgpd/test_bgp_instance_cli_timers.c) counts the clears of the peers
after the outbound policy of a route reflector changed.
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

ROWS = os.path.join(CWD, "vty_rows_timers")

# The configuration tree of bgpd when r1 had started.
STARTED = {}

# Outside an instance.
TOP = []

VIEW = ["router bgp 65003 view BLUE"]

COALESCE = "coalesce-time"
SUPPRESS = "bgp suppress-duplicates"
WRITE_QUANTA = "write-quanta"
READ_QUANTA = "read-quanta"
RR_POLICY = "bgp route-reflector allow-outbound-policy"
TIMERS = "timers bgp"
DELAY = "update-delay"
GLOBAL_DELAY = "bgp update-delay"
DEFAULT_AF = "bgp default"
AUTO_RA = "bgp ipv6-auto-ra"

# The tables that change state of the process, which the baseline does not
# put back.
GLOBAL_STATE = ["update_delay_global", "ipv6_auto_ra"]


def both(commands):
    "The commands in the default instance and then in the instance of the VRF."
    return [(context, command) for context in (DEF, RED) for command in commands]


def top(commands):
    "The commands outside an instance."
    return [(TOP, command) for command in commands]


def each_changes(instance):
    "In instance, the outbound policy of a route reflector on and off again."
    return [(instance, RR_POLICY), (instance, "no " + RR_POLICY)]


# Every address family of `bgp default`, in the order of the command.
FAMILIES = [
    "ipv4-unicast",
    "ipv4-multicast",
    "ipv4-vpn",
    "ipv4-labeled-unicast",
    "ipv4-flowspec",
    "ipv6-unicast",
    "ipv6-multicast",
    "ipv6-vpn",
    "ipv6-labeled-unicast",
    "ipv6-flowspec",
    "l2vpn-evpn",
]

TABLES = {
    # The time is in milliseconds. A coalesce time that is set shows, also
    # 1000, which an instance without one works with. The removal needs a
    # number and does not look at it.
    "coalesce_time": both(
        [
            COALESCE + " 500",
            COALESCE + " 500",
            COALESCE + " 600",
            COALESCE + " 0",
            COALESCE + " 4294967295",
            COALESCE + " 4294967296",
            COALESCE + " -1",
            COALESCE,
            COALESCE + " 1000",
            "no " + COALESCE + " 1000",
            "no " + COALESCE + " 1000",
            COALESCE + " 500",
            "no " + COALESCE + " 77",
            COALESCE + " 500",
            "no " + COALESCE,
            "no " + COALESCE + " 4294967296",
            "no " + COALESCE + " 0",
            COALESCE + " 500",
            "no " + COALESCE + " 4294967295",
        ]
    )
    + top([COALESCE + " 500", "no " + COALESCE + " 500"]),
    # Duplicates are suppressed when r1 starts: the `no` form is the one
    # that shows.
    "suppress_duplicates": both(
        [
            "no " + SUPPRESS,
            "no " + SUPPRESS,
            SUPPRESS,
            SUPPRESS,
            "no " + SUPPRESS,
        ]
    )
    + top([SUPPRESS, "no " + SUPPRESS]),
    # 64 is what an instance writes without the command and does not show.
    # The removal needs a number and does not look at it.
    "write_quanta": both(
        [
            WRITE_QUANTA + " 10",
            WRITE_QUANTA + " 10",
            WRITE_QUANTA + " 20",
            WRITE_QUANTA + " 1",
            WRITE_QUANTA + " 64",
            WRITE_QUANTA + " 64",
            WRITE_QUANTA + " 0",
            WRITE_QUANTA + " 65",
            WRITE_QUANTA,
            WRITE_QUANTA + " 10",
            "no " + WRITE_QUANTA + " 10",
            "no " + WRITE_QUANTA + " 10",
            WRITE_QUANTA + " 10",
            "no " + WRITE_QUANTA + " 33",
            WRITE_QUANTA + " 10",
            "no " + WRITE_QUANTA,
            "no " + WRITE_QUANTA + " 0",
            "no " + WRITE_QUANTA + " 65",
            "no " + WRITE_QUANTA + " 1",
            WRITE_QUANTA + " 10",
            "no " + WRITE_QUANTA + " 64",
        ]
    )
    + top([WRITE_QUANTA + " 10", "no " + WRITE_QUANTA + " 10"]),
    # 10 is what an instance reads without the command.
    "read_quanta": both(
        [
            READ_QUANTA + " 5",
            READ_QUANTA + " 5",
            READ_QUANTA + " 6",
            READ_QUANTA + " 1",
            READ_QUANTA + " 10",
            READ_QUANTA + " 10",
            READ_QUANTA + " 0",
            READ_QUANTA + " 11",
            READ_QUANTA,
            READ_QUANTA + " 5",
            "no " + READ_QUANTA + " 5",
            "no " + READ_QUANTA + " 5",
            READ_QUANTA + " 5",
            "no " + READ_QUANTA + " 3",
            READ_QUANTA + " 5",
            "no " + READ_QUANTA,
            "no " + READ_QUANTA + " 0",
            "no " + READ_QUANTA + " 11",
            "no " + READ_QUANTA + " 1",
            READ_QUANTA + " 5",
            "no " + READ_QUANTA + " 10",
        ]
    )
    + top([READ_QUANTA + " 5", "no " + READ_QUANTA + " 5"]),
    # The outbound policy of a route reflector is off when r1 starts. A
    # change clears every peer of the instance outbound, which prints
    # nothing.
    "rr_outbound_policy": both(
        [
            RR_POLICY,
            RR_POLICY,
            "no " + RR_POLICY,
            "no " + RR_POLICY,
            RR_POLICY,
            "no " + RR_POLICY,
        ]
    )
    + top([RR_POLICY, "no " + RR_POLICY]),
    # The clear of an instance that has no peer.
    "rr_outbound_policy_no_peer": [(DEF, "no neighbor 192.0.2.2")]
    + each_changes(DEF)
    + [(RED, "no neighbor 192.0.2.6")]
    + each_changes(RED),
    # The clear of a view, which is found by its name: its first row makes
    # the view, the last one removes it, so the table ends where it
    # started.
    "rr_outbound_policy_view": [(VIEW, "neighbor 192.0.2.10 remote-as 65002")]
    + each_changes(VIEW)
    + each_changes(VIEW)
    + [(TOP, "no router bgp 65003 view BLUE")],
    # Keepalive and holdtime. A holdtime of 1 or 2 is refused, 3 is taken.
    # A keepalive above a third of the holdtime is cut to the third with a
    # text. 60 and 180 are what an instance has without the command. The
    # removal looks at none of its numbers.
    "timers": both(
        [
            TIMERS + " 10 30",
            TIMERS + " 10 30",
            TIMERS + " 20 60",
            TIMERS + " 0 0",
            TIMERS + " 65535 65535",
            TIMERS + " 21845 65535",
            TIMERS + " 0 3",
            TIMERS + " 1 3",
            TIMERS + " 2 3",
            TIMERS + " 10 1",
            TIMERS + " 10 2",
            TIMERS + " 0 2",
            TIMERS + " 10 0",
            TIMERS + " 11 30",
            TIMERS + " 65536 30",
            TIMERS + " 10 65536",
            TIMERS + " -1 30",
            TIMERS + " 10",
            TIMERS,
            TIMERS + " 60 180",
            TIMERS + " 60 180",
            TIMERS + " 10 30",
            "no " + TIMERS,
            "no " + TIMERS,
            TIMERS + " 10 30",
            "no " + TIMERS + " 10 30",
            TIMERS + " 10 30",
            "no " + TIMERS + " 99 999",
            TIMERS + " 10 30",
            "no " + TIMERS + " 10",
            "no " + TIMERS + " 65536 30",
            "no " + TIMERS + " 10 1",
            TIMERS + " 10 30",
            "no " + TIMERS + " 65535 0",
        ]
    )
    + top([TIMERS + " 10 30", "no " + TIMERS]),
    # The update delay of one instance and its establish wait, which may
    # not be the longer of the two and shows only when it is the shorter.
    # 0 is no update delay. The removal looks at none of its numbers.
    "update_delay": both(
        [
            DELAY + " 30",
            DELAY + " 30",
            DELAY + " 60",
            DELAY + " 0",
            DELAY + " 0",
            DELAY + " 3600",
            DELAY + " 3601",
            DELAY + " -1",
            DELAY,
            DELAY + " 30 20",
            DELAY + " 30 20",
            DELAY + " 30 30",
            DELAY + " 30 31",
            DELAY + " 30 1",
            DELAY + " 3600 3600",
            DELAY + " 30 0",
            DELAY + " 30 3601",
            DELAY + " 0 1",
            "no " + DELAY,
            "no " + DELAY,
            DELAY + " 30 20",
            "no " + DELAY + " 30",
            DELAY + " 30 20",
            "no " + DELAY + " 30 20",
            DELAY + " 30",
            "no " + DELAY + " 99 77",
            DELAY + " 30",
            "no " + DELAY + " 3601",
            "no " + DELAY + " 30 0",
            "no " + DELAY + " 30 3601",
            "no " + DELAY + " 3600 3600",
        ]
    )
    + top([DELAY + " 30", "no " + DELAY]),
    # The update delay given outside an instance. While it is set, an
    # instance takes no update delay of its own and gives none up. The
    # first one is refused while an instance has its own, with a line for
    # each such instance, and that comes before the establish wait is
    # looked at. The removal takes the update delay of every instance
    # with it. Inside an instance the session leaves the instance for
    # these commands. The last rows leave no update delay behind.
    "update_delay_global": top(
        [
            GLOBAL_DELAY + " 30",
            GLOBAL_DELAY + " 30",
            GLOBAL_DELAY + " 60",
            GLOBAL_DELAY + " 3600",
            GLOBAL_DELAY + " 3601",
            GLOBAL_DELAY + " -1",
            GLOBAL_DELAY,
            GLOBAL_DELAY + " 30 20",
            GLOBAL_DELAY + " 30 20",
            GLOBAL_DELAY + " 30 30",
            GLOBAL_DELAY + " 30 31",
            GLOBAL_DELAY + " 30 1",
            GLOBAL_DELAY + " 3600 3600",
            GLOBAL_DELAY + " 30 0",
            GLOBAL_DELAY + " 30 3601",
        ]
    )
    + [
        (DEF, DELAY + " 10"),
        (RED, DELAY + " 10 5"),
        (DEF, DELAY + " 10 11"),
        (DEF, "no " + DELAY),
        (RED, "no " + DELAY + " 30"),
    ]
    + top(
        [
            "no " + GLOBAL_DELAY,
            "no " + GLOBAL_DELAY,
            GLOBAL_DELAY + " 0",
            GLOBAL_DELAY + " 0",
            GLOBAL_DELAY + " 0 1",
            GLOBAL_DELAY + " 30 20",
            "no " + GLOBAL_DELAY + " 30",
            GLOBAL_DELAY + " 30 20",
            "no " + GLOBAL_DELAY + " 30 20",
            GLOBAL_DELAY + " 30",
            "no " + GLOBAL_DELAY + " 99 77",
            GLOBAL_DELAY + " 30",
            "no " + GLOBAL_DELAY + " 3601",
            "no " + GLOBAL_DELAY + " 30 0",
            "no " + GLOBAL_DELAY + " 3600 3600",
        ]
    )
    + [
        (RED, DELAY + " 20 5"),
        (TOP, GLOBAL_DELAY + " 30"),
        (DEF, DELAY + " 10"),
        (TOP, GLOBAL_DELAY + " 30"),
        (TOP, GLOBAL_DELAY + " 30 31"),
        (TOP, GLOBAL_DELAY + " 0"),
        (TOP, "no " + GLOBAL_DELAY),
        (TOP, GLOBAL_DELAY + " 30"),
        (DEF, GLOBAL_DELAY + " 40"),
        (RED, "no " + GLOBAL_DELAY),
        (DEF, DELAY + " 10"),
        (DEF, "no " + GLOBAL_DELAY),
        (TOP, "no " + GLOBAL_DELAY),
    ],
    # A neighbor is in IPv4 unicast by default when r1 starts, so there
    # the `no` form is the one that shows. Unicast and labeled unicast of
    # one address family do not go together: the second of the two is
    # answered with a text and success, and is not stored. The text names
    # IPv4 for IPv6 too. The removal asks nothing.
    "default_afi_safi": both(
        [DEFAULT_AF + " " + FAMILIES[0]]
        + ["no " + DEFAULT_AF + " " + FAMILIES[0]] * 2
        + [DEFAULT_AF + " " + FAMILIES[0]] * 2
        + [
            command
            for family in FAMILIES[1:]
            if "labeled" not in family
            for command in (
                DEFAULT_AF + " " + family,
                DEFAULT_AF + " " + family,
                "no " + DEFAULT_AF + " " + family,
                "no " + DEFAULT_AF + " " + family,
            )
        ]
        + [
            DEFAULT_AF + " ipv4-labeled-unicast",
            "no " + DEFAULT_AF + " ipv4-labeled-unicast",
            "no " + DEFAULT_AF + " ipv4-unicast",
            DEFAULT_AF + " ipv4-labeled-unicast",
            DEFAULT_AF + " ipv4-labeled-unicast",
            DEFAULT_AF + " ipv4-unicast",
            "no " + DEFAULT_AF + " ipv4-labeled-unicast",
            DEFAULT_AF + " ipv4-unicast",
            DEFAULT_AF + " ipv6-labeled-unicast",
            DEFAULT_AF + " ipv6-unicast",
            "no " + DEFAULT_AF + " ipv6-labeled-unicast",
            DEFAULT_AF + " ipv6-unicast",
            DEFAULT_AF + " ipv6-labeled-unicast",
            "no " + DEFAULT_AF + " ipv6-unicast",
            DEFAULT_AF + " ipv6-labeled-unicast",
            "no " + DEFAULT_AF + " ipv6-labeled-unicast",
            DEFAULT_AF + " ipv4-foo",
            DEFAULT_AF + " l2vpn-unicast",
            DEFAULT_AF,
            "no " + DEFAULT_AF,
        ]
    )
    + top([DEFAULT_AF + " ipv6-unicast", "no " + DEFAULT_AF + " ipv4-unicast"]),
    # The router advertisements for IPv6 are on when r1 starts: the `no`
    # form is the one that shows. Given outside an instance it is the
    # process that shows it, no instance does then, and the form without
    # `no` takes back what every instance had too. The last rows leave
    # them on.
    "ipv6_auto_ra": both(
        [
            "no " + AUTO_RA,
            "no " + AUTO_RA,
            AUTO_RA,
            AUTO_RA,
            "no " + AUTO_RA,
        ]
    )
    + [
        (TOP, "no " + AUTO_RA),
        (TOP, "no " + AUTO_RA),
        (DEF, AUTO_RA),
        (TOP, AUTO_RA),
        (TOP, AUTO_RA),
        (RED, "no " + AUTO_RA),
        (TOP, "no " + AUTO_RA),
        (RED, AUTO_RA),
        (TOP, AUTO_RA),
        (DEF, "no " + AUTO_RA),
        (TOP, AUTO_RA),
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
    """Every recorded table of this module starts from the same
    configuration: the one r1 starts with."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    if vty_recorder.recording():
        pytest.skip("the tables are being recorded")
    assert set(GLOBAL_STATE) <= set(TABLES)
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
