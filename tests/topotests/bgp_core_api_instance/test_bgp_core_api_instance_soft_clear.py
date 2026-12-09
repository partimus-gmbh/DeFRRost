# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What the commands of a BGP instance answer and change that store a value
and then clear every peer of the instance softly, in every address
family: the cluster-id, client-to-client reflection, the default local
preference and the connected check of eBGP. The tables are built and
checked as the ones of test_bgp_core_api_instance.py (instance_tables.py,
lib/vty_recorder.py), their recorded files are under vty_rows_soft_clear/.

The soft clear is the part these commands share, so the tables give it
every kind of instance and of peer:

- the default instance and the instance of a VRF, each with the neighbor
  of r1/frr.conf, which never comes up: r1 has no address on its link,
- an instance whose neighbor was removed (soft_clear_no_peer),
- a view (soft_clear_view), which the clear finds by its name as it finds
  the instance of a VRF. The table makes the view and removes it,
- a neighbor with a session (soft_clear_session). r2 is that neighbor. It
  sends no capabilities, so r1 can ask it for no route refresh, and r1
  keeps no copy of what it received: a soft clear inbound has nothing to
  work with and says so, once per command that clears. That text is the
  one text a soft clear of all peers prints.

None of the commands is installed outside an instance. A table sees no
call of the clear: the probe (tests/bgpd/test_bgp_instance_cli_soft_clear.c) counts
the calls per peer and address family.
"""

import functools
import os
import sys

import pytest
from lib import topotest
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
    to_baseline,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.skip(
        reason="tests a classic BGP command that is gone: the recorded vty answers of the classic instance commands"
    ),
]

ROWS = os.path.join(CWD, "vty_rows_soft_clear")

# The configuration tree of bgpd when r1 had started.
STARTED = {}

# The neighbor of r1's default instance. It sends no capabilities and tries
# again every second, so the session is there soon after r1 got its address.
R2_CONFIG = """\
interface r2-eth0
 ip address 192.0.2.2/24
!
router bgp 65002
 bgp router-id 10.0.0.2
 no bgp ebgp-requires-policy
 neighbor 192.0.2.1 remote-as 65001
 neighbor 192.0.2.1 dont-capability-negotiate
 neighbor 192.0.2.1 timers connect 1
exit
"""
R1_ADDRESS = "192.0.2.1/24 dev r1-eth0"

VIEW = ["router bgp 65003 view BLUE"]

CLUSTER = "bgp cluster-id"
REFLECTION = "bgp client-to-client reflection"
LOCAL_PREF = "bgp default local-preference"
CONNECTED = "bgp disable-ebgp-connected-route-check"


def both(commands):
    "The commands in the default instance and then in the instance of the VRF."
    return [(context, command) for context in (DEF, RED) for command in commands]


def each_changes(instance):
    """In instance, one command of each kind that changes its value and so
    clears, and the form that takes the value back."""
    commands = [
        CLUSTER + " 10.0.0.9",
        "no " + CLUSTER,
        "no " + REFLECTION,
        REFLECTION,
        LOCAL_PREF + " 200",
        "no " + LOCAL_PREF,
        CONNECTED,
        "no " + CONNECTED,
    ]
    return [(instance, command) for command in commands]


TABLES = {
    # The number is an address written as one number. Both ends of its
    # range are taken. One step outside it at each end and an address that
    # is none are refused by the parser. The removal takes any value and
    # removes the one that is set.
    "cluster_id": both(
        [
            CLUSTER + " 10.0.0.9",
            CLUSTER + " 10.0.0.9",
            CLUSTER + " 10.0.0.10",
            CLUSTER + " 1",
            CLUSTER + " 4294967295",
            CLUSTER + " 0.0.0.0",
            CLUSTER + " 0",
            CLUSTER + " 4294967296",
            CLUSTER + " 10.0.0.256",
            CLUSTER,
            "no " + CLUSTER,
            "no " + CLUSTER,
            CLUSTER + " 10.0.0.9",
            "no " + CLUSTER + " 10.0.0.9",
            CLUSTER + " 10.0.0.9",
            "no " + CLUSTER + " 77",
            CLUSTER + " 10.0.0.9",
            "no " + CLUSTER + " 0",
            "no " + CLUSTER + " 10.0.0.256",
        ]
    ),
    # All zero as the first cluster-id of an instance: the value is the one
    # that is there, and the cluster-id shows from then on. Then two
    # numbers that the parser takes and the command itself refuses, one
    # with a leading zero that it takes, and the removal.
    "cluster_id_more": both(
        [
            CLUSTER + " 0.0.0.0",
            CLUSTER + " 0.0.0.0",
            CLUSTER + " +1",
            CLUSTER + " 08",
            CLUSTER + " 010",
            "no " + CLUSTER,
        ]
    ),
    # Reflection is on when r1 starts: the `no` form is the one that shows.
    "client_to_client": both(
        [
            REFLECTION,
            "no " + REFLECTION,
            "no " + REFLECTION,
            REFLECTION,
            REFLECTION,
            "no " + REFLECTION,
        ]
    ),
    # 100 is the default and does not show.
    "default_local_preference": both(
        [
            LOCAL_PREF + " 200",
            LOCAL_PREF + " 200",
            LOCAL_PREF + " 300",
            LOCAL_PREF + " 0",
            LOCAL_PREF + " 4294967295",
            LOCAL_PREF + " 100",
            LOCAL_PREF + " 100",
            LOCAL_PREF + " 4294967296",
            LOCAL_PREF + " -1",
            LOCAL_PREF,
            "no " + LOCAL_PREF,
            LOCAL_PREF + " 200",
            "no " + LOCAL_PREF,
            "no " + LOCAL_PREF,
            LOCAL_PREF + " 200",
            "no " + LOCAL_PREF + " 200",
            LOCAL_PREF + " 200",
            "no " + LOCAL_PREF + " 999",
            LOCAL_PREF + " 200",
            "no " + LOCAL_PREF + " 4294967296",
        ]
    ),
    "connected_route_check": both(
        [
            CONNECTED,
            CONNECTED,
            "no " + CONNECTED,
            "no " + CONNECTED,
            CONNECTED,
        ]
    ),
    # The clear of an instance that has no peer.
    "soft_clear_no_peer": [(DEF, "no neighbor 192.0.2.2")]
    + each_changes(DEF)
    + [(RED, "no neighbor 192.0.2.6")]
    + each_changes(RED),
    # The clear of a view: its first row makes the view, the last one
    # removes it, so the table ends where it started.
    "soft_clear_view": [(VIEW, "neighbor 192.0.2.10 remote-as 65002")]
    + each_changes(VIEW)
    + [([], "no router bgp 65003 view BLUE")],
}

# The clear of a peer with a session that can do no soft clear inbound: the
# commands that clear inbound say so when they change their value and say
# nothing when they do not. The commands that clear outbound say nothing.
# The instance of the VRF has its neighbor without a session next to it.
SESSION = "soft_clear_session"
SESSION_STEPS = [
    (DEF, LOCAL_PREF + " 200"),
    (DEF, LOCAL_PREF + " 200"),
    (DEF, LOCAL_PREF + " 300"),
    (DEF, "no " + LOCAL_PREF),
    (DEF, "no " + LOCAL_PREF),
    (DEF, CONNECTED),
    (DEF, CONNECTED),
    (DEF, "no " + CONNECTED),
    (DEF, "no " + CONNECTED),
    (DEF, CLUSTER + " 10.0.0.9"),
    (DEF, "no " + CLUSTER),
    (DEF, "no " + REFLECTION),
    (DEF, REFLECTION),
    (RED, LOCAL_PREF + " 200"),
    (RED, CONNECTED),
]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"

    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config()
    # r2 is this module's alone: its configuration is written here
    r2_config = os.path.join(tgen.logdir, "r2-frr.conf")
    with open(r2_config, "w", encoding="utf-8") as conf:
        conf.write(R2_CONFIG)
    tgen.gears["r2"].load_frr_config(r2_config)
    tgen.start_router()
    STARTED["tree"] = observe(tgen.gears["r1"])
    yield tgen
    tgen.stop_topology()


def test_tables_start_alike(tgen):
    "Every recorded table of this module starts from the configuration r1 starts with."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    if vty_recorder.recording():
        pytest.skip("the tables are being recorded")
    other = tables_with_another_start(ROWS, set(TABLES) | {SESSION}, STARTED["tree"])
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


def session_state(r1):
    "The state of r1's session with r2, None before r1 knows the neighbor."
    neighbors = r1.vtysh_cmd("show bgp neighbors 192.0.2.2 json", isjson=True)
    return neighbors.get("192.0.2.2", {}).get("bgpState")


def test_session_without_soft_clear_inbound(tgen):
    """The table of the commands while r1 has a session with r2. r1 gets its
    address for it and loses it afterwards, so the tables of the other
    tests see no session whenever they run."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip address add " + R1_ADDRESS)
    try:
        to_baseline(r1, STARTED["tree"])
        state = functools.partial(session_state, r1)
        _, got = topotest.run_and_expect(state, "Established", count=60, wait=1)
        assert got == "Established", got
        bad = vty_recorder.check_table(
            r1,
            SESSION_STEPS,
            os.path.join(ROWS, SESSION + ".json"),
            tgen.logdir,
            vty_recorder.recording(),
        )
        # the session was there for every row
        assert session_state(r1) == "Established"
        established = r1.vtysh_cmd("show bgp neighbors 192.0.2.2 json", isjson=True)[
            "192.0.2.2"
        ]["connectionsEstablished"]
        assert established == 1, established
    finally:
        r1.cmd_raises("ip address del " + R1_ADDRESS)
    assert not bad, "\n".join(bad)
