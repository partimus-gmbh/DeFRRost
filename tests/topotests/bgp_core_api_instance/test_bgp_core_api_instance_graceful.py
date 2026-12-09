# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What the commands of graceful restart and of graceful shutdown answer and
change: the mode of graceful restart and its removal, the mode that
disables it, the three times, the forwarding state bit, and graceful
shutdown. The tables are built and checked as the ones of
test_bgp_core_api_instance.py (instance_tables.py, lib/vty_recorder.py),
their recorded files are under vty_rows_graceful/.

Every one of these commands is installed twice: in an instance and
outside of any (the configuration mode). Given outside, a command writes
a value of the process and then walks every instance. So each table gives
its commands in the default instance, in the instance of the VRF and
outside, and the tables of the modes also mix the two: a mode of the
process against the mode of an instance, a walk whose first or last
instance has nothing to do, a walk over no instance at all and a walk
that meets a view.

The VRF of r1 has no device, so its instance cannot tell zebra anything:
a command that has to tell zebra about that instance says so, and is the
one failure of a message that a table can show.

A table that changes a value of the process takes it back in its own last
rows, and one that removes the instances makes them anew: the baseline of
the suite puts back the two instances and nothing else.

A table sees no call. The probe (tests/bgpd/test_bgp_instance_cli_graceful.c)
has the calls, their order and what a command had printed at each.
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

ROWS = os.path.join(CWD, "vty_rows_graceful")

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

# Outside of any instance.
TOP = []
VIEW = ["router bgp 65003 view BLUE"]

GR = "bgp graceful-restart"
GR_DISABLE = "bgp graceful-restart-disable"
STALEPATH = "bgp graceful-restart stalepath-time"
RESTART = "bgp graceful-restart restart-time"
DEFER = "bgp graceful-restart select-defer-time"
PRESERVE = "bgp graceful-restart preserve-fw-state"
GSHUT = "bgp graceful-shutdown"


def no(command):
    "The removal of command."
    return "no " + command


def each(contexts, commands):
    "The commands in the first context, then in the next."
    return [(context, command) for context in contexts for command in commands]


def time_steps(command, low, high, default):
    """The steps of one of the three times: its range is low to high, an
    instance holds default without the command."""
    forms = [
        "%s %d" % (command, low),
        "%s %d" % (command, low),
        "%s %d" % (command, high),
        "%s %d" % (command, default),
        "%s 100" % command,
        # one step outside the range at each end, and no number
        "%s %d" % (command, low - 1),
        "%s %d" % (command, high + 1),
        command,
        # the value is still 100: the removal with and without a number,
        # whatever the number is, and refused for one outside the range
        no(command),
        no(command),
        "%s 100" % command,
        "%s 100" % no(command),
        "%s 100" % command,
        "%s 99" % no(command),
        "%s 100" % command,
        "%s %d" % (no(command), high + 1),
        "%s %d" % (no(command), low),
        "%s %d" % (command, high),
        "%s %d" % (no(command), high),
    ]
    return each([DEF, RED, TOP], forms) + [
        # an instance has a time of its own, then the process gets one: it
        # goes to every instance, and its removal leaves none of the two
        (DEF, "%s 100" % command),
        (TOP, "%s 200" % command),
        (RED, "%s 300" % command),
        (TOP, "%s 200" % command),
        (TOP, no(command)),
        # the time of the process, then its removal in one instance
        (TOP, "%s 200" % command),
        (DEF, no(command)),
        (TOP, no(command)),
    ]


# Make the two instances anew after a table removed them.
INSTANCES_AGAIN = [
    (DEF, "bgp router-id 10.0.0.1"),
    (DEF, "neighbor 192.0.2.2 remote-as 65002"),
    (RED, "bgp router-id 10.0.0.1"),
    (RED, "neighbor 192.0.2.6 remote-as 65002"),
]

TABLES = {
    # The four commands of the mode in one instance, each also where it
    # has nothing to do. The neighbor of each instance takes the mode of
    # its instance. In the VRF the commands that have to tell zebra fail.
    "gr_mode_instance": each(
        [DEF, RED],
        [
            GR,
            GR,
            GR_DISABLE,
            GR_DISABLE,
            no(GR),
            no(GR_DISABLE),
            no(GR_DISABLE),
            no(GR),
            GR_DISABLE,
            GR,
            no(GR_DISABLE),
            no(GR),
            no(GR),
        ],
    ),
    # The same in an instance that has no neighbor: nothing restarts
    # gracefully, so zebra is told nothing, also not for the VRF.
    "gr_mode_no_peer": [(DEF, "no neighbor 192.0.2.2")]
    + each([DEF], [GR, GR, no(GR), GR_DISABLE, no(GR_DISABLE)])
    + [(RED, "no neighbor 192.0.2.6")]
    + each([RED], [GR, GR, no(GR), GR_DISABLE, no(GR_DISABLE)]),
    # The mode given outside an instance: each form twice, each removal
    # also where the other mode is the one of the process, and one mode
    # given over the other. The VRF is the last instance of the walk.
    "gr_mode_process": each(
        [TOP],
        [
            GR,
            GR,
            no(GR_DISABLE),
            GR_DISABLE,
            GR_DISABLE,
            no(GR),
            GR,
            GR_DISABLE,
            no(GR_DISABLE),
            no(GR_DISABLE),
            no(GR),
            GR,
            no(GR),
            no(GR),
        ],
    ),
    # An instance has a mode of its own: the process takes none, whichever
    # instance it is and whichever of the two modes, and a removal has
    # nothing to remove.
    "gr_mode_process_refused": [
        (DEF, GR),
        (TOP, GR),
        (TOP, GR_DISABLE),
        (TOP, no(GR)),
        (TOP, no(GR_DISABLE)),
        (RED, GR_DISABLE),
        (TOP, GR),
        (TOP, GR_DISABLE),
        (DEF, no(GR)),
        (TOP, GR),
        (TOP, GR_DISABLE),
        (RED, no(GR_DISABLE)),
    ],
    # The process has a mode and an instance gets another one by its own
    # command, which is not refused. The removal of the mode of the
    # process then has nothing to do in that instance and says so as a
    # failure: once in the first instance of the walk and once in the last.
    "gr_mode_process_then_instance": [
        (TOP, GR_DISABLE),
        (DEF, GR),
        (TOP, no(GR_DISABLE)),
        (DEF, no(GR)),
        (TOP, GR),
        (RED, GR_DISABLE),
        (TOP, no(GR)),
        (RED, no(GR_DISABLE)),
        # the instance asks for the mode the process has
        (TOP, GR_DISABLE),
        (DEF, GR_DISABLE),
        (RED, no(GR_DISABLE)),
        (TOP, no(GR_DISABLE)),
    ],
    # The walk of the instances meets a view.
    "gr_mode_view": [
        (VIEW, "neighbor 192.0.2.10 remote-as 65002"),
        (VIEW, GR),
        (VIEW, GR),
        (VIEW, no(GR)),
        (VIEW, GR_DISABLE),
        (VIEW, no(GR_DISABLE)),
        (TOP, GR),
        (TOP, no(GR)),
        (TOP, GR_DISABLE),
        (TOP, no(GR_DISABLE)),
        (TOP, "no router bgp 65003 view BLUE"),
    ],
    # No instance at all: the commands given outside walk nothing. The
    # table removes both instances and makes them anew.
    "no_instance": [
        (TOP, "no router bgp 65001 vrf RED"),
        (TOP, "no router bgp 65001"),
        (TOP, GR),
        (TOP, GR),
        (TOP, no(GR)),
        (TOP, GR_DISABLE),
        (TOP, no(GR_DISABLE)),
        (TOP, GSHUT),
        (TOP, GSHUT),
        (TOP, no(GSHUT)),
        (TOP, PRESERVE),
        (TOP, no(PRESERVE)),
        (TOP, RESTART + " 100"),
        (TOP, no(RESTART)),
        (TOP, STALEPATH + " 100"),
        (TOP, no(STALEPATH)),
        (TOP, DEFER + " 100"),
        (TOP, no(DEFER)),
    ]
    + INSTANCES_AGAIN,
    "gr_stalepath_time": time_steps(STALEPATH, 1, 4095, 360),
    "gr_restart_time": time_steps(RESTART, 0, 4095, 120),
    # 0 switches the deferral off, which an instance marks by a flag.
    "gr_select_defer_time": time_steps(DEFER, 0, 3600, 120),
    "gr_preserve_fw_state": each(
        [DEF, RED, TOP], [PRESERVE, PRESERVE, no(PRESERVE), no(PRESERVE)]
    )
    + [
        # the bit of an instance, then the bit of the process, whose
        # removal takes both
        (DEF, PRESERVE),
        (TOP, PRESERVE),
        (TOP, no(PRESERVE)),
        # the bit of the process, then its removal in one instance
        (TOP, PRESERVE),
        (RED, no(PRESERVE)),
        (TOP, no(PRESERVE)),
    ],
    # Graceful shutdown in an instance and outside. Each of the two
    # refuses while the other is there, with a result code of its own.
    "graceful_shutdown": each([DEF, RED, TOP], [GSHUT, GSHUT, no(GSHUT), no(GSHUT)])
    + [
        (TOP, GSHUT),
        (DEF, GSHUT),
        (DEF, no(GSHUT)),
        (RED, GSHUT),
        (RED, no(GSHUT)),
        (TOP, no(GSHUT)),
        (RED, GSHUT),
        (TOP, GSHUT),
        (DEF, GSHUT),
        (TOP, GSHUT),
        # the removal outside has nothing to remove and leaves the two
        (TOP, no(GSHUT)),
        (RED, no(GSHUT)),
        (TOP, GSHUT),
        (DEF, no(GSHUT)),
    ],
    # The same with a view, which the clear finds by its name.
    "graceful_shutdown_view": [
        (VIEW, "neighbor 192.0.2.10 remote-as 65002"),
        (VIEW, GSHUT),
        (VIEW, GSHUT),
        (TOP, GSHUT),
        (VIEW, no(GSHUT)),
        (VIEW, no(GSHUT)),
        (TOP, GSHUT),
        (VIEW, GSHUT),
        (TOP, no(GSHUT)),
        (TOP, "no router bgp 65003 view BLUE"),
    ],
}

# Graceful shutdown while r1 has a session with r2 that can do no soft
# clear inbound: the clear that the command ends with says so, once per
# command that clears, in an instance and outside. The instance of the VRF
# has its neighbor without a session next to it.
SESSION = "graceful_shutdown_session"
SESSION_STEPS = [
    (DEF, GSHUT),
    (DEF, GSHUT),
    (DEF, no(GSHUT)),
    (DEF, no(GSHUT)),
    (TOP, GSHUT),
    (TOP, GSHUT),
    (DEF, GSHUT),
    (TOP, no(GSHUT)),
    (TOP, no(GSHUT)),
    (RED, GSHUT),
    (RED, no(GSHUT)),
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


def test_graceful_shutdown_with_a_session(tgen):
    """The table of graceful shutdown while r1 has a session with r2. r1
    gets its address for it and loses it afterwards, so the tables of the
    other tests see no session whenever they run."""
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
