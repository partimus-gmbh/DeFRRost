# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What one further group of configuration commands of a BGP instance
answers and changes, command by command: the commands of graceful restart
notes, the long-lived stale time, the remaining best path knobs, the
default capabilities, import-check, shutdown and two timers. The tables
are built and checked as test_bgp_core_api_instance.py says, on the
helpers of instance_tables.py. Their recorded files are under
vty_rows_restart_notes/, taken from the code before the commands were touched (pytest
option --vty-record) and never written by a comparing run.

Every table starts from the configuration r1 starts with and passes
alone. Every command runs in the default instance and in the instance of
a VRF. None of these commands is installed outside an instance. Each
instance has a neighbor, so a command that walks the peers has one to
walk. A table sees no capability message, no best path run, no route
announcement and no timer: the probe of the calls
(tests/bgpd/test_bgp_instance_cli_restart_notes.c) counts the calls of those
functions.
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

ROWS = os.path.join(CWD, "vty_rows_restart_notes")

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


LLGR = "bgp long-lived-graceful-restart stale-time"
MED = "bgp bestpath med"
BANDWIDTH = "bgp bestpath bandwidth"
VERSION = "bgp default software-version-capability"
SHUTDOWN = "bgp shutdown"
MESSAGE = "bgp shutdown message"
CONDADV = "bgp conditional-advertisement timer"
DEF_ORIGINATE = "bgp default-originate timer"

TABLES = {
    "gr_notification": on_off("bgp graceful-restart notification"),
    "hard_administrative_reset": on_off("bgp hard-administrative-reset"),
    "bestpath_aigp": on_off("bgp bestpath aigp"),
    "use_imported_attributes": on_off("bgp bestpath use-imported-attributes"),
    "prefer_mpls_over_srv6": on_off("bgp bestpath prefer-mpls-over-srv6"),
    "link_local_capability": on_off("bgp default link-local-capability"),
    "dynamic_capability": on_off("bgp default dynamic-capability"),
    "network_import_check": on_off("bgp network import-check"),
    "default_shutdown": on_off("bgp default shutdown"),
    "allow_martian_nexthop": on_off("bgp allow-martian-nexthop"),
    # A value: given twice, with another value, at both ends of the range
    # and one step outside it (refused by the parser), then the removal
    # without a number, with the stored one and with another one.
    "llgr_stale_time": both(
        [
            "no " + LLGR,
            LLGR + " 10",
            LLGR + " 10",
            LLGR + " 20",
            LLGR + " 1",
            LLGR + " 16777215",
            LLGR + " 0",
            LLGR + " 16777216",
            LLGR,
            "no " + LLGR,
            "no " + LLGR,
            LLGR + " 30",
            "no " + LLGR + " 30",
            LLGR + " 30",
            "no " + LLGR + " 99",
            "no " + LLGR + " 0",
        ]
    ),
    # Each keyword alone, both in either order, and the removal of one
    # keyword while the other stays. Without a keyword the parser refuses.
    "bestpath_med": both(
        [
            "no " + MED + " confed",
            MED + " confed",
            MED + " confed",
            MED + " missing-as-worst",
            MED + " missing-as-worst",
            "no " + MED + " confed",
            "no " + MED + " confed",
            "no " + MED + " missing-as-worst",
            MED + " confed missing-as-worst",
            "no " + MED + " missing-as-worst confed",
            MED + " missing-as-worst confed",
            "no " + MED + " confed missing-as-worst",
            "no " + MED + " confed missing-as-worst",
            MED,
            "no " + MED,
            MED + " confed confed",
        ]
    ),
    # Every keyword, each form twice, the removal without a keyword, with
    # the stored one and with another one.
    "bestpath_bandwidth": both(
        [
            "no " + BANDWIDTH,
            BANDWIDTH + " ignore",
            BANDWIDTH + " ignore",
            BANDWIDTH + " skip-missing",
            BANDWIDTH + " default-weight-for-missing",
            BANDWIDTH + " default-weight-for-missing",
            "no " + BANDWIDTH,
            "no " + BANDWIDTH,
            BANDWIDTH + " ignore",
            "no " + BANDWIDTH + " ignore",
            BANDWIDTH + " skip-missing",
            "no " + BANDWIDTH + " ignore",
            BANDWIDTH,
            BANDWIDTH + " ignored",
            "no " + BANDWIDTH + " ignored",
        ]
    ),
    # The two encodings are two flags: each form with and without the
    # keyword, and the removal of one while the other is set.
    "software_version_capability": both(
        [
            "no " + VERSION,
            VERSION,
            VERSION,
            "no " + VERSION + " latest-encoding",
            VERSION + " latest-encoding",
            VERSION + " latest-encoding",
            "no " + VERSION,
            "no " + VERSION,
            VERSION,
            "no " + VERSION + " latest-encoding",
            "no " + VERSION + " latest-encoding",
            "no " + VERSION,
            VERSION + " latest",
        ]
    ),
    # The message shuts the instance down. Given again it meets an
    # instance that is shut down already. `no bgp shutdown` belongs to
    # another module and is here to get back. 255 bytes is the longest
    # message. One more is refused: that row is in a table of
    # test_bgp_core_api_instance_process.py.
    "shutdown_message": both(
        [
            MESSAGE + " going down",
            MESSAGE + " going down",
            MESSAGE + " other words",
            "no " + SHUTDOWN,
            MESSAGE + " a  b   c",
            "no " + SHUTDOWN,
            MESSAGE + " " + "m" * 255,
            "no " + SHUTDOWN,
            MESSAGE + " " + "m" * 127 + " " + "n" * 127,
            "no " + SHUTDOWN,
            MESSAGE,
        ]
    ),
    # The removal needs a number too and stores the default whatever the
    # number is. At the default it returns before anything else.
    "condadv_timer": both(
        [
            "no " + CONDADV + " 60",
            "no " + CONDADV + " 30",
            CONDADV + " 30",
            CONDADV + " 30",
            CONDADV + " 100",
            CONDADV + " 5",
            CONDADV + " 240",
            CONDADV + " 4",
            CONDADV + " 241",
            CONDADV,
            "no " + CONDADV + " 30",
            "no " + CONDADV + " 30",
            CONDADV + " 60",
            CONDADV + " 45",
            "no " + CONDADV + " 45",
            CONDADV + " 45",
            "no " + CONDADV + " 4",
            "no " + CONDADV,
        ]
    ),
    # The removal needs a number too and stores 0 whatever the number is.
    "default_originate_timer": both(
        [
            "no " + DEF_ORIGINATE + " 10",
            DEF_ORIGINATE + " 10",
            DEF_ORIGINATE + " 10",
            DEF_ORIGINATE + " 20",
            DEF_ORIGINATE + " 0",
            DEF_ORIGINATE + " 65535",
            DEF_ORIGINATE + " 65536",
            DEF_ORIGINATE,
            "no " + DEF_ORIGINATE + " 20",
            "no " + DEF_ORIGINATE + " 20",
            DEF_ORIGINATE + " 5",
            DEF_ORIGINATE + " 30",
            "no " + DEF_ORIGINATE + " 30",
            DEF_ORIGINATE + " 30",
            "no " + DEF_ORIGINATE + " 0",
            "no " + DEF_ORIGINATE + " 65536",
            "no " + DEF_ORIGINATE,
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
