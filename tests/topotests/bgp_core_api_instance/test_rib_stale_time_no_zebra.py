# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The warning of `no bgp graceful-restart rib-stale-time`: bgpd writes the
default timer and then tells zebra. Without a connection to zebra the
command returns CMD_WARNING, and the timer is the default all the same.
The recorded table holds both: the code of the warning and the line that
left the configuration in the same row. A second table holds the same for
the form that sets the timer.

The table starts from the configuration r1 starts with, as every table
of the suite does (test_tables_start_alike in
test_bgp_core_api_instance.py compares the recorded starts).
"""

import functools
import os
import sys

import pytest
from lib import topotest, vty_recorder
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from instance_tables import DEF, RED, assert_baseline, observe

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.skip(
        reason="tests a classic BGP command that is gone: the recorded vty answers of the classic instance commands"
    ),
]

SET = "bgp graceful-restart rib-stale-time 120"
UNSET = "no bgp graceful-restart rib-stale-time"

NO_ZEBRA = [
    (DEF, UNSET),
    (DEF, UNSET),
    (DEF, SET),
    (DEF, UNSET + " 120"),
    (RED, SET),
    (RED, UNSET),
    (RED, UNSET),
    ([], UNSET),
]

# The form that sets the timer: it stores its value and warns all the same,
# given twice, with another value, in both instances and outside one.
SET_NO_ZEBRA = [
    (DEF, SET),
    (DEF, SET),
    (DEF, "bgp graceful-restart rib-stale-time 600"),
    (RED, "bgp graceful-restart rib-stale-time 600"),
    (RED, "bgp graceful-restart rib-stale-time 600"),
    ([], SET),
    (DEF, UNSET),
    (RED, UNSET),
]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"

    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        router.load_frr_config()
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def set_code(r1):
    """The result code bgpd gives for setting the timer of the default
    instance. The timer is taken back at once, which stores the default
    whatever zebra says, so the configuration is as before."""
    lines = ["enable", "configure terminal"] + DEF + [SET, UNSET]
    return vty_recorder.Recorder(r1).run(lines)[-2].code


def test_unset_warns_after_the_write_without_zebra(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    started = observe(r1)
    assert set_code(r1) == vty_recorder.CMD_SUCCESS
    r1.net.killRouterDaemons(["zebra"])
    # bgpd has seen the end of its zebra session once the set form warns
    _, code = topotest.run_and_expect(
        functools.partial(set_code, r1), vty_recorder.CMD_WARNING, count=30, wait=1
    )
    assert code == vty_recorder.CMD_WARNING, code
    assert_baseline(r1, started)
    bad = vty_recorder.check_table(
        r1,
        NO_ZEBRA,
        os.path.join(CWD, "vty_rows", "rib_stale_time_no_zebra.json"),
        tgen.logdir,
        vty_recorder.recording(),
    )
    assert not bad, "\n".join(bad)

    # The table of the form that sets the timer, from the same start. It is
    # in this test because a test that starts without zebra fails for that.
    assert_baseline(r1, started)
    bad = vty_recorder.check_table(
        r1,
        SET_NO_ZEBRA,
        os.path.join(CWD, "vty_rows", "rib_stale_time_set_no_zebra.json"),
        tgen.logdir,
        vty_recorder.recording(),
    )
    assert not bad, "\n".join(bad)
