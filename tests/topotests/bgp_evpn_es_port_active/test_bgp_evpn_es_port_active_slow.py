#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A port-active segment and a host that asks for LACP at the slow rate, one frame each 30 s
and 90 s until it gives a partner up. The port changes its leaf as quickly as with the
fast rate all the same: the host does not go on sending to a leaf that does not serve.
"""

import os
import signal
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib.topogen import get_topogen
from port_active import (
    Stream,
    as_before,
    configured,
    forwards,
    host_uses,
    lab,
    one_serves,
    signalled,
    start_daemons,
    within,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

HOW = "lacp"
# a new forwarder waits 3 s, a session has its hold time. Below one frame of the slow rate
SOON = 20


@pytest.fixture(scope="module", name="tgen")
def fixture_tgen(request):
    "Setup/Teardown the environment"
    tgen = lab(request.module.__name__, HOW, rate="slow")
    yield tgen
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def quiet(tgen):
    "leaf1 serves in front of the case, and what the case changed is as before behind it."
    # LACP_Timeout, the second bit of what the host says, is not set
    path = "/sys/class/net/hm-eth0/bonding_slave/ad_actor_oper_port_state"
    state = int(tgen.net["hm"].cmd_raises("cat " + path))
    assert not state & 2, "the host asks for the fast rate: %#x" % state
    yield from as_before(HOW)


def test_a_better_preference(record_property):
    "leaf2 gets the port, and leaf1 has it back."
    for preference, server in ((300, "leaf2"), (None, "leaf1")):
        with Stream(20) as stream:
            configured("leaf2", preference=preference)
            within(SOON, lambda to=server: one_serves(to, HOW), server + " serves")
        stream.check(record_property, "preference, to " + server, 12, server)


@pytest.mark.parametrize("sig", (signal.SIGKILL, signal.SIGSTOP))
def test_bgpd_is_gone(record_property, sig):
    "It is killed or stands: leaf1 closes and tells the host."
    try:
        with Stream(30) as stream:
            assert signalled("leaf1", "bgpd", sig)
            within(SOON, lambda: one_serves("leaf2", HOW, False), "leaf2 serves")
    finally:
        if sig == signal.SIGSTOP:
            signalled("leaf1", "bgpd", signal.SIGCONT)
    stream.check(record_property, "bgpd " + signal.Signals(sig).name, 20, "leaf2")
    # behind the case each daemon is asked for something, before any fixture ends
    if sig == signal.SIGKILL:
        start_daemons("leaf1", "bgpd")


def test_zebra_ends_where_it_serves():
    "It leaves the sign behind, and the host hears of it before the next slow frame."
    assert signalled("leaf1", "zebra", signal.SIGINT)
    within(SOON, lambda: None if "leaf1" not in host_uses() else "used", "the sign")
    start_daemons("leaf1", "zebra")


def test_isolated(record_property):
    "leaf1 hears none of the others: the host leaves it."
    with Stream(30) as stream:
        get_topogen().net["leaf1"].cmd_raises("ip link set leaf1-eth0 down")
        within(SOON, lambda: one_serves("leaf2", HOW, False), "leaf2 serves")
        assert not forwards("leaf1")
    stream.check(record_property, "isolated", 20, "leaf2")


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
