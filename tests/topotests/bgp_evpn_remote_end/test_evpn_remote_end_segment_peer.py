# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A leaf leaves a segment, or loses a MAC address on one, while zebra at another
leaf hears nothing of bgpd.

pe1 keeps the VTEPs of a remote segment for the time bgpd is away: its bgpd
was killed, or lives and lost its session. pe3 leaves the segment in that
time, so no bgpd ever takes its word back. Once bgpd has said all again, or
the time zebra keeps its state is over, pe2 alone is a VTEP of the segment
and frames are no more hashed to pe3. The mark that another leaf of a segment has
a MAC address goes with the last word of that leaf in the same way.

Topology: remote_end_common.py. Every test starts from the whole state with
bgpd running.
"""

import os
import signal
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from remote_end_common import (
    MACS,
    QUIET,
    begin,
    expect,
    group_of_hm,
    holds,
    restart_mode,
    segment,
    sessions_to_zebra,
    stale_time,
    start,
    start_bgpd,
    stop_bgpd,
    sync_mark,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]


@pytest.fixture(scope="module", name="tgen")
def fixture_tgen(request):
    yield from start(request.module)


@pytest.fixture(autouse=True)
def fixture_begin(tgen):  # pylint: disable=unused-argument
    begin()


def _pe3_leaves(tgen):
    tgen.gears["pe3"].cmd_raises("ip link set pe3-eth1 down")


def _pe2_alone():
    holds(
        lambda: (segment(), group_of_hm()),
        (["pe2"], ["pe2"]),
        "the segment at pe1",
        reads=3,
        count=40,
    )


def test_bgpd_is_killed(tgen):
    "pe3 leaves the segment while pe1 has no bgpd."
    stop_bgpd(signal.SIGKILL)
    _pe3_leaves(tgen)
    start_bgpd()
    _pe2_alone()


@pytest.mark.parametrize("mode", ["restarter", "helper"])
def test_session_is_lost(tgen, mode):
    """pe3 leaves the segment while pe1's bgpd has no session with zebra, bgpd
    with the mode of graceful restart given."""
    if mode == "helper":
        restart_mode("helper")
    else:
        stale_time(30)
    had = sessions_to_zebra(cut=True)
    assert had, "pe1's bgpd had no session with zebra"
    expect(sessions_to_zebra, 0, "sessions between bgpd and zebra", count=5)
    _pe3_leaves(tgen)
    expect(sessions_to_zebra, had, "sessions between bgpd and zebra")
    _pe2_alone()


@pytest.mark.parametrize("away", [False, True], ids=["bgpd-runs", "bgpd-away"])
def test_sync_mark_of_a_mac_that_left(tgen, away):
    """pe2 loses a MAC address of the segment it shares with pe1 while pe1 has
    bgpd, or has none: once pe1's own hold time of 10 seconds is over, pe1's MAC
    has no mark of a peer."""
    expect(sync_mark, True, "the mark of pe2 at pe1")
    if away:
        stop_bgpd(signal.SIGKILL)
    port = QUIET["m1"][1]
    tgen.gears["pe2"].cmd_raises("bridge fdb del %s dev %s master" % (MACS["m1"], port))
    if away:
        start_bgpd()
    holds(sync_mark, False, "the mark of pe2 at pe1", reads=3, count=90)
