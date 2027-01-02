# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The session between bgpd and zebra breaks while both live on, and bgpd
connects again. pe1 ends with what is there: what was withdrawn while there was
no session is gone, everything else is kept or comes again. With graceful
restart pe1 also has it all the time in between, and what nobody told again
goes at the end of zebra's stale time, 30 seconds here. Without it zebra has
nothing until the session is back.

Topology: remote_end_common.py. Every test starts from the whole state.
"""

import functools
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from remote_end_common import (
    ALL_ARRIVE,
    FAR,
    FAR_VTEPS,
    NOTHING,
    ROUTED,
    arrived,
    begin,
    expect,
    frames,
    group_of_hm,
    holds,
    keeps,
    leaves,
    remote,
    restart_mode,
    routed_to_hm,
    segment,
    sessions_to_zebra,
    stale_time,
    start,
    told,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]


@pytest.fixture(scope="module", name="tgen")
def fixture_tgen(request):
    yield from start(request.module)


@pytest.fixture(autouse=True)
def fixture_begin(tgen):  # pylint: disable=unused-argument
    begin()


MODES = pytest.mark.parametrize("mode", ["restarter", "helper"])


def _cut(mode):
    "pe1's bgpd has graceful restart as mode says and loses its session"
    if mode == "helper":
        restart_mode("helper")
    else:
        stale_time(30)
    had = sessions_to_zebra(cut=True)
    assert had, "pe1's bgpd had no session with zebra"
    expect(sessions_to_zebra, 0, "sessions between bgpd and zebra", count=5)
    return had


def _back(had):
    expect(sessions_to_zebra, had, "sessions between bgpd and zebra")


@MODES
def test_state_over_a_broken_session(mode):
    "Nothing else changes: pe1 has everything again, or all the time."
    had = _cut(mode)
    if mode == "restarter":
        keeps(told, remote(), "pe1 without the session", reads=3)
    else:
        expect(told, NOTHING, "pe1 without the session", count=5)
    _back(had)
    holds(told, remote(), "pe1 with the session back", reads=20, count=30)
    holds(segment, ["pe2", "pe3"], "the segment at pe1")
    holds(group_of_hm, ["pe2", "pe3"], "the next hop group of hm")
    holds(routed_to_hm, ROUTED, "the way to hm in the tenant")
    expect(frames, ALL_ARRIVE, "frames of h1")
    expect(functools.partial(arrived, "hm", "hr"), 3, "packets of hr at hm")


@MODES
@pytest.mark.parametrize("what", ["h4", "m2", "pe4"], ids=["host", "mac", "vtep"])
def test_withdrawn_without_a_session(mode, what):
    "A host, a MAC address or a VTEP leaves while there is no session."
    gone = {what} | ({"h4"} if what == "pe4" else set())
    had = _cut(mode)
    leaves(what)
    _back(had)
    holds(
        told,
        remote(
            [host for host in FAR if host not in gone],
            [vtep for vtep in FAR_VTEPS if vtep not in gone],
        ),
        "pe1 after %s left" % what,
        reads=3,
        count=35,
    )


@MODES
def test_segment_peer_leaves_without_a_session(tgen, mode):
    "pe3 leaves the segment while there is no session."
    had = _cut(mode)
    tgen.gears["pe3"].cmd_raises("ip link set pe3-eth1 down")
    _back(had)
    holds(
        lambda: (segment(), group_of_hm()),
        (["pe2"], ["pe2"]),
        "the segment at pe1",
        reads=3,
        count=40,
    )
