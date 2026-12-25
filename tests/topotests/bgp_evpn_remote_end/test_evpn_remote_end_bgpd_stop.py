# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A bgpd that ends. With graceful restart zebra keeps all that a killed bgpd told
it until bgpd is back: the VTEPs of the segments, the next hops and router MACs
of the tenant, its routes and the remote MAC addresses, so frames and packets
go on. Without graceful restart zebra takes all of it away when the session
closes.

bgpd ends by SIGTERM, as a service stop ends it, and by SIGKILL. What it takes
back from zebra itself at a SIGTERM with graceful restart is not looked at.

Topology: remote_end_common.py. Every test starts from the whole state with
bgpd running.
"""

import functools
import os
import signal
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from remote_end_common import (
    ALL_ARRIVE,
    NONE_ARRIVES,
    NOTHING,
    PREFIXES,
    ROUTED,
    arrived,
    begin,
    expect,
    frames,
    group_of_hm,
    holds,
    keeps,
    remote,
    restart_mode,
    routed_to_hm,
    segment,
    start,
    start_bgpd,
    stop_bgpd,
    sync_mark,
    tenant_routes,
    told,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]


@pytest.fixture(scope="module", name="tgen")
def fixture_tgen(request):
    yield from start(request.module)


@pytest.fixture(autouse=True)
def fixture_begin(tgen):  # pylint: disable=unused-argument
    begin()


KEPT = {
    "told": (told, remote()),
    "segment": (segment, ["pe2", "pe3"]),
    "group": (group_of_hm, ["pe2", "pe3"]),
    "routed": (routed_to_hm, ROUTED),
    "tenant": (tenant_routes, list(PREFIXES)),
    "frames": (frames, ALL_ARRIVE),
    "frames-to-segment": (functools.partial(arrived, "hm"), 3),
    "packets-to-segment": (functools.partial(arrived, "hm", "hr"), 3),
    "sync-mark": (sync_mark, True),
}


# when bgpd is back, the routes of a tenant wait for the end of its restart:
# what comes of that wait is bgp_evpn_gr's to test
TENANT = ("routed", "tenant", "packets-to-segment")


# what stays also when bgpd ends by itself
STAYS = ("frames", "sync-mark")


@pytest.mark.parametrize(
    "sig,what",
    [pytest.param(signal.SIGTERM, what, id="term-" + what) for what in STAYS]
    + [pytest.param(signal.SIGKILL, what, id="kill-" + what) for what in KEPT],
)
def test_kept_with_graceful_restart(sig, what):
    "bgpd has ended and is not back: pe1 has what it had, look after look."
    look, want = KEPT[what]
    stop_bgpd(sig)
    try:
        keeps(look, want, "pe1 without its bgpd")
    finally:
        start_bgpd()
    if what not in TENANT:
        holds(look, want, "pe1 with its bgpd back", count=30)


@pytest.mark.parametrize("sig", [signal.SIGTERM, signal.SIGKILL], ids=["term", "kill"])
def test_segment_peer_leaves_meanwhile(tgen, sig):
    """pe3 leaves the segment while bgpd is not there: once bgpd is back
    and the time zebra keeps its state is over, pe2 alone is a VTEP of it."""
    stop_bgpd(sig)
    tgen.gears["pe3"].cmd_raises("ip link set pe3-eth1 down")
    start_bgpd()
    holds(
        lambda: (segment(), group_of_hm()),
        (["pe2"], ["pe2"]),
        "the segment at pe1",
        reads=3,
        count=40,
    )


GONE = {
    "told": (told, NOTHING),
    "segment": (segment, []),
    "routed": (routed_to_hm, {"route": 0, "neighbors": [], "router MACs": []}),
    "tenant": (tenant_routes, []),
    "frames": (frames, NONE_ARRIVES),
    "frames-to-segment": (functools.partial(arrived, "hm"), 0),
    "packets-to-segment": (functools.partial(arrived, "hm", "hr"), 0),
    "sync-mark": (sync_mark, False),
}


@pytest.mark.parametrize("what", list(GONE))
def test_gone_without_graceful_restart(what):
    "bgpd without graceful restart has ended: pe1 has nothing of it."
    look, want = GONE[what]
    restart_mode("helper")
    stop_bgpd()
    try:
        expect(look, want, "pe1 without its bgpd", count=30)
    finally:
        start_bgpd()
