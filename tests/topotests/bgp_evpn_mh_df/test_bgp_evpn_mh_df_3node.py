#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
BUM on an all-active Ethernet segment of three leaves: leaf1 (DF
preference 50000, the DF), leaf2 (40000) and leaf3 (30000), with leaf4 as
a VTEP without the segment (mh_df_common.py has the topology).

- BUM from h4 behind leaf4 reaches hm once, through the DF: neither of
  the two leaves that are not the DF puts it on the segment.
- Local bias: BUM from hm through one leaf comes back through neither of
  the other two, BUM of the single-homed host of a leaf reaches hm only
  through that leaf. Each of these reaches every other host once, and
  hm through the leaf it entered at.
- The DF follows the preference: leaf3 at 60000 is the DF, at 50000
  (equal to leaf1) leaf1 is, by the lower address, and BUM follows it.
- leaf1 losing its segment port: leaf2, the next by
  preference, is the DF, BUM from h4 and from h1 reaches hm once,
  through leaf2, and leaf3 still puts none on the segment.
- zebra of leaf1 starts again while leaf3 is away. leaf2 leaves in the start: the
  drop of what it sent goes at once, that for leaf3 stays until the start is over.
- the same with zebra of leaf2, which does not forward: that leaf1 leaves does not
  say what leaf3 does, so leaf2 drops all from the overlay until the start is over.

Each test checks the state it starts from and restores what it changes,
so one that fails does not decide the ones after it.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.topogen import get_topogen

from mh_df_common import (
    BUM,
    ES_IF,
    ESI,
    case_bum_follows_df,
    case_bum_from_remote_once,
    case_bum_from_remote_reaches,
    case_config_loads,
    case_convergence,
    case_df_role_by_preference,
    case_hm_bum_reaches_others,
    case_local_bias,
    case_local_port_bum,
    case_local_port_bum_once,
    case_port_down_once,
    case_port_down_takeover,
    evpn_zebra_es,
    running,
    start,
    stop,
    vtep,
)
from mh_df_filters import (
    BIAS_DROP,
    JUMP,
    JUMP_MISS,
    OF_DF,
    OF_LONE_DF,
    OF_NON_DF,
    PEER_MARKER,
    SOON,
    START,
    es_filter,
    filters_are,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

ES_LEAVES = ("leaf1", "leaf2", "leaf3")
# (leaf, preference, the DF it makes): above leaf1's, then equal to it
STEPS = [("leaf3", 60000, "leaf3"), ("leaf3", 50000, "leaf1")]


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, ES_LEAVES)


def teardown_module(_mod):
    stop(get_topogen())


def _tgen():
    return running(ES_LEAVES)


def test_the_configuration_loads():
    "frr.conf of every router, the YANG section included, loaded without a refusal."
    case_config_loads(_tgen(), ES_LEAVES)


def test_convergence():
    "Sessions, VTEPs and the segment on the three leaves, leaf1 the DF."
    case_convergence(_tgen(), ES_LEAVES)


@pytest.mark.parametrize("kind", sorted(BUM))
def test_bum_from_remote_reaches(kind):
    "BUM from h4 reaches h1, h2 and h3 once and hm at least once."
    case_bum_from_remote_reaches(_tgen(), ES_LEAVES, kind)


@pytest.mark.parametrize("kind", sorted(BUM))
def test_bum_from_remote_once(kind):
    "BUM from h4 reaches hm once, through leaf1."
    case_bum_from_remote_once(_tgen(), ES_LEAVES, kind)


@pytest.mark.parametrize("via", ES_LEAVES)
def test_hm_bum_reaches_others(via):
    "BUM from hm through via reaches h1 to h4 once."
    case_hm_bum_reaches_others(_tgen(), ES_LEAVES, via)


@pytest.mark.parametrize("via", ES_LEAVES)
def test_local_bias(via):
    "BUM from hm through via comes back through neither other leaf."
    case_local_bias(_tgen(), ES_LEAVES, via)


@pytest.mark.parametrize("leaf", ES_LEAVES)
def test_local_port_bum(leaf):
    "BUM of the single-homed host of leaf reaches hm through leaf."
    case_local_port_bum(_tgen(), ES_LEAVES, leaf)


@pytest.mark.parametrize("leaf", ES_LEAVES)
def test_local_port_bum_once(leaf):
    "BUM of the single-homed host of leaf reaches hm only through leaf."
    case_local_port_bum_once(_tgen(), ES_LEAVES, leaf)


def test_df_role_by_preference():
    "leaf3 at 60000 is the DF, at 50000 leaf1 is by the lower address."
    case_df_role_by_preference(_tgen(), ES_LEAVES, STEPS)


def test_bum_follows_df():
    "BUM from h4 reaches hm once, through the DF of each preference step."
    case_bum_follows_df(_tgen(), ES_LEAVES, STEPS)


def test_port_down_takeover():
    """leaf1's member of the segment down: leaf2 the DF, BUM never through
    leaf1, h4 reaches hm."""
    case_port_down_takeover(_tgen(), ES_LEAVES, "member")


def test_port_down_once():
    """leaf1's member of the segment down: BUM from h4 and h1 reaches hm
    once, through leaf2."""
    case_port_down_once(_tgen(), ES_LEAVES, "member")


def _start_is(leaf, over, limit):
    topotest.expect_within(
        lambda: es_filter(leaf)["start"] == "over",
        over,
        limit,
        "%s: the start" % leaf.name,
    )


def _peers(leaf):
    found = evpn_zebra_es(leaf, ESI).get("bumFilter", {})
    return [peer["vtep"] for peer in found.get("splitHorizonVteps", [])]


def _peer_leaves_in_start(tgen, name, peer, before, left, after):
    """zebra of name starts again while leaf3 is away and has the filters before. peer is
    there and leaves: left stays at once, and after when the start is over."""
    leaf, other, leaf3 = (tgen.gears[n] for n in (name, peer, "leaf3"))
    filters_are(leaf, before, START)
    _start_is(leaf, True, START)
    kill_router_daemons(tgen, name, ["zebra"], save_config=False)
    leaf3.cmd_raises("ip link set %s down" % ES_IF)
    start_router_daemons(tgen, name, ["zebra"])
    try:
        topotest.expect_within(
            lambda: _peers(leaf),
            [vtep(peer)],
            START,
            "%s: %s is its one peer" % (name, peer),
        )
        filters_are(leaf, before)
        other.cmd_raises("ip link set %s down" % ES_IF)
        topotest.expect_within(
            lambda: _peers(leaf), [], SOON, "%s: %s has left" % (name, peer)
        )
        filters_are(leaf, left)
        _start_is(leaf, False, 1)
        filters_are(leaf, after, START + 30)
        _start_is(leaf, True, SOON)
    finally:
        for gone in (other, leaf3):
            gone.cmd_raises("ip link set %s up" % ES_IF)
    filters_are(leaf, before, START)


def test_a_peer_leaves_in_the_start():
    "leaf1 forwards: only the drop for leaf2 goes, which was there and left."
    before = sorted(OF_DF + [PEER_MARKER, BIAS_DROP])
    left = sorted(OF_LONE_DF + [JUMP, JUMP_MISS, PEER_MARKER, PEER_MARKER, BIAS_DROP])
    _peer_leaves_in_start(_tgen(), "leaf1", "leaf2", before, left, OF_LONE_DF)


def test_the_forwarder_leaves_in_the_start():
    "leaf2 did not forward: leaf3 can be the forwarder, so the drop of all stays."
    before = sorted(OF_NON_DF + [PEER_MARKER, BIAS_DROP])
    _peer_leaves_in_start(_tgen(), "leaf2", "leaf1", before, before, OF_LONE_DF)


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
