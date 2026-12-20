#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
BUM on an all-active Ethernet segment of two leaves over an IPv6
underlay (VTEPs fd00::N, the frr.conf files of v6/): leaf1 (DF
preference 50000, the DF) and leaf2 (40000), with leaf4 as a VTEP
without the segment (mh_df_common.py has the topology). The cases are
those of the IPv4 underlay (test_bgp_evpn_mh_df_2node.py), the DF tie
broken by the lower IPv6 address.

- BUM from h4 behind leaf4 reaches hm once, through the DF.
- Local bias: BUM from hm through one leaf does not come back to hm
  through the other, BUM of h1 or h2 (single-homed on a leaf of the
  segment) or of a leaf's own SVI reaches hm only through that leaf.
  Each of these reaches every other host once, and hm through the leaf
  it entered at.
- The DF follows the preference: leaf2 at 60000 is the DF, at 50000
  (equal to leaf1) leaf1 is, by the lower address, and BUM follows it.
- leaf1 losing its segment port (its member or its bond down), without
  redirect-off: leaf2 is the DF and BUM from h4 and from h1 reaches hm
  once through it, h4 and h1 still reach hm.

The tests marked mh_df_dataplane need the dataplane to enforce the DF
role and local bias, and are collected only with -m mh_df_dataplane.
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
from lib.topogen import get_topogen

from mh_df_common import (
    BUM,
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
    case_node_frames,
    case_node_frames_once,
    case_port_down_once,
    case_port_down_takeover,
    case_port_down_unicast,
    running,
    start,
    stop,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

ES_LEAVES = ("leaf1", "leaf2")
# (leaf, preference, the DF it makes): above leaf1's, then equal to it
STEPS = [("leaf2", 60000, "leaf2"), ("leaf2", 50000, "leaf1")]
PORT_DOWN = ("member", "bond")


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, ES_LEAVES, family=6)


def teardown_module(_mod):
    stop(get_topogen())


def _tgen():
    return running(ES_LEAVES)


def test_the_configuration_loads():
    "frr.conf of every router, the YANG section included, loaded without a refusal."
    case_config_loads(_tgen(), ES_LEAVES)


def test_convergence():
    "Sessions, VTEPs and the segment on both leaves, leaf1 the DF."
    case_convergence(_tgen(), ES_LEAVES)


@pytest.mark.parametrize("kind", sorted(BUM))
def test_bum_from_remote_reaches(kind):
    "BUM from h4 reaches h1 and h2 once and hm at least once."
    case_bum_from_remote_reaches(_tgen(), ES_LEAVES, kind)


@pytest.mark.mh_df_dataplane
@pytest.mark.parametrize("kind", sorted(BUM))
def test_bum_from_remote_once(kind):
    "BUM from h4 reaches hm once, through leaf1."
    case_bum_from_remote_once(_tgen(), ES_LEAVES, kind)


@pytest.mark.parametrize("via", ES_LEAVES)
def test_hm_bum_reaches_others(via):
    "BUM from hm through via reaches h1, h2 and h4 once."
    case_hm_bum_reaches_others(_tgen(), ES_LEAVES, via)


@pytest.mark.mh_df_dataplane
@pytest.mark.parametrize("via", ES_LEAVES)
def test_local_bias(via):
    "BUM from hm through via does not come back through the other leaf."
    case_local_bias(_tgen(), ES_LEAVES, via)


@pytest.mark.parametrize("leaf", ES_LEAVES)
def test_local_port_bum(leaf):
    "BUM of the single-homed host of leaf reaches hm through leaf."
    case_local_port_bum(_tgen(), ES_LEAVES, leaf)


@pytest.mark.mh_df_dataplane
@pytest.mark.parametrize("leaf", ES_LEAVES)
def test_local_port_bum_once(leaf):
    "BUM of the single-homed host of leaf reaches hm only through leaf."
    case_local_port_bum_once(_tgen(), ES_LEAVES, leaf)


@pytest.mark.parametrize("leaf", ES_LEAVES)
def test_node_frames(leaf):
    "BUM from leaf's SVI reaches hm through leaf."
    case_node_frames(_tgen(), ES_LEAVES, leaf)


@pytest.mark.mh_df_dataplane
@pytest.mark.parametrize("leaf", ES_LEAVES)
def test_node_frames_once(leaf):
    "BUM from leaf's SVI reaches hm only through leaf."
    case_node_frames_once(_tgen(), ES_LEAVES, leaf)


def test_df_role_by_preference():
    "leaf2 at 60000 is the DF, at 50000 leaf1 is by the lower address."
    case_df_role_by_preference(_tgen(), ES_LEAVES, STEPS)


@pytest.mark.mh_df_dataplane
def test_bum_follows_df():
    "BUM from h4 reaches hm once, through the DF of each preference step."
    case_bum_follows_df(_tgen(), ES_LEAVES, STEPS)


@pytest.mark.parametrize("how", PORT_DOWN)
def test_port_down_takeover(how):
    """leaf1's segment port down: leaf2 the DF, BUM never through leaf1, h4
    reaches hm."""
    case_port_down_takeover(_tgen(), ES_LEAVES, how)


@pytest.mark.parametrize("how", PORT_DOWN)
def test_port_down_once(how):
    "leaf1's segment port down: BUM from h4 and h1 reaches hm once, through leaf2."
    case_port_down_once(_tgen(), ES_LEAVES, how)


@pytest.mark.mh_df_dataplane
@pytest.mark.parametrize("how", PORT_DOWN)
def test_port_down_unicast(how):
    "leaf1's segment port down without redirect-off: h1 still reaches hm."
    case_port_down_unicast(_tgen(), ES_LEAVES, how)


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
