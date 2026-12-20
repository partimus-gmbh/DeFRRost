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
- leaf1 losing its segment port without redirect-off: leaf2, the next by
  preference, is the DF, BUM from h4 and from h1 reaches hm once,
  through leaf2, and leaf3 still puts none on the segment.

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
    case_port_down_once,
    case_port_down_takeover,
    running,
    start,
    stop,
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


@pytest.mark.mh_df_dataplane
@pytest.mark.parametrize("kind", sorted(BUM))
def test_bum_from_remote_once(kind):
    "BUM from h4 reaches hm once, through leaf1."
    case_bum_from_remote_once(_tgen(), ES_LEAVES, kind)


@pytest.mark.parametrize("via", ES_LEAVES)
def test_hm_bum_reaches_others(via):
    "BUM from hm through via reaches h1 to h4 once."
    case_hm_bum_reaches_others(_tgen(), ES_LEAVES, via)


@pytest.mark.mh_df_dataplane
@pytest.mark.parametrize("via", ES_LEAVES)
def test_local_bias(via):
    "BUM from hm through via comes back through neither other leaf."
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


def test_df_role_by_preference():
    "leaf3 at 60000 is the DF, at 50000 leaf1 is by the lower address."
    case_df_role_by_preference(_tgen(), ES_LEAVES, STEPS)


@pytest.mark.mh_df_dataplane
def test_bum_follows_df():
    "BUM from h4 reaches hm once, through the DF of each preference step."
    case_bum_follows_df(_tgen(), ES_LEAVES, STEPS)


def test_port_down_takeover():
    """leaf1's member of the segment down: leaf2 the DF, BUM never through
    leaf1, h4 reaches hm."""
    case_port_down_takeover(_tgen(), ES_LEAVES, "member")


@pytest.mark.mh_df_dataplane
def test_port_down_once():
    """leaf1's member of the segment down: BUM from h4 and h1 reaches hm
    once, through leaf2."""
    case_port_down_once(_tgen(), ES_LEAVES, "member")


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
