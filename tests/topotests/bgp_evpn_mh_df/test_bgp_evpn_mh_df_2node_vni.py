#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
BUM on an all-active Ethernet segment of two leaves whose VNI is on a
per-VNI VXLAN device (vxlan100, not in external mode): leaf1 (DF
preference 50000, the DF) and leaf2 (40000), with leaf4 as a VTEP
without the segment (mh_df_common.py has the topology).

- BUM from h4 behind leaf4 reaches hm once, through the DF, also after
  each preference step that moves the DF.
- BUM of a single-homed host, of a leaf's SVI and of hm reaches every
  other host, and hm through the leaf it entered at.
- leaf1 losing its segment port without redirect-off: leaf2 is the DF,
  BUM reaches hm once through it, h4 and h1 still reach hm.

Local bias is not checked on this device: how a leaf tells the VTEP a
frame came from without tunnel metadata is not decided.

The tests marked mh_df_dataplane need filters for a VXLAN device of one
VNI or a redirect at port loss, and are collected only with
-m mh_df_dataplane. Each test checks
the state it starts from and restores what it changes, so one that
fails does not decide the ones after it.
"""

import functools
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
    case_local_port_bum,
    case_node_frames,
    case_port_down_once,
    case_port_down_takeover,
    case_port_down_unicast,
    running,
    start,
    stop,
)
from mh_df_filters import state

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

ES_LEAVES = ("leaf1", "leaf2")
# (leaf, preference, the DF it makes): above leaf1's, then equal to it
STEPS = [("leaf2", 60000, "leaf2"), ("leaf2", 50000, "leaf1")]
PORT_DOWN = ("member", "bond")


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, ES_LEAVES, device="per-vni")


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


def test_the_state_of_the_filters():
    "zebra has no filter for a VXLAN device of one VNI, and says so."
    tgen = _tgen()
    for name in ES_LEAVES:
        topotest.expect_within(
            functools.partial(state, tgen.gears[name]),
            ("not enforced", "per-VNI device vxlan100 unsupported"),
            60,
            "%s: the state of the segment's filters" % name,
        )


@pytest.mark.mh_df_dataplane
@pytest.mark.parametrize("kind", sorted(BUM))
def test_bum_from_remote_once(kind):
    "BUM from h4 reaches hm once, through leaf1."
    case_bum_from_remote_once(_tgen(), ES_LEAVES, kind)


@pytest.mark.parametrize("via", ES_LEAVES)
def test_hm_bum_reaches_others(via):
    "BUM from hm through via reaches h1, h2 and h4 once."
    case_hm_bum_reaches_others(_tgen(), ES_LEAVES, via)


@pytest.mark.parametrize("leaf", ES_LEAVES)
def test_local_port_bum(leaf):
    "BUM of the single-homed host of leaf reaches hm through leaf."
    case_local_port_bum(_tgen(), ES_LEAVES, leaf)


@pytest.mark.parametrize("leaf", ES_LEAVES)
def test_node_frames(leaf):
    "BUM from leaf's SVI reaches hm through leaf."
    case_node_frames(_tgen(), ES_LEAVES, leaf)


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
