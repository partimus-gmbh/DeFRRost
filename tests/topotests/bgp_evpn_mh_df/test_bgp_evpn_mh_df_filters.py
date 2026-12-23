#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The tc filters zebra keeps for an all-active Ethernet segment of two leaves
(mh_df_common.py has the topology), as the kernel shows them:

- Each leaf has the markers on its VXLAN device, the clear at both hooks of its
  bridge, and on the segment's port the jump and the drop for its peer. The leaf
  that is not the DF has the non-DF drop beside it. The host's port has none.
- They follow the role.
- A filter taken out by hand is back soon, and so are all of a device whose
  clsact was deleted.
- A filter of somebody else at a hook of the segment stays.
- zebra restarted on the leaf that is not the DF: its drop is never away.
  A filter at a key of zebra's on the host's port stays while zebra runs, and is
  gone behind the restart.
"""

import functools
import json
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
    ES_IF,
    case_bum_from_remote_once,
    host_port,
    ready,
    restore_prefs,
    running,
    set_pref,
    start,
    stop,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

ES_LEAVES = ("leaf1", "leaf2")

# (device, hook, chain, preference) of each filter: the one peer has one index
MARKER = ("vxlan0", "ingress", 0, 17)
PEER_MARKER = ("vxlan0", "ingress", 0, 18)
JUMP = (ES_IF, "egress", 0, 20)
BIAS_DROP = (ES_IF, "egress", 17, 20)
NON_DF_DROP = (ES_IF, "egress", 17, 21)
CLEARS = (("bridge", "ingress", 0, 22), ("bridge", "egress", 0, 22))
OF_DF = sorted((MARKER, PEER_MARKER, JUMP, BIAS_DROP) + CLEARS)
OF_NON_DF = sorted(OF_DF + [NON_DF_DROP])

# A change of the kernel's filters by hand is an event: a pass or two behind it.
# But a device that needs writes again and again, as in the cases here, is held
# for up to 10 s between two of them.
SOON = 12
# the clsact first, then its filters: each of the two can be held
SOON_CLSACT = 24
# behind a restart: the start of zebra and bgpd, then 3 s in which all is there
START = 60


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, ES_LEAVES)


def teardown_module(_mod):
    stop(get_topogen())


def _tgen():
    return running(ES_LEAVES)


def filters(leaf):
    "The filters at the hooks of the leaf's bridge, VXLAN device and access ports."
    found = []
    for dev in ("bridge", "vxlan0", ES_IF, host_port(leaf.name)):
        for hook in ("ingress", "egress"):
            raw = leaf.cmd_raises("tc -j filter show dev %s %s" % (dev, hook)).strip()
            for entry in json.loads(raw) if raw else []:
                # the head of a preference has no options
                if entry.get("options"):
                    found.append((dev, hook, entry.get("chain", 0), entry["pref"]))
    return sorted(found)


def filters_are(leaf, want, limit=SOON):
    topotest.expect_within(
        functools.partial(filters, leaf),
        want,
        limit,
        "%s: the filters of the segment" % leaf.name,
    )


def settled(tgen):
    "leaf1 is the DF, and both leaves have their filters."
    ready(tgen, ES_LEAVES)
    filters_are(tgen.gears["leaf1"], OF_DF, START)
    filters_are(tgen.gears["leaf2"], OF_NON_DF, START)


def test_filters_of_the_roles():
    settled(_tgen())


def test_filters_follow_the_role():
    tgen = _tgen()
    settled(tgen)
    try:
        set_pref(tgen, "leaf2", 60000)
        ready(tgen, ES_LEAVES, df="leaf2")
        filters_are(tgen.gears["leaf2"], OF_DF)
        filters_are(tgen.gears["leaf1"], OF_NON_DF)
    finally:
        restore_prefs(tgen, ES_LEAVES)
    settled(tgen)


@pytest.mark.parametrize("gone", OF_NON_DF, ids=lambda f: "%s-%s-%d-%d" % f)
def test_a_filter_deleted_by_hand_is_back(gone):
    tgen = _tgen()
    leaf = tgen.gears["leaf2"]
    settled(tgen)
    leaf.cmd_raises("tc filter del dev %s %s chain %d pref %d" % gone)
    filters_are(leaf, OF_NON_DF)


@pytest.mark.parametrize("dev", ("vxlan0", "bridge", ES_IF))
def test_a_clsact_deleted_by_hand_is_back(dev):
    tgen = _tgen()
    leaf = tgen.gears["leaf2"]
    settled(tgen)
    leaf.cmd_raises("tc qdisc del dev %s clsact" % dev)
    filters_are(leaf, OF_NON_DF, SOON_CLSACT)


@pytest.mark.parametrize(
    "dev,hook",
    (
        ("vxlan0", "ingress"),
        ("bridge", "ingress"),
        ("bridge", "egress"),
        (ES_IF, "egress"),
    ),
)
def test_a_filter_of_somebody_else_stays(dev, hook):
    tgen = _tgen()
    leaf = tgen.gears["leaf2"]
    settled(tgen)
    at = "dev %s %s chain 0 pref 40" % (dev, hook)
    leaf.cmd_raises("tc filter add %s protocol all flower action continue" % at)
    try:
        # a filter of zebra's that goes makes it write beside the other
        leaf.cmd_raises("tc filter del dev %s %s chain %d pref %d" % MARKER)
        filters_are(leaf, sorted(OF_NON_DF + [(dev, hook, 0, 40)]))
    finally:
        leaf.cmd_raises("tc filter del %s" % at)
    filters_are(leaf, OF_NON_DF)


def test_a_restart_keeps_the_drop():
    """The drop of the leaf that is not the DF is there at each look while zebra
    is away and starts. What stands at a key of zebra's where nothing needs it
    goes when the start is over."""
    tgen = _tgen()
    leaf = tgen.gears["leaf2"]
    settled(tgen)
    port = host_port("leaf2")
    stray = (port, "egress", 17, 21)
    leaf.cmd_raises("tc qdisc add dev %s clsact" % port)
    leaf.cmd_raises(
        "tc filter add dev %s egress chain 17 protocol all pref 21"
        " handle 0x80000000/0x80000000 fw action drop" % port
    )
    with_stray = sorted(OF_NON_DF + [stray])
    filters_are(leaf, with_stray)

    kill_router_daemons(tgen, "leaf2", ["zebra"])
    assert filters(leaf) == with_stray, "a filter went with zebra"
    start_router_daemons(tgen, "leaf2", ["zebra"])

    away = []

    def _stray_gone():
        now = filters(leaf)
        if NON_DF_DROP not in now:
            away.append(now)
        return stray not in now

    topotest.expect_within(_stray_gone, True, START + 30, "the filter nobody needs")
    assert not away, "the drop was away: %s" % away
    leaf.cmd_raises("tc qdisc del dev %s clsact" % port)
    settled(tgen)
    case_bum_from_remote_once(tgen, ES_LEAVES, "broadcast")


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
