#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
leaf's zebra ends in the usual way, by a signal: it takes its rows of the segments'
MACs, their groups and next hops out of the kernel. That is so whether zebra runs
with a graceful restart or without. See l2_nhg_common.py for the topology.
"""

import json
import os
import signal
import sys

import pytest
from lib import topotest
from lib.mgmt_edit import config_loads_ok

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from l2_nhg_common import (  # noqa: E402
    COUNT,
    H1,
    H2,
    ROUTERS,
    at_rest,
    expect,
    kill,
    load_classic,
    next_hops,
    reach,
    rest,
    start,
    start_daemon,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = start(request.module, "own")
    yield tgen
    tgen.stop_topology()


def test_the_configuration_loads(tgen):
    "Every router takes its configuration."
    for name in ROUTERS:
        config_loads_ok(tgen.gears[name])


def left_by_zebra(router):
    "What the kernel has of the segments: next hops, groups and rows."
    things = [i for i, n in next_hops(router).items() if "fdb" in n or i > COUNT]
    rows = json.loads(router.cmd_raises("bridge -j fdb show"))
    return things, [r for r in rows if r["mac"] in (H1, H2)]


@pytest.mark.parametrize("options", ["", "-K60"], ids=["at-once", "graceful"])
def test_zebra_stops(tgen, options):
    "Nothing is left when zebra has ended, and all comes with the next one."
    leaf = tgen.gears["leaf"]
    rest(tgen)
    kill(leaf, "zebra")
    # what a zebra leaves that was killed waits for the sweep of the next one
    leaf.cmd("; ".join("ip nexthop del id %d" % i for i in left_by_zebra(leaf)[0]))
    start_daemon(leaf, "zebra", options)
    load_classic(leaf)
    expect(at_rest(tgen), "the state at rest with zebra %s" % options, 60)
    things, rows = left_by_zebra(leaf)
    assert things and rows

    zebra = leaf.claim_locked_pidfile("/var/run/frr/zebra.pid")
    assert zebra is not None, "zebra does not run"
    try:
        assert zebra.signal(signal.SIGTERM), "zebra has exited"
        assert zebra.wait(60), "zebra runs on"
    finally:
        zebra.close()
    try:
        assert left_by_zebra(leaf) == ([], [])
    finally:
        start_daemon(leaf, "zebra")
        load_classic(leaf)
    expect(at_rest(tgen), "the state at rest with the next zebra", 60)
    reach(leaf, H1, "pe1", "pe2")
