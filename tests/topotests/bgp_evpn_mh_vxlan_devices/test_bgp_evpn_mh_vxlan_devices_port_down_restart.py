#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
An all-active segment's port that zebra holds down, while zebra is away and when
it is back: the link stays as it was, and a new zebra knows that it is a hold.
"""

import os
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest  # noqa: E402
from lib.common_config import (  # noqa: E402
    kill_router_daemons,
    start_router_daemons,
)
from lib.mgmt_edit import config_loads_ok  # noqa: E402
from lib.topogen import get_topogen  # noqa: E402

from mh_devices_common import LEAVES, running, start, stop  # noqa: E402
from mh_port_down_common import (  # noqa: E402
    AT_ONCE_S,
    DOWN,
    HELD,
    JUDGED_S,
    OPEN,
    in_form,
    is_now,
    link,
    member,
    reasons,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, "external")


def teardown_module(_mod):
    stop()


@pytest.fixture
def leaf():
    "leaf2 on a supported device, its port open, its zebra running."
    node = running().gears["leaf2"]
    in_form(node, "external")
    # a test that failed can have left it down
    node.cmd_raises("ip link set %s up" % member(node))
    is_now(node, OPEN)
    return node


def _away(node):
    kill_router_daemons(get_topogen(), node.name, ["zebra"], save_config=False)


def _back(node):
    start_router_daemons(get_topogen(), node.name, ["zebra"])


def _ups(node, during):
    "The messages of the kernel that said the link is set up, while during ran."
    dev = member(node)
    watch = node.popen(["ip", "-o", "monitor", "link", "dev", dev], text=True)
    try:
        during()
    finally:
        watch.terminate()
        out, _ = watch.communicate(timeout=10)
    return [line for line in out.splitlines() if ",UP" in line or "<UP" in line]


def test_the_start():
    tgen = running()
    for name in LEAVES:
        config_loads_ok(tgen.gears[name])
    is_now(tgen.gears["leaf2"], OPEN)


def test_a_hold_outlives_zebra(leaf):
    "The link stays down while zebra is away, and no frame gets by at its return."
    in_form(leaf, "per-vni")
    is_now(leaf, HELD)

    def _restart():
        _away(leaf)
        assert link(leaf) == HELD[0]
        _back(leaf)
        is_now(leaf, HELD, 60)

    assert not _ups(leaf, _restart)


def test_the_cause_ends_while_zebra_is_away(leaf):
    "The new zebra finds nothing to hold the link for, and the mark is its own."
    in_form(leaf, "per-vni")
    is_now(leaf, HELD)
    _away(leaf)
    in_form(leaf, "external")
    assert link(leaf) == HELD[0]
    _back(leaf)
    is_now(leaf, OPEN, 60)


def test_the_cause_begins_while_zebra_is_away(leaf):
    _away(leaf)
    in_form(leaf, "per-vni")
    assert link(leaf) == OPEN[0]
    _back(leaf)
    is_now(leaf, HELD, 60)


def test_the_link_is_set_up_while_zebra_is_away(leaf):
    in_form(leaf, "per-vni")
    is_now(leaf, HELD)
    _away(leaf)
    leaf.cmd_raises("ip link set %s up" % member(leaf))
    _back(leaf)
    is_now(leaf, HELD, 60)
    in_form(leaf, "external")
    is_now(leaf, OPEN, JUDGED_S)


def test_a_link_without_a_mark_is_not_zebra_s(leaf):
    "Down by another hand before zebra started: it stays down."
    _away(leaf)
    leaf.cmd_raises("ip link set %s down" % member(leaf))
    _back(leaf)
    is_now(leaf, DOWN, 60)
    in_form(leaf, "per-vni")
    in_form(leaf, "external")
    is_now(leaf, DOWN, AT_ONCE_S)
    leaf.cmd_raises("ip link set %s up" % member(leaf))
    is_now(leaf, OPEN, AT_ONCE_S)


def test_the_mark_of_another_device(leaf):
    """A link that is down has a name like zebra's mark, with the number of another
    device: it stays down over a start of zebra, and keeps that name."""
    foreign = "frr-held-999999"
    leaf.cmd_raises("ip link add foreign type dummy")
    leaf.cmd_raises("ip link property add dev foreign altname %s" % foreign)
    try:
        _away(leaf)
        _back(leaf)
        is_now(leaf, OPEN, 60)
        topotest.expect_within(
            lambda: reasons(leaf, "foreign"), [], AT_ONCE_S, "zebra has the device"
        )
        time.sleep(5)
        assert link(leaf, "foreign") == (False, 1)
    finally:
        leaf.cmd_raises("ip link del foreign")


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
