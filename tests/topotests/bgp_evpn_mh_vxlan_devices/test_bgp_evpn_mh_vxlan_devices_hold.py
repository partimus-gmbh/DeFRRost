#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A port of an all-active segment whose host is told by LACP to use another node:
how soon the host hears of it, and when the port is announced again. The test
gives the sign itself, by a filter at the port of leaf2.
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
from lib.mgmt_edit import config_loads_ok  # noqa: E402

from mh_devices_common import (
    ES_LEAVES,
    LEAVES,
    running,
    start,
    stop,
)  # noqa: E402
from mh_host_common import (  # noqa: E402
    flows_to_host,
    host_bond,
    host_sends,
    lacp_rate,
)
from mh_leaf_common import (  # noqa: E402
    entry_mode,
    leaf2_elected,
    leaf2_serves,
    set_delay,
)
from mh_port_down_common import member  # noqa: E402

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

# what the port sends by LACP: not synchronized, not collecting, not distributing
SIGN = "pref 900 protocol 0x8809 matchall action pedit munge offset 18 u8 set 0 retain 0x38"


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, "external")
    for name in LEAVES:
        config_loads_ok(running().gears[name])
    host_bond("802.3ad")
    with leaf2_elected():
        for name in ES_LEAVES:
            entry_mode(name, "all-active")
            set_delay(running().gears[name], 0)


def teardown_module(_mod):
    stop()


def _sign(leaf, on):
    dev = member(leaf)
    if on:
        leaf.cmd("tc qdisc add dev %s clsact" % dev)
        leaf.cmd_raises("tc filter add dev %s egress %s" % (dev, SIGN))
    else:
        leaf.cmd_raises("tc filter del dev %s egress pref 900" % dev)


def _port_returns(leaf):
    "The link of a port comes back 5 s before its host is told to use it again."
    dev = member(leaf)
    _sign(leaf, True)
    leaf.cmd_raises("ip link set %s down" % dev)
    topotest.sleep(2, "the other node takes over")
    leaf.cmd_raises("ip link set %s up" % dev)
    topotest.sleep(5, "the link is there, and the host takes nothing from it")
    _sign(leaf, False)


def test_the_port_counts_when_the_host_takes_frames():
    """The other nodes send no flow to a port whose host drops all that it gets there. The
    bond of the node says nothing of that: it gives frames to the link as soon as the host
    is synchronized."""
    leaf = running().gears["leaf2"]
    leaf2_serves()
    flows, _ = flows_to_host(18, lambda: _port_returns(leaf))
    assert any(flow["by"] == ["leaf2"] for flow in flows.values()), flows
    worst = max(flow["lost"] for flow in flows.values())
    # the step to the other node and back
    assert worst < 1000, flows


@pytest.fixture
def slow():
    "The host asks for a frame each 30 s, which is what Linux does unless it is told otherwise."
    lacp_rate("slow")
    yield
    lacp_rate("fast")


def test_a_slow_host_hears_of_it_in_time(slow):  # pylint: disable=unused-argument
    "Else it is told by the next frame, 30 s later, or never."
    leaf = running().gears["leaf2"]
    # what the host sent when its bond came up is over, and the next one is 30 s away
    topotest.sleep(35, "the host sends each 30 s")
    for want in (False, True, False, True):
        _sign(leaf, not want)
        begin = time.monotonic()
        topotest.expect_within(
            lambda want=want: host_sends(leaf) == want, True, 5, "the host has heard"
        )
        topotest.logger.info("%s after %.2f s", want, time.monotonic() - begin)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
