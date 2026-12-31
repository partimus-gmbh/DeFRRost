#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A silent host of the segment comes back while leaf1 asks whether it is gone.

Behind the hold time leaf1 asks for it by three requests, a second apart. Without an
answer the host is withdrawn, and as leaf2 withdraws its proxy route with that, leaf1 asks
once more, by three again. The host is back at a chosen moment of these two questions. It
pings its gateway once then and says nothing more by itself.

While a request is still to come the host answers it. In the last second of the second
question there is none: the kernel's row of the host has its MAC, the frames of the host
say nothing new to that (RFC 4861, 7.2.5), and then the row fails. So nobody announces the
host until somebody sends to it, or it speaks again.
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

from irb_mh_common import (
    LEAVES,
    case_config_loads,
    case_convergence,
    expect,
    loss_probe,
    mode1_dataplane,
    start,
    stop,
)
from irb_mh_silent_host import (
    ADDRESSES,
    answers,
    back_behind,
    configure_silent,
    heard_by,
    speaks_once,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

HOLD = 8
# The requests of the two questions behind the hold time
REQUESTS = 6


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, mode1_dataplane)


def teardown_module(_mod):
    stop(get_topogen())


def test_config():
    tgen = get_topogen()
    case_config_loads(tgen)
    case_convergence(tgen)
    configure_silent(tgen, HOLD)
    for name in LEAVES:
        # the rows grow old in 2 to 6 s
        topotest.neigh_reachable_time(tgen.gears[name], 4000)


def is_back(ip, count):
    "hm is gone, and back half a second behind the request with number count"
    tgen = get_topogen()
    speaks_once(tgen, "leaf1")
    answers(tgen, False)
    try:
        told = back_behind(tgen, "leaf1", ip, HOLD / 2, count, 0.5)
    finally:
        answers(tgen, True)
    assert told["answered"], "hm does not reach its gateway: %s" % told
    return tgen, told


def packets_find_it(tgen):
    """The first packet to hm finds it, and from then on it is announced. Both addresses:
    the questions for the other one have their own time, and hm can be back in the last
    second of those."""
    for ip in ADDRESSES:
        lost = loss_probe(tgen, "h1", ip, "hm is back", 3)
        assert lost == 0, "%d of 30 from h1 to %s are lost" % (lost, ip)
    expect(heard_by, tgen, "leaf1")


@pytest.mark.parametrize("count", [3, 4, 5])
@pytest.mark.parametrize("ip", ADDRESSES, ids=["ipv4", "ipv6"])
def test_a_request_is_still_to_come(ip, count):
    "Behind the first question, and between the requests of the second one"
    tgen, _ = is_back(ip, count)
    expect(heard_by, tgen, "leaf1", [ip])
    packets_find_it(tgen)


@pytest.mark.parametrize("ip", ADDRESSES, ids=["ipv4", "ipv6"])
def test_no_request_is_to_come(ip):
    "Behind the last one: a packet to hm is what it takes."
    tgen, told = is_back(ip, REQUESTS)
    behind = [at for at in told["asked"] if 0 < at < told["back"]]
    assert not behind, "not the last request: %s" % told
    packets_find_it(tgen)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s", os.path.abspath(__file__)]))
