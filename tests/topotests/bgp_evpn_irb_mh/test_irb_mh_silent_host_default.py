#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A silent host of the segment and the default hold times, 10 s and 18 minutes.

The leaf that hears it restarts, and the host says nothing from before that until the
long hold time is over. Its answers go to that leaf first and then to the other one. A
module of its own, it takes 23 minutes.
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
    HM_IP,
    HM_IP6,
    case_config_loads,
    case_convergence,
    expect,
    loss_probe,
    mode1_dataplane,
    set_active,
    start,
    stop,
)
from irb_mh_silent_host import (
    AGE,
    configure_silent,
    heard_by,
    restart,
    speaks_once,
    stays_announced,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

HOLD = 18 * 60


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, mode1_dataplane)


def teardown_module(_mod):
    stop(get_topogen())


def test_the_configuration_loads():
    case_config_loads(get_topogen())


def test_evpn_convergence():
    case_convergence(get_topogen())


def test_config():
    configure_silent(get_topogen(), None)


def test_a_silent_host_stays_past_the_default():
    tgen = get_topogen()
    speaks_once(tgen, "leaf1")
    restart(tgen, "leaf1", ["zebra", "bgpd"], 10, None)
    stays_announced(tgen, HOLD // 2 + AGE, "hm is silent and answers to leaf1")
    expect(heard_by, tgen, "leaf1")
    set_active(tgen, "leaf2")
    stays_announced(tgen, HOLD // 2 + 3 * AGE, "hm is silent and answers to leaf2")
    expect(heard_by, tgen, "leaf2")
    for src, ip in (("h2", HM_IP), ("h2", HM_IP6), ("h1", HM_IP), ("h1", HM_IP6)):
        lost = loss_probe(tgen, src, ip, "hm was silent", 3)
        assert lost == 0, "%d of 30 from %s to %s are lost" % (lost, src, ip)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s", os.path.abspath(__file__)]))
