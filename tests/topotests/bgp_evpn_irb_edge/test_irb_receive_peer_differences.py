#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A peer that advertises the anycast set differently, reported at once
and logged after 60 s.

Topology, fixtures and helpers: irb_receive_common.py.
"""

import os
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from irb_edge_common import (
    LEAF_LO,
    VMAC4,
    expect,
    vip,
)
from irb_receive_common import (
    test_evpn_convergence,
    pytestmark,
    setup_module,
    teardown_module,
    INJ_IP,
    _tgen,
    check_peer,
    inject,
    route,
    stop_injector,
)

import pytest

pytestmark = pytestmark + [
    pytest.mark.skip(
        reason="not converted to the model yet: the EVPN files of leaf1, leaf2 and spine, and the run-time text of the modules"
    )
]


def test_anycast_peer_differences_reported():
    """A peer advertising the anycast MAC with an address the set lacks, or
    without the static flag, or without one of the set's addresses, shows
    up with the difference, and the difference is logged once after 60 s."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    inject(tgen, [route(VMAC4, "10.0.100.98"), route(VMAC4, vip(100), static=False)])
    expect(check_peer, leaf2, 100, INJ_IP, static=False, extra=["10.0.100.98"])
    assert check_peer(leaf2, 100, LEAF_LO["leaf1"]) is None

    inject(tgen, [route(VMAC4)])
    expect(check_peer, leaf2, 100, INJ_IP, missing=[vip(100)])

    log = os.path.join(leaf2.gearlogdir, "zebra.log")
    text = (
        "bd100 anycast gw: peers advertise the set differently for 60 s: %s:" % INJ_IP
    )

    def logged():
        try:
            with open(log) as f:
                n = f.read().count(text)
        except FileNotFoundError:
            n = 0
        return None if n == 1 else "logged %d times" % n

    expect(logged, count=90)
    stop_injector()
    expect(check_peer, leaf2, 100, INJ_IP, present=False)
