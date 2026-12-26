#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Both leaves are on one Ethernet segment, and the host uses both links. It is
nowhere else when the other leaf hears it: no leaf takes the address from the
other, and none asks the host over and over.
"""

import os
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.topogen import get_topogen

from host_move_common import (
    GATEWAY,
    HOST,
    MAC,
    VTEP,
    kernel_row,
    on_segment,
    start,
    zebra_mac,
    zebra_neighbor,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, bonds=tuple(VTEP), lacp=True)
    for leaf in VTEP:
        on_segment(leaf)


def teardown_module(_mod):
    get_topogen().stop_topology()


def check_local(family):
    "None if both leaves have the host as their own, in zebra and in the kernel."
    for leaf in VTEP:
        mac = zebra_mac(leaf)
        neighbor = zebra_neighbor(leaf, HOST[family]) or {}
        row = kernel_row(leaf, HOST[family])
        if mac.get("type") != "local" or neighbor.get("type") != "local":
            return "%s has %s and %s" % (leaf, mac, neighbor)
        if not row or row["lladdr"] != MAC or "extern_learn" in row:
            return "%s: the kernel has %s" % (leaf, row)
    return None


def ping(family):
    "An answer goes back: a leaf on a segment announces the hosts that answer alone."
    get_topogen().net["h1"].cmd("ping -c 1 -W 1 %s" % GATEWAY[family])


def moves():
    "The numbers of the MAC on both leaves: a move raises one."
    return {leaf: zebra_mac(leaf).get("localSequence") for leaf in VTEP}


@pytest.mark.parametrize("family", list(HOST))
def test_both_leaves_keep_the_host(family):
    def check():
        ping(family)
        return check_local(family)

    _, found = topotest.run_and_expect(check, None, count=60, wait=1)
    assert found is None, found
    before = moves()
    seen = []
    begin = time.monotonic()
    while time.monotonic() - begin < 10:
        ping(family)
        seen.append(check_local(family))
        topotest.sleep(0.5)
    assert not any(seen), seen
    assert moves() == before


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
