#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Duplicate address detection: clearing a frozen MAC takes the recovery
of its addresses with it.

Topology, fixtures and helpers: irb_receive_common.py.
"""

import os
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from irb_edge_common import (
    zebra_mac,
    zebra_neigh,
)
from irb_receive_common import (
    test_evpn_convergence,
    pytestmark,
    setup_module,
    teardown_module,
    _tgen,
    clear_duplicate_mac,
    dad_freeze,
    freeze_peer_binding,
    leaf2_sends,
    local_duplicate_neigh,
    stays_withdrawn,
    unfreeze_peer_binding,
)

import pytest

pytestmark = pytestmark + [
    pytest.mark.skip(
        reason="not converted to the model yet: the EVPN files of leaf1, leaf2 and spine, and the run-time text of the modules"
    )
]


def test_cleared_mac_takes_the_recovery_of_its_addresses():
    """A MAC is frozen as a peer's, permanently, and leaf2 learns an
    address on it: leaf2's own neighbor, a duplicate with the MAC. The
    freeze turns into one of 30 s, then the MAC's duplicate state is
    cleared: the address is no duplicate any more, and past the 30 s
    leaf2 still does not advertise it, no recovery of its own was left
    behind."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    mac, addr = "02:aa:00:00:00:6b", "10.0.200.91"
    keys = [(mac, addr)]
    freeze = "permanent"
    try:
        freeze_peer_binding(tgen, mac, addr, freeze, bind="late")
        assert leaf2_sends(tgen, mac, keys, False) is None

        dad_freeze(leaf2, 30)
        freeze = 30
        assert local_duplicate_neigh(leaf2, mac, addr) is None
        clear_duplicate_mac(leaf2, mac)
        n = zebra_neigh(leaf2, 200, addr) or {}
        assert n.get("type") == "local" and not n.get("isDuplicate"), n
        m = zebra_mac(leaf2, 200, mac) or {}
        assert m.get("type") == "remote" and not m.get("isDuplicate"), m
        stays_withdrawn(tgen, mac, keys, freeze + 5)
    finally:
        unfreeze_peer_binding(tgen, mac, addr, freeze)
