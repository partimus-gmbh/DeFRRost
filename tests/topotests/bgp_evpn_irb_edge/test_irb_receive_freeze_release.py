#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Duplicate address detection: the release of a freeze keeps the address
of a moved MAC withdrawn.

Topology, fixtures and helpers: irb_receive_common.py.
"""

import os
import sys

import json

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from irb_edge_common import (
    expect,
    zebra_mac,
    zebra_neigh,
)
from irb_receive_common import (
    test_evpn_convergence,
    pytestmark,
    setup_module,
    teardown_module,
    _tgen,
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


def test_release_keeps_the_address_of_a_moved_mac_withdrawn():
    """A MAC is frozen as a peer's for 30 s, and leaf2 learns an address
    on it: leaf2's own neighbor, a duplicate with the MAC, not advertised.
    The freeze goes: the peer's MAC comes into the kernel and leaf2 still
    does not advertise the address, its MAC is the peer's. The freeze
    comes back and its recovery passes: the same, with neither a
    duplicate any more."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    mac, addr = "02:aa:00:00:00:6a", "10.0.200.92"
    keys = [(mac, addr)]
    freeze = 30

    def mac_in_kernel(present):
        fdb = json.loads(leaf2.cmd_raises("bridge -j fdb show br bridge") or "[]")
        have = any(
            e.get("mac") == mac and e.get("vlan") == 200 and e.get("ifname") == "vxlan0"
            for e in fdb
        )
        return None if have == present else "leaf2 %s on vxlan0: %s" % (mac, have)

    def recovered():
        m = zebra_mac(leaf2, 200, mac) or {}
        n = zebra_neigh(leaf2, 200, addr) or {}
        if m.get("type") != "remote" or m.get("isDuplicate") or n.get("isDuplicate"):
            return "leaf2 vni 200: %s %s, expected no duplicate" % (m, n)
        return None

    try:
        freeze_peer_binding(tgen, mac, addr, freeze, bind="late")
        assert mac_in_kernel(False) is None
        assert leaf2_sends(tgen, mac, keys, False) is None

        dad_freeze(leaf2, None, old=freeze)
        freeze = None
        expect(mac_in_kernel, True)
        assert local_duplicate_neigh(leaf2, mac, addr) is None
        stays_withdrawn(tgen, mac, keys, 5)

        dad_freeze(leaf2, 30)
        freeze = 30
        expect(mac_in_kernel, False)
        expect(recovered, count=freeze + 10)
        expect(mac_in_kernel, True)
        stays_withdrawn(tgen, mac, keys, 5)
    finally:
        unfreeze_peer_binding(tgen, mac, addr, freeze)
