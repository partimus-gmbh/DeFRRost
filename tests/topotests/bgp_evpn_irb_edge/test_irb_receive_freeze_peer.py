#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Duplicate address detection: a peer's MAC and address frozen, out of
the kernel, released with the freeze or kept by a permanent one.

Topology, fixtures and helpers: irb_receive_common.py.
"""

import os
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from irb_edge_common import (
    any_mac,
    expect,
    zebra_neigh,
)
from lib import (
    topotest,
)
from irb_receive_common import (
    test_evpn_convergence,
    pytestmark,
    setup_module,
    teardown_module,
    _tgen,
    check_neigh_kernel,
    check_neigh_kernel_mac,
    check_refused,
    clear_duplicate_mac,
    dad_freeze,
    freeze_peer_binding,
    frozen_peer,
    peer_installed,
    receive_state,
    unfreeze_peer_binding,
)

import pytest

pytestmark = pytestmark + [
    pytest.mark.skip(
        reason="not converted to the model yet: the EVPN files of leaf1, leaf2 and spine, and the run-time text of the modules"
    )
]


def test_frozen_remote_address_stays_out_of_the_kernel():
    """A MAC and an address of it frozen as the peer's (freeze_peer_binding(),
    freeze permanent): zebra keeps the peer's binding and leaves it out of
    the kernel. leaf2's kernel then binds the address to
    leaf2's anycast MAC: zebra refuses that (local-irb-mac) and removes
    it, and after the kernel's delete the frozen binding still stays out.
    Clearing the MAC's duplicate state brings the peer's binding into the
    kernel."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    mac, addr = "02:aa:00:00:00:66", "10.0.200.96"
    try:
        freeze_peer_binding(tgen, mac, addr, "permanent")
        expect(peer_installed, leaf2, mac, addr, False)

        before = receive_state(leaf2, 200).get("local-irb-mac", 0)
        leaf2.cmd_raises(
            "ip neigh replace %s lladdr %s dev vlan200 nud permanent"
            % (addr, any_mac(200))
        )
        expect(check_refused, leaf2, 200, "local-irb-mac", minimum=before + 1)
        expect(check_neigh_kernel, leaf2, "vlan200", addr, False)
        # the kernel's delete has been through zebra: still out, still the peer's
        assert check_neigh_kernel(leaf2, "vlan200", addr, False) is None
        assert frozen_peer(leaf2, mac, addr) is None

        clear_duplicate_mac(leaf2, mac)
        expect(check_neigh_kernel_mac, leaf2, "vlan200", addr, mac)
        n = zebra_neigh(leaf2, 200, addr) or {}
        assert n.get("type") == "remote" and not n.get("isDuplicate"), n
    finally:
        unfreeze_peer_binding(tgen, mac, addr, "permanent")


def test_frozen_peer_released_with_the_freeze():
    """A MAC and an address of it frozen as the peer's, freeze permanent:
    neither in the kernel. The freeze goes, detection stays on: the
    peer's MAC and its binding come into the kernel without a new route
    or a clear, and zebra still reports both as duplicate."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    mac, addr = "02:aa:00:00:00:67", "10.0.200.95"
    freeze = "permanent"
    try:
        freeze_peer_binding(tgen, mac, addr, freeze)
        expect(peer_installed, leaf2, mac, addr, False)

        dad_freeze(leaf2, None, old=freeze)
        freeze = None
        expect(peer_installed, leaf2, mac, addr, True)
        assert frozen_peer(leaf2, mac, addr) is None
    finally:
        unfreeze_peer_binding(tgen, mac, addr, freeze)


def test_frozen_peer_kept_by_a_permanent_freeze():
    """A MAC and an address of it frozen as the peer's for 30 s, neither in
    the kernel. The freeze turns permanent before then: past the 30 s
    both are still frozen and out of the kernel, the old recovery
    deadline went with the change."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    mac, addr = "02:aa:00:00:00:68", "10.0.200.94"
    freeze = 30
    try:
        freeze_peer_binding(tgen, mac, addr, freeze)
        assert peer_installed(leaf2, mac, addr, False) is None
        dad_freeze(leaf2, "permanent")
        # a recovery would end the freeze within the 30 s
        topotest.run_and_expect(
            lambda: frozen_peer(leaf2, mac, addr) is not None,
            True,
            count=freeze + 5,
            wait=1,
        )
        res = frozen_peer(leaf2, mac, addr)
        assert res is None, "past the old deadline: %s" % res
        assert peer_installed(leaf2, mac, addr, False) is None
    finally:
        unfreeze_peer_binding(tgen, mac, addr, "permanent")
