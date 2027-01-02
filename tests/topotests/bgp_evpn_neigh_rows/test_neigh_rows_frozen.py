#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
An address moves to a MAC that is frozen as a duplicate.

The topology and the peer that sends the routes are those of
irb_receive_common.py in bgp_evpn_irb_edge. leaf2 has the remote row of the
address with its first MAC. The peer then binds the address to a second MAC,
which leaf2 holds still as a duplicate, and withdraws the first binding. The
address is held still with it. Its row goes: with the first MAC it would lead
to where the address is no more.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(os.path.join(CWD, "../bgp_evpn_irb_edge"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.topogen import get_topogen

from irb_edge_common import expect
from irb_receive_common import (
    clear_duplicate_mac,
    freeze_peer_binding,
    frozen_peer,
    pytestmark,
    reload_injector,
    route,
    setup_module,
    teardown_module,
    test_evpn_convergence,
    unfreeze_peer_binding,
)
from neigh_rows_common import check_rows

SVI = "vlan200"
FROZEN_MAC = "02:aa:00:00:00:71"
# it is held still with its MAC from the beginning
OTHER_IP = "10.0.200.71"


@pytest.mark.parametrize(
    "ip, mac",
    [
        ("10.0.200.72", "02:aa:00:00:00:72"),
        ("2001:db8:200::73", "02:aa:00:00:00:73"),
    ],
    ids=["IPv4", "IPv6"],
)
def test_address_moves_to_a_frozen_mac(ip, mac):
    """No row is there while the MAC is held still, and the one of the second
    binding is once it is not."""
    # each case puts back what it changed: one that failed does not skip the other
    tgen = get_topogen()
    leaf2 = tgen.gears["leaf2"]
    try:
        frozen = freeze_peer_binding(tgen, FROZEN_MAC, OTHER_IP, "permanent")
        first = route(mac, ip, vni=200, static=False)
        second = route(FROZEN_MAC, ip, vni=200, static=False, seq=frozen[0]["seq"])

        reload_injector(tgen, frozen + [first])
        expect(check_rows, leaf2, {ip: ("remote", mac)}, SVI)
        # the new binding comes before the old one goes, as of a peer
        reload_injector(tgen, frozen + [first, second])
        expect(frozen_peer, leaf2, FROZEN_MAC, ip)
        reload_injector(tgen, frozen + [second])
        expect(check_rows, leaf2, {ip: ("none", None)}, SVI, count=20)

        clear_duplicate_mac(leaf2, FROZEN_MAC)
        expect(check_rows, leaf2, {ip: ("remote", FROZEN_MAC)}, SVI)
    finally:
        unfreeze_peer_binding(tgen, FROZEN_MAC, OTHER_IP, "permanent")


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
