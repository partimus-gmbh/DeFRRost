#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Duplicate address detection: a frozen MAC that an anycast set takes.

Topology, fixtures and helpers: irb_receive_common.py.
"""

import os
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from irb_edge_common import (
    ROOT,
    add_macvlan,
    check_std,
    check_type2,
    edit_ok,
    keep_bgp,
    expect,
    host_mac,
    services,
    std_services,
    vip,
    vpls,
    zebra_mac,
    zebra_neigh,
    set_dad,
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
    check_mac_is_gateway,
    check_mac_local,
    check_remote_mac,
    inject,
    local_duplicate_neigh,
    reload_injector,
    route,
    stop_injector,
)

import pytest

pytestmark = pytestmark + [
    pytest.mark.skip(
        reason="not converted to the model yet: the EVPN files of leaf1, leaf2 and spine, and the run-time text of the modules"
    )
]


def test_frozen_mac_taken_by_gateway():
    """h2's MAC, with an address on it, moves to a peer and back until
    duplicate address detection freezes it as local, not advertised, and
    the address with it. Then a second anycast set of VNI 200 takes the
    MAC and the address: once the freeze would have ended, leaf2 still
    advertises exactly the set's route (mac-ip, no MAC-only route), and
    zebra has no duplicate, neither the MAC nor the address."""
    tgen = _tgen()
    leaf2, spine, h2 = tgen.gears["leaf2"], tgen.gears["spine"], tgen.gears["h2"]
    mac, addr, freeze = "02:aa:00:00:00:64", "10.0.200.98", 30
    orig = host_mac(h2)
    gw2 = {"name": "gw2", "mac": mac, "ipv4": [addr]}

    def host_sends():
        h2.run("ip link set h2-eth0 address %s" % mac)
        h2.run("ip addr add %s/24 dev h2-eth0" % addr)
        h2.run("ping -c 1 -W 1 -I %s %s" % (addr, vip(200)))
        h2.run("ip addr del %s/24 dev h2-eth0" % addr)
        h2.run("ip link set h2-eth0 address %s" % orig)

    def duplicate():
        m = zebra_mac(leaf2, 200, mac) or {}
        return None if m.get("isDuplicate") else "%s not duplicate: %s" % (mac, m)

    def routes():
        return check_type2(
            spine, leaf2, 200, present=[(mac, addr)], exact=True, only_macs=[mac]
        )

    set_dad(
        leaf2,
        {"detect": "enable", "max-moves": 3, "detection-time": 60, "freeze": freeze},
    )
    try:
        # the peer takes the MAC, h2 takes it back, until frozen as local
        seq = 0
        for _ in range(6):
            seq += 5
            routes_now = [route(mac, vni=200, static=False, seq=seq)]
            if seq == 5:
                inject(tgen, routes_now)
            else:
                reload_injector(tgen, routes_now)
            expect(check_remote_mac, leaf2, 200, mac, True)
            host_sends()
            expect(check_mac_local, leaf2, 200, mac, irb=False)
            if duplicate() is None:
                break
        expect(duplicate)
        expect(local_duplicate_neigh, leaf2, mac, addr)
        add_macvlan(leaf2, "gw200b", "vlan200", mac)
        leaf2.cmd_raises("ip addr add %s/32 dev gw200b" % addr)
        irb = {"anycast": [gw2], "dataplane": {"linux": {"anycast-on-svi": "gw"}}}
        edit_ok(leaf2, "merge", ROOT, services(vpls(200, irb)))
        expect(check_mac_is_gateway, leaf2, mac, 200)
        expect(routes)
        # past the freeze: an extra route would show up meanwhile
        topotest.run_and_expect(
            lambda: routes() is not None, True, count=freeze + 5, wait=1
        )
        res = routes()
        assert res is None, "after the freeze: %s" % res
        m = zebra_mac(leaf2, 200, mac) or {}
        assert not m.get("isDuplicate"), "the set's MAC is duplicate: %s" % m
        n = zebra_neigh(leaf2, 200, addr) or {}
        assert n.get("type") == "local" and not n.get("isDuplicate"), (
            "the set's address is duplicate: %s" % n
        )
    finally:
        stop_injector()
        edit_ok(leaf2, "replace", ROOT, keep_bgp(leaf2, std_services("leaf2")))
        leaf2.run("ip link del gw200b")
        set_dad(leaf2, {"freeze": None, "max-moves": None, "detection-time": None})
        h2.run("ip neigh flush all")
        expect(check_std, tgen, "leaf2", only_irb=True, count=60)
