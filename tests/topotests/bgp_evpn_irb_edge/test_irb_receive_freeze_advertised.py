#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Duplicate address detection: what the freeze withdraws of what the
leaf advertised, and an address an anycast set takes.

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
    config,
    edit_ok,
    expect,
    host_mac,
    host_speaks,
    services,
    set_leaf,
    std_services,
    vip,
    vpls,
    zebra_mac,
    zebra_neigh,
)
from irb_receive_common import (
    test_evpn_convergence,
    pytestmark,
    setup_module,
    teardown_module,
    DAD_BGP,
    _tgen,
    check_dad_policy,
    check_injected_gone,
    check_mac_local,
    check_remote_mac,
    dad_freeze,
    freeze_peer_binding,
    inject,
    injector,
    leaf2_sends,
    local_duplicate_neigh,
    reload_injector,
    route,
    stays_withdrawn,
    stop_injector,
    unfreeze_peer_binding,
)

import pytest

pytestmark = pytestmark + [
    pytest.mark.skip(
        reason="not converted to the model yet: the EVPN files of leaf1, leaf2 and spine, and the run-time text of the modules"
    )
]


def test_freeze_withdraws_an_advertised_duplicate():
    """Warn-only detection: h2's MAC moves to a peer and back until it is a
    duplicate, h2's at last, and leaf2 advertises it and h2's address
    with it. The freeze comes: leaf2 withdraws both, and keeps them
    withdrawn when the MAC/IP advertisement of the bridge domain is
    switched off and on, which sends BGP all local entries again, and
    when the kernel's entry of the MAC turns sticky and back, an update
    of the frozen MAC that zebra applies, and when h2 speaks again. The
    freeze goes: leaf2 advertises both again, still duplicates."""
    tgen = _tgen()
    leaf2, h2 = tgen.gears["leaf2"], tgen.gears["h2"]
    mac, addr = "02:aa:00:00:00:69", "10.0.200.93"
    keys = [(mac, None), (mac, addr)]
    orig = host_mac(h2)
    freeze = None
    adv = "domain[name=dc]/evpn/mac-ip/advertise"

    def host_sends():
        h2.run("ip link set h2-eth0 address %s" % mac)
        h2.run("ip addr add %s/24 dev h2-eth0" % addr)
        h2.run("ping -c 1 -W 1 -I %s %s" % (addr, vip(200)))

    def local_duplicate(sticky=None):
        m = zebra_mac(leaf2, 200, mac) or {}
        if m.get("type") != "local" or not m.get("isDuplicate"):
            return "leaf2 vni 200 %s: %s, expected local duplicate" % (mac, m)
        if sticky is not None and bool(m.get("stickyMac")) != sticky:
            return "leaf2 vni 200 %s: %s, expected sticky %s" % (mac, m, sticky)
        return None

    def fdb(kind):
        leaf2.cmd_raises(
            "bridge fdb replace %s dev leaf2-eth1 master vlan 200 %s" % (mac, kind)
        )

    config(
        leaf2,
        DAD_BGP + "dup-addr-detection\n" + "dup-addr-detection max-moves 4 time 60\n",
    )
    expect(check_dad_policy, leaf2, None)
    try:
        stop_injector()
        seq = 0
        for _ in range(6):
            host_sends()
            expect(check_mac_local, leaf2, 200, mac, irb=False)
            if local_duplicate() is None:
                break
            local = (zebra_mac(leaf2, 200, mac) or {}).get("localSequence", 0)
            seq = max(seq, local) + 5
            routes_now = [route(mac, vni=200, static=False, seq=seq)]
            if "proc" not in injector:
                inject(tgen, routes_now)
            else:
                reload_injector(tgen, routes_now)
            expect(check_remote_mac, leaf2, 200, mac, True)
        expect(local_duplicate)
        # the peer's route goes, h2 has the MAC alone: warn only, advertised
        stop_injector()
        expect(check_injected_gone, leaf2)
        expect(leaf2_sends, tgen, mac, keys, True)

        dad_freeze(leaf2, "permanent")
        freeze = "permanent"
        expect(leaf2_sends, tgen, mac, keys, False)
        assert local_duplicate() is None

        set_leaf(leaf2, 200, adv, "disable")
        set_leaf(leaf2, 200, adv, "enable")
        expect(check_std, tgen, "leaf2", only_irb=True, count=60)
        stays_withdrawn(tgen, mac, keys, 5)

        fdb("dynamic sticky")
        expect(local_duplicate, sticky=True)
        stays_withdrawn(tgen, mac, keys, 5)
        fdb("dynamic")
        expect(local_duplicate, sticky=False)
        stays_withdrawn(tgen, mac, keys, 5)

        # h2 speaks again, to a leaf that is still frozen
        host_speaks(h2, leaf2, 200, addr, mac, vip(200))
        stays_withdrawn(tgen, mac, keys, 2)

        dad_freeze(leaf2, None, old=freeze)
        freeze = None
        expect(leaf2_sends, tgen, mac, keys, True)
        assert local_duplicate() is None
    finally:
        stop_injector()
        h2.run("ip addr del %s/24 dev h2-eth0" % addr)
        h2.run("ip link set h2-eth0 address %s" % orig)
        edit_ok(leaf2, "replace", ROOT, std_services("leaf2"))
        leaf2.vtysh_cmd("clear evpn dup-addr vni 200 mac %s" % mac)
        unfreeze_peer_binding(tgen, mac, addr, freeze)


def test_frozen_peer_mac_takes_its_addresses_out_of_bgp():
    """h2 has a MAC and an address on it, leaf2 advertises both. The MAC
    moves to a peer and back until it is frozen as the peer's: leaf2
    withdraws the address too, its MAC is not local any more, and the
    freeze does not keep the old advertisement. It stays leaf2's own
    neighbor, a duplicate with the MAC."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    mac, addr = "02:aa:00:00:00:6c", "10.0.200.90"
    keys = [(mac, None), (mac, addr)]
    try:
        freeze_peer_binding(tgen, mac, addr, "permanent", bind="host")
        expect(leaf2_sends, tgen, mac, keys, False)
        assert local_duplicate_neigh(leaf2, mac, addr) is None
        stays_withdrawn(tgen, mac, keys, 5)
    finally:
        unfreeze_peer_binding(tgen, mac, addr, "permanent")


def test_frozen_address_taken_by_gateway():
    """A MAC is frozen as a peer's and leaf2 learns an address on it, a
    duplicate with the MAC. A second anycast set of VNI 200 takes the
    address with a MAC of its own: the address is the set's, bound to the
    set's MAC, and no duplicate any more."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    mac, addr = "02:aa:00:00:00:6d", "10.0.200.89"
    set_mac = "02:aa:00:00:00:6e"
    gw2 = {"name": "gw2", "mac": set_mac, "ipv4": [addr]}

    def the_sets():
        n = zebra_neigh(leaf2, 200, addr) or {}
        if n.get("type") != "local" or n.get("mac") != set_mac:
            return "leaf2 vni 200 %s: %s, expected the set's" % (addr, n)
        return None

    try:
        freeze_peer_binding(tgen, mac, addr, "permanent", bind="late")
        add_macvlan(leaf2, "gw200b", "vlan200", set_mac)
        leaf2.cmd_raises("ip addr add %s/32 dev gw200b" % addr)
        irb = {"anycast": [gw2], "dataplane": {"linux": {"anycast-on-svi": "gw"}}}
        edit_ok(leaf2, "merge", ROOT, services(vpls(200, irb)))
        expect(the_sets)
        n = zebra_neigh(leaf2, 200, addr) or {}
        assert not n.get("isDuplicate"), "the set's address is duplicate: %s" % n
    finally:
        edit_ok(leaf2, "replace", ROOT, std_services("leaf2"))
        leaf2.run("ip link del gw200b")
        unfreeze_peer_binding(tgen, mac, addr, "permanent")
