#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A restarted zebra and the static and inactive entries it finds in the
kernel.

Topology, fixtures and helpers: irb_receive_common.py.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from irb_edge_common import (
    check_std,
    check_type2,
    expect,
    zebra_mac,
)
from lib.common_config import (
    kill_router_daemons,
    start_router_daemons,
)
from lib.evpn import (
    evpn_vxlan_dynamic_nh_fdb_reject,
)
from lib.topolog import (
    logger,
)
from irb_receive_common import (
    test_evpn_convergence,
    pytestmark,
    setup_module,
    teardown_module,
    ESI,
    FRAME,
    INJ_IP,
    INJ_RD,
    _tgen,
    check_fdb_remote,
    check_injected_paths,
    check_remote_mac,
    check_sync_mac,
    check_tracked_inactive,
    ensure_es,
    fdb_entries,
    fdb_rows,
    gr_reads,
    inject,
    leaf_python,
    reload_injector,
    route,
    short_sync_hold,
    stop_injector,
)

pytestmark = pytestmark + [
    pytest.mark.skip(
        reason="not converted to the model yet: the EVPN files of leaf1, leaf2 and spine, and the run-time text of the modules"
    )
]


def test_restarted_zebra_makes_retained_static_mac_dynamic():
    """zebra -K: a peer's static MAC is in the kernel as zebra wrote it
    (sticky, no extern_learn). zebra goes, the peer's route becomes
    dynamic, zebra comes back gracefully: it takes the retained entry for
    its own and replaces it with a dynamic one."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    mac = "02:aa:00:00:00:5c"
    inject(tgen, [route(mac, static=True)])
    expect(check_fdb_remote, leaf2, mac, 100, True)
    options = leaf2.net.daemons_options.get("zebra", "")
    try:
        kill_router_daemons(tgen, "leaf2", ["zebra"], save_config=False)
        assert check_fdb_remote(leaf2, mac, 100, True) is None
        reload_injector(tgen, [route(mac, static=False)])
        expect(check_injected_paths, leaf2, INJ_RD % 100, {mac: False})
        leaf2.net.daemons_options["zebra"] = (options + " -K 60").strip()
        start_router_daemons(tgen, "leaf2", ["zebra"])
        expect(check_fdb_remote, leaf2, mac, 100, False, count=90)
        expect(check_remote_mac, leaf2, 100, mac, True)
    finally:
        stop_injector()
        leaf2.net.daemons_options["zebra"] = options
        kill_router_daemons(tgen, "leaf2", ["zebra"], save_config=False)
        start_router_daemons(tgen, "leaf2", ["zebra"])
        expect(check_std, tgen, "leaf2", only_irb=True, count=90)


def test_restarted_zebra_makes_a_static_entry_read_after_bgp_dynamic():
    """zebra -K, bgpd's route first: the kernel can answer zebra's read
    after zebra applied bgpd's dynamic route for the MAC, by a replace that
    keeps the earlier zebra's static (sticky) entry. Nothing outside zebra
    orders the read and the route, so the test holds the retained entry
    back from the read and hands it to zebra after the route, as the
    earlier zebra wrote it: zebra takes it for its own and replaces it with
    a dynamic one."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    mac = "02:aa:00:00:00:70"
    retained = (
        "bridge fdb replace %s dev vxlan0 master self static sticky vlan 100 "
        "dst %s src_vni 100" % (mac, INJ_IP)
    )
    drop = [
        "bridge fdb del %s dev vxlan0 master vlan 100" % mac,
        "bridge fdb del %s dev vxlan0 self dst %s src_vni 100" % (mac, INJ_IP),
    ]
    inject(tgen, [route(mac, static=True)])
    expect(check_fdb_remote, leaf2, mac, 100, True)
    options = leaf2.net.daemons_options.get("zebra", "")
    try:
        kill_router_daemons(tgen, "leaf2", ["zebra"], save_config=False)
        logger.info("retained: %s", fdb_rows(leaf2, mac))
        assert check_fdb_remote(leaf2, mac, 100, True) is None
        reload_injector(tgen, [route(mac, static=False)])
        expect(check_injected_paths, leaf2, INJ_RD % 100, {mac: False})
        for cmd in drop:
            leaf2.cmd_raises(cmd)
        assert not fdb_rows(leaf2, mac), fdb_rows(leaf2, mac)

        leaf2.net.daemons_options["zebra"] = (options + " -K 60").strip()
        start_router_daemons(tgen, "leaf2", ["zebra"])
        expect(check_remote_mac, leaf2, 100, mac, True, count=90)
        expect(check_fdb_remote, leaf2, mac, 100, False)
        assert not gr_reads(leaf2, mac), gr_reads(leaf2, mac)

        leaf2.cmd_raises(retained)
        logger.info("handed to zebra: %s", fdb_rows(leaf2, mac))

        def read():
            if gr_reads(leaf2, mac):
                return None
            return "leaf2: zebra did not read the entry of %s as retained" % mac

        expect(read)
        expect(check_fdb_remote, leaf2, mac, 100, False)
        expect(check_remote_mac, leaf2, 100, mac, True)
    finally:
        stop_injector()
        leaf2.net.daemons_options["zebra"] = options
        kill_router_daemons(tgen, "leaf2", ["zebra"], save_config=False)
        for cmd in drop:
            leaf2.run(cmd)
        start_router_daemons(tgen, "leaf2", ["zebra"])
        expect(check_std, tgen, "leaf2", only_irb=True, count=90)


def test_restarted_zebra_makes_retained_static_es_mac_dynamic():
    """zebra -K with an ES MAC: zebra wrote the peer's static route on
    leaf1's ES 2 through the ES's nexthop group, sticky. zebra goes, the
    route becomes dynamic, zebra comes back gracefully: the bridge's entry
    and vxlan0's own entry are dynamic, still through a nexthop group."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    reason = evpn_vxlan_dynamic_nh_fdb_reject(leaf2)
    if reason:
        pytest.skip(reason)
    ensure_es(tgen)
    mac = "02:aa:00:00:00:60"

    def entries(static):
        master, own = fdb_entries(leaf2, mac)
        if not master or not own:
            return "leaf2 %s: bridge entry %s, vxlan0 entry %s" % (mac, master, own)
        for e in (master, own):
            if ("sticky" in e.get("flags", [])) != static:
                return "leaf2 %s: %s, expected static %s" % (mac, e, static)
        return None

    inject(tgen, [dict(route(mac), esi=ESI[2])])
    expect(entries, True)
    options = leaf2.net.daemons_options.get("zebra", "")
    try:
        kill_router_daemons(tgen, "leaf2", ["zebra"], save_config=False)
        assert entries(True) is None
        reload_injector(tgen, [dict(route(mac, static=False), esi=ESI[2])])
        expect(check_injected_paths, leaf2, INJ_RD % 100, {mac: False})
        leaf2.net.daemons_options["zebra"] = (options + " -K 60").strip()
        start_router_daemons(tgen, "leaf2", ["zebra"])
        expect(entries, False, count=90)
    finally:
        stop_injector()
        leaf2.net.daemons_options["zebra"] = options
        kill_router_daemons(tgen, "leaf2", ["zebra"], save_config=False)
        start_router_daemons(tgen, "leaf2", ["zebra"])
        expect(check_std, tgen, "leaf2", only_irb=True, count=90)


def test_inactive_es_mac_comes_back_with_its_host():
    """A peer's sync route on leaf2's ES 1 for a host MAC: zebra has the MAC
    local inactive and the bridge a static entry on the ES's port. The
    route goes, zebra drops the static flag past the hold time and writes
    the entry back as a dynamic one. It stays inactive, and the bridge
    tracks its activity, until the host sends: one frame and zebra has the
    MAC active, leaf2 advertises it itself."""
    tgen = _tgen()
    ensure_es(tgen)
    leaf2, spine = tgen.gears["leaf2"], tgen.gears["spine"]
    short_sync_hold(leaf2)
    host = "02:aa:00:00:00:65"
    try:
        inject(tgen, [dict(route(host, static=False), esi=ESI[1])])
        expect(check_sync_mac, leaf2, 100, host, True)
        stop_injector()
        expect(check_tracked_inactive, leaf2, "esbond", host)

        logger.info("frame: %s", leaf_python(leaf2, FRAME, host, "esp"))

        def active():
            m = zebra_mac(leaf2, 100, host) or {}
            if m.get("type") != "local" or m.get("localInactive"):
                return "leaf2 vni 100 %s: %s, expected local active" % (host, m)
            return None

        expect(active, count=30)
        expect(
            check_type2,
            spine,
            leaf2,
            100,
            present=[(host, None)],
            static=False,
            must_not=("ND:Proxy",),
            only_macs=[host],
        )
    finally:
        stop_injector()
        leaf2.run("bridge fdb del %s dev esbond master vlan 100" % host)
