#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
zebra starts and reads the devices in the kernel's order, not in the order
they were made: it refuses the same routes of peers as before.
"""

import os
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413,W0611
from lib.common_config import kill_router_daemons, start_router_daemons

from owned_macs_common import (
    add_dummy,
    add_macvlan,
    add_svi,
    check_fdb_local,
    check_installed,
    check_link,
    check_out,
    check_ready,
    check_refused_more,
    enter_bridge,
    expect,
    inject,
    refused,
    route,
    running,
    setup_module,
    stop_injector,
    teardown_module,
)

PORT_MAC = "02:aa:00:00:04:01"
SVI_MAC = "02:aa:00:00:04:02"
MACVLAN_MAC = "02:aa:00:00:04:03"
HOST_MAC = "02:aa:00:00:04:04"


def test_evpn_convergence():
    tgen = running()
    expect(check_ready, tgen)


def test_order_at_start():
    """A port, the SVI of bridge domain 100 and a macvlan on it have MACs of a
    peer's hosts, a fourth host's MAC is no device's. zebra starts again: the
    three are refused as before, the fourth is installed."""
    tgen = running()
    leaf2 = tgen.gears["leaf2"]
    own = (PORT_MAC, SVI_MAC, MACVLAN_MAC)

    def judged():
        for mac in own:
            r = check_out(leaf2, 100, mac)
            if r:
                return r
        return check_installed(leaf2, 100, HOST_MAC)

    try:
        add_dummy(leaf2, "devs1", PORT_MAC)
        enter_bridge(leaf2, "devs1")
        add_svi(leaf2, 100, SVI_MAC)
        add_macvlan(leaf2, "gw100", "vlan100", MACVLAN_MAC)
        expect(check_link, leaf2, "gw100", MACVLAN_MAC)
        before = refused(leaf2, 100)
        inject(tgen, [route(m, static=False) for m in own + (HOST_MAC,)])
        expect(check_refused_more, leaf2, 100, before + 2)
        expect(judged)

        kill_router_daemons(tgen, "leaf2", ["zebra"], save_config=False)
        start_router_daemons(tgen, "leaf2", ["zebra"])
        expect(check_link, leaf2, "gw100", MACVLAN_MAC, count=60)
        expect(check_refused_more, leaf2, 100, 2, count=60)
        expect(judged)
        for vni in (100, 200):
            assert check_fdb_local(leaf2, PORT_MAC, vni) is None
    finally:
        stop_injector()
        for dev in ("devs1", "gw100", "vlan100"):
            leaf2.run("ip link del %s" % dev)
