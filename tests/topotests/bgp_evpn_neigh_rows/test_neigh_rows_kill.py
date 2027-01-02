#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The kernel's neighbor rows of EVPN hosts that nobody names any more when zebra
starts.

The topology, the hosts and the configuration are those of bgp_evpn_irb_mh in
its second mode. zebra on leaf1 is killed, h2 leaves while it is away, and
zebra starts without a graceful restart: h2's rows on leaf1's vlan100 go once
the start is over. Those of hx, whose routes are there, stay.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(os.path.join(CWD, "../bgp_evpn_irb_mh"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.topogen import get_topogen

from irb_mh_common import (
    HOSTS,
    case_config,
    case_convergence,
    check_host_route,
    expect,
    mode2_dataplane,
    ping,
    start,
    vip,
    vip6,
)
from irb_edge_common import host_mac
from neigh_rows_common import check_rows, rows
from neigh_rows_segment import SVI, VNI, everybody_speaks, hosts_rows

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

# zebra's start without a graceful restart is over long before, seconds
START_OVER = 150


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, mode2_dataplane)


def teardown_module(_mod):
    get_topogen().stop_topology()


def hx_speaks(tgen):
    "leaf2 forgets a host that is silent for long."
    for gw in (vip(VNI), vip6(VNI)):
        expect(ping, tgen.gears["hx"], gw)


def test_leftover_rows_after_a_kill():
    """zebra on leaf1 is killed and bgpd stays. h2 leaves, leaf2 withdraws
    its routes. zebra is started: nothing names h2 any more, and its rows go
    once the start is over. The rows of hx, whose routes are there, stay."""
    tgen = get_topogen()
    case_convergence(tgen)
    case_config(tgen, 2, 0)
    leaf1, leaf2 = tgen.gears["leaf1"], tgen.gears["leaf2"]
    everybody_speaks(tgen)
    addresses = [HOSTS["h2"]["ip"], HOSTS["h2"]["ip6"]]
    mac = host_mac(tgen.gears["h2"])
    kill_router_daemons(tgen, "leaf1", ["zebra"], save_config=False)
    try:
        leaf2.cmd_raises("ip link set %s down" % HOSTS["h2"]["port"])
        for ip in addresses:
            leaf2.cmd("ip neigh del %s dev %s" % (ip, SVI))
            expect(
                check_host_route,
                tgen,
                "leaf2",
                VNI,
                ip,
                mac=mac,
                esi=None,
                present=False,
            )
        left = rows(leaf1, SVI)
        assert all(ip in left for ip in addresses), "leaf1 lost them: %s" % left
    finally:
        start_router_daemons(tgen, "leaf1", ["zebra"])
    hx_speaks(tgen)
    expect(check_rows, leaf1, hosts_rows(tgen, "hx"), SVI, count=60)

    def check_gone():
        found = rows(leaf1, SVI)
        left = {ip: found[ip] for ip in addresses if ip in found}
        return "leaf1 %s still has %s" % (SVI, left) if left else None

    expect(check_gone, count=START_OVER // 5, wait=5)
    hx_speaks(tgen)
    expect(check_rows, leaf1, hosts_rows(tgen, "hx"), SVI)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
