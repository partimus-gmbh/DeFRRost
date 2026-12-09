#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A node that stops, and a zebra that stops with IPv6 ND on the device.

Topology, fixtures and helpers: irb_router_advertisement_common.py.
"""

import os
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from irb_edge_common import (
    LEAVES,
    VLL,
    VMAC6,
    check_vteps,
    config,
    expect,
)
from irb_ra_common import (
    Capture,
    check_ra_oper,
    check_routers,
    ra_oper,
    ra_sent,
)
from lib.common_config import (
    start_router_daemons,
)
from irb_router_advertisement_common import (
    test_evpn_convergence,
    pytestmark,
    setup_module_sending as setup_module,
    teardown_module,
    FAST,
    H1DEV,
    ROUTER,
    _tgen,
    apply,
    no_departure,
    stop_zebra,
    wait_sent,
)

import pytest

pytestmark = pytestmark + [
    pytest.mark.skip(
        reason="not converted to the model yet: the EVPN files of leaf1, leaf2 and spine, and the run-time text of the modules"
    )
]


# runs on a classic bgpd, with the files under classic/
CLASSIC_BGPD = True


def test_a_node_stops_and_the_router_stays():
    """leaf1 stops sending in every way it can: admin-state disable, the
    configuration removed, zebra stopped. It never announces that, because
    leaf2 still serves the router: h1 sees no advertisement with router
    lifetime 0 and keeps its default router throughout."""
    tgen = _tgen()
    h1, leaf1, leaf2 = (tgen.gears[n] for n in ("h1", "leaf1", "leaf2"))
    expect(check_routers, h1, H1DEV, ROUTER, count=40)
    cap = Capture(h1, H1DEV)

    off = dict(FAST)
    off["admin-state"] = "disable"
    apply(leaf1, off)
    expect(
        check_ra_oper,
        leaf1,
        100,
        "disabled",
        oper_device=None,
        oper_source_address=None,
    )
    sent = ra_sent(leaf1, 100)
    wait_sent(leaf2, 2)
    assert ra_sent(leaf1, 100) == sent
    expect(check_routers, h1, H1DEV, ROUTER)

    apply(leaf1, dict(FAST))
    expect(check_ra_oper, leaf1, 100, "sending", oper_device="gw100v6")
    apply(leaf1, None)
    assert ra_oper(leaf1, 100) == {}
    wait_sent(leaf2, 2)
    expect(check_routers, h1, H1DEV, ROUTER)

    apply(leaf1, dict(FAST))
    expect(check_ra_oper, leaf1, 100, "sending", oper_device="gw100v6")
    stop_zebra(leaf1)
    wait_sent(leaf2, 2)
    expect(check_routers, h1, H1DEV, ROUTER)

    ras, _ = cap.stop()
    no_departure(ras)

    # zebra is back and sends again, from mgmtd's replay of the configuration
    start_router_daemons(tgen, "leaf1", ["zebra"])
    expect(check_ra_oper, leaf1, 100, "sending", oper_device="gw100v6", count=60)
    wait_sent(leaf1, 2)
    expect(check_vteps, tgen, count=60)


def test_zebra_stops_with_ipv6_nd_on_the_device():
    """leaf1's sending device also has 'ipv6 nd' advertisements switched
    on, which rest. When zebra stops they stay silent too: h1 sees no
    advertisement with router lifetime 0 and keeps the router that leaf2
    still serves."""
    tgen = _tgen()
    h1, leaf1, leaf2 = (tgen.gears[n] for n in ("h1", "leaf1", "leaf2"))
    own = "configure terminal\ninterface gw100v6 vrf t10\n"
    for name in LEAVES:
        apply(tgen.gears[name], dict(FAST))
    config(leaf1, own + "no ipv6 nd suppress-ra\n")
    expect(check_ra_oper, leaf1, 100, "sending", oper_device="gw100v6")
    expect(check_routers, h1, H1DEV, ROUTER, count=40)

    cap = Capture(h1, H1DEV)
    wait_sent(leaf1, 1)
    stop_zebra(leaf1)
    wait_sent(leaf2, 2)
    ras, _ = cap.stop()
    no_departure(ras)
    assert {(r["src"], r["smac"]) for r in ras} == {(VLL, VMAC6)}, ras
    expect(check_routers, h1, H1DEV, ROUTER)

    start_router_daemons(tgen, "leaf1", ["zebra"])
    expect(check_ra_oper, leaf1, 100, "sending", oper_device="gw100v6", count=60)
    config(leaf1, own + "ipv6 nd suppress-ra\n")
    wait_sent(leaf1, 2)
    expect(check_vteps, tgen, count=60)
