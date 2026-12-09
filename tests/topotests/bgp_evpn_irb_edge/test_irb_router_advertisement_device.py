#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The device decides what the leaf sends.

Topology, fixtures and helpers: irb_router_advertisement_common.py.
"""

import os
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from irb_edge_common import (
    VLL,
    VMAC6,
    addr,
    expect,
    vip6,
)
from irb_ra_common import (
    Capture,
    check_ra_oper,
    check_routers,
    ra_sent,
)
from irb_router_advertisement_common import (
    test_evpn_convergence,
    pytestmark,
    setup_module_sending as setup_module,
    teardown_module,
    H1DEV,
    ROUTER,
    _tgen,
    no_departure,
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


def test_the_device_decides():
    """The node sends while the device of the source set has the set's
    link-local and is up, and says why it does not: device-down for a
    device that is down or protodown, no-source-address without the
    link-local, no-device without a device of the set's MAC, wrong-vrf
    for a device outside the tenant's VRF. Nothing is announced on the
    way, and the advertisements come back with the device."""
    tgen = _tgen()
    h1, leaf1, leaf2 = (tgen.gears[n] for n in ("h1", "leaf1", "leaf2"))
    expect(check_ra_oper, leaf1, 100, "sending", oper_device="gw100v6")
    cap = Capture(h1, H1DEV)

    def sending_again():
        expect(
            check_ra_oper,
            leaf1,
            100,
            "sending",
            oper_device="gw100v6",
            oper_source_address=VLL,
        )
        wait_sent(leaf1, 1)

    def stopped(state, detail):
        expect(check_ra_oper, leaf1, 100, state, detail, oper_device=None)
        sent = ra_sent(leaf1, 100)
        wait_sent(leaf2, 2)
        assert ra_sent(leaf1, 100) == sent

    leaf1.cmd_raises("ip link set gw100v6 down")
    stopped("device-down", "gw100v6")
    leaf1.cmd_raises("ip link set gw100v6 up")
    # the kernel drops IPv6 addresses with the link
    for a in (VLL + "/64", vip6(100) + "/128"):
        leaf1.cmd_raises("ip addr replace %s dev gw100v6 nodad" % a)
    sending_again()

    leaf1.cmd_raises("ip link set gw100v6 protodown on")
    stopped("device-down", "gw100v6")
    leaf1.cmd_raises("ip link set gw100v6 protodown off")
    sending_again()

    addr(leaf1, "gw100v6", VLL + "/64", add=False)
    stopped("no-source-address", "%s is not on gw100v6" % VLL)
    addr(leaf1, "gw100v6", VLL + "/64")
    sending_again()

    leaf1.cmd_raises("ip link set gw100v6 address 00:00:5e:00:02:99")
    stopped("no-device", "no device with MAC %s" % VMAC6)
    leaf1.cmd_raises("ip link set gw100v6 address %s" % VMAC6)
    sending_again()

    leaf1.cmd_raises("ip link set gw100v6 nomaster")
    stopped("wrong-vrf", "gw100v6 is in VRF default")
    leaf1.cmd_raises("ip link set gw100v6 master t10")
    for a in (VLL + "/64", vip6(100) + "/128"):
        leaf1.cmd_raises("ip addr replace %s dev gw100v6 nodad" % a)
    sending_again()

    ras, _ = cap.stop()
    no_departure(ras)
    expect(check_routers, h1, H1DEV, ROUTER)
