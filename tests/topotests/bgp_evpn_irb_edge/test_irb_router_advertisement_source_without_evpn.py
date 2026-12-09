#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Router advertisements of a bridge domain with advertise-all-vni of a
classic bgpd off: they follow the binding of the bridge domain to its SVI.

Topology, fixtures and helpers: irb_router_advertisement_source_common.py.
"""

import pytest

import os
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from irb_edge_common import LEAVES, MODULE, ROOT, config, edit_ok, expect
from irb_ra_common import check_ra_oper, ra_sent
from irb_router_advertisement_source_common import (  # pylint: disable=unused-import
    test_evpn_convergence,
    pytestmark,
    setup_module,
    teardown_module,
    FAST,
    _tgen,
    apply,
    wait_sent,
)


# its subject is a command of a classic bgpd
CLASSIC_BGPD = True

pytestmark = pytestmark + [
    pytest.mark.skip(
        reason="tests a classic BGP command that is gone: no advertise-all-vni"
    )
]


def test_binding_changes_without_evpn():
    """With EVPN switched off in BGP on leaf1 the router advertisements go
    on, and they follow what binds the bridge domain to its SVI: the
    tenant's VRF, and the VLAN the bridge maps the VNI to. Nothing else
    changes meanwhile, no interface and no address."""
    tgen = _tgen()
    leaf1, leaf2 = tgen.gears["leaf1"], tgen.gears["leaf2"]
    for name in LEAVES:
        apply(tgen.gears[name], dict(FAST))
    expect(check_ra_oper, leaf1, 100, "sending", oper_device="gw100v6")
    config(
        leaf1,
        "configure terminal\nrouter bgp 65000\naddress-family l2vpn evpn\n"
        "no advertise-all-vni\n",
    )

    def no_evpn():
        out = leaf1.vtysh_cmd("show evpn vni json", isjson=True)
        return None if not out else out

    expect(no_evpn)
    wait_sent(leaf1, 2)

    def stopped():
        expect(check_ra_oper, leaf1, 100, "not-bound", oper_device=None)
        sent = ra_sent(leaf1, 100)
        wait_sent(leaf2, 2)
        assert ra_sent(leaf1, 100) == sent

    def back():
        expect(check_ra_oper, leaf1, 100, "sending", oper_device="gw100v6")
        wait_sent(leaf1, 2)

    # the tenant moves to another VRF, the SVI stays where it is
    tenant = {MODULE: {"l3vpn": [{"name": "T10", "vrf": "t20"}]}}
    edit_ok(leaf1, "merge", ROOT, tenant)
    stopped()
    tenant[MODULE]["l3vpn"][0]["vrf"] = "t10"
    edit_ok(leaf1, "merge", ROOT, tenant)
    back()

    # the bridge maps the VNI to a VLAN without an SVI, and back
    leaf1.cmd_raises("bridge vlan add vid 300 dev bridge self")
    leaf1.cmd_raises("bridge vlan del vid 100 dev vxlan0")
    leaf1.cmd_raises("bridge vlan add vid 300 dev vxlan0")
    leaf1.cmd_raises("bridge vlan add vid 300 dev vxlan0 tunnel_info id 100")
    stopped()
    leaf1.cmd_raises("bridge vlan del vid 300 dev vxlan0")
    leaf1.cmd_raises("bridge vlan add vid 100 dev vxlan0")
    leaf1.cmd_raises("bridge vlan add vid 100 dev vxlan0 tunnel_info id 100")
    back()
