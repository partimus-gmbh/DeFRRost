#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A classic bgpd beside mgmtd's tree of the services: the topology of
test_bgp_model_evpn_bridge_domains.py with r2 a classic VTEP with
advertise-all-vni and every VNI (bridge_domains/classic/r2/frr.conf).
"""

import os
import sys

import pytest
from lib import topotest
from lib.mgmt_edit import edit_ok, edits_ok
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from services_lib import BGP
from test_bgp_model_evpn_bridge_domains import (
    MODULE,
    ROOT,
    add_vni,
    build_topo,
    expect,
    services,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.mgmtd,
    pytest.mark.skip(
        reason="its subject is a classic bgpd: a classic bgpd ignoring a declared RD"
    ),
]


@pytest.fixture(scope="module")
def tgen(request):
    """r2 with a classic bgpd and the VNIs 100, 200 and 300, r1 with its
    file and bgpd --model."""
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    for vni in (100, 200, 300):
        add_vni(tgen.gears["r2"], vni)
    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "bridge_domains/r1/frr.conf"),
        extra_daemons=[("bgpd", "--model")],
    )
    tgen.gears["r2"].load_frr_config(
        os.path.join(CWD, "bridge_domains/classic/r2/frr.conf")
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def test_classic_bgpd_ignores_a_declared_rd(tgen):
    """r2 runs a classic bgpd: a bridge domain's rd in its tree is taken by
    mgmtd and not applied by mode; r2's zebra says so: the log line
    and servicesEvpnIgnored name the RD."""
    r2 = tgen.gears["r2"]
    at = len(r2.run("cat %s/zebra.log" % r2.gearlogdir))
    tree = services((100,))
    tree[MODULE]["l3vpn"][0]["vpls"][0]["domain"][0]["evpn"]["rd"] = {
        "as2": {"administrator": 65000, "assigned-number": 77}
    }
    # a domain setting only bgpd applies needs the AS of l3vpn default: its
    # BGP with its AS in mgmtd's tree, which a classic bgpd ignores
    edits_ok(
        r2,
        [
            ("merge", BGP, {"frr-bgp:bgp": {"autonomous-system": 65000}}),
            ("merge", ROOT, tree),
        ],
    )

    def ignored():
        out = r2.vtysh_cmd("show evpn json", isjson=True)
        path = out.get("servicesEvpnIgnored", "")
        if not path.endswith("/evpn/rd/as2/administrator"):
            return "servicesEvpnIgnored %r" % path
        log = r2.run("cat %s/zebra.log" % r2.gearlogdir)[at:]
        if "frr-services: EVPN mode classic, %s" % path not in log:
            return "no log line of %s" % path
        return None

    expect(ignored, "the classic zebra does not say the RD is ignored")
    edit_ok(r2, "remove", ROOT)
