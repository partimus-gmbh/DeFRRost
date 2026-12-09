#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
`no vni` of a live VNI with a classic bgpd: the VNI stays, learnt, and
every setting it had goes back to its default in one transaction. Each
setting that changes acts in full, whatever else changes with it: seen at
r2.

r1 runs a classic bgpd with advertise-all-vni: L2VNI 100 (br100 in VRF
RED) with rd 65000:100 and the export route target 65000:999, L3VNI 4001
of RED. A host behind br100 never sends: its MAC is a static entry of
r1's bridge on r1-eth1. r2 is a classic VTEP without VNIs, the observer.

The tests run in order and each starts from the state the one before left.
"""

import os
import sys

import pytest
from lib import topotest
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from evpn_mode_lib import add_vni, expect

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.skip(reason="its subject is a classic bgpd: a classic EVPN bgpd"),
]

SILENT_MAC = "00:00:5e:00:53:41"
EVPN = "configure terminal\nrouter bgp 65000\naddress-family l2vpn evpn\n"
VNI = EVPN + "vni 100\n"
# the automatic export route target of VNI 100 in AS 65000
AUTO_RT = "RT:65000:100"


def build_topo(tgen):
    "r1 and r2 on s1, r1's access port r1-eth1 on s2."
    switch = tgen.add_switch("s1")
    for name in ("r1", "r2"):
        tgen.add_router(name)
        switch.add_link(tgen.gears[name])
    switch = tgen.add_switch("s2")
    switch.add_link(tgen.gears["r1"])


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link add RED type vrf table 10")
    r1.cmd_raises("ip link set RED up")
    add_vni(r1, 100, "RED")
    add_vni(r1, 4001, "RED")
    r1.cmd_raises("ip link set r1-eth1 master br100")
    r1.cmd_raises("ip link set r1-eth1 up")
    r1.cmd_raises("bridge fdb add %s dev r1-eth1 master static" % SILENT_MAC)
    for name, router in tgen.routers().items():
        router.load_frr_config(
            os.path.join(CWD, "vni_removal_classic/%s/frr.conf" % name)
        )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


#
# what the routers show
#


def ecoms_of(node):
    "The extended community strings anywhere in node."
    got = []
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "extendedCommunity" and isinstance(value, dict):
                got.append(value.get("string", ""))
            else:
                got += ecoms_of(value)
    elif isinstance(node, list):
        for value in node:
            got += ecoms_of(value)
    return got


def routes_at_r2(tgen, kind, needle):
    """r1's routes of type kind (multicast, macip) in r2's EVPN table whose
    prefix holds needle: {rd: [extended community strings of each path]}."""
    out = tgen.gears["r2"].vtysh_cmd(
        "show bgp l2vpn evpn route type %s json" % kind, isjson=True
    )
    found = {}
    for rd, entry in out.items():
        if not isinstance(entry, dict):
            continue
        for prefix, routes in entry.items():
            if prefix.startswith("[") and needle in prefix:
                found.setdefault(rd, []).extend(ecoms_of(routes))
    return found


def check_rds(tgen, kind, needle, rds):
    "r1's routes of kind holding needle are at r2 under exactly the RDs rds."
    got = sorted(routes_at_r2(tgen, kind, needle))
    return (
        None if got == sorted(rds) else "%s at r2 under %s, not %s" % (kind, got, rds)
    )


def check_rt3(tgen, rds):
    return check_rds(tgen, "multicast", "10.0.0.1", rds)


def check_mac(tgen, rds):
    return check_rds(tgen, "macip", SILENT_MAC, rds)


def check_rts(tgen, kind, needle, rd, want, gone):
    "Every path of r1's route of kind under rd at r2 has want, none has gone."
    ecoms = routes_at_r2(tgen, kind, needle).get(rd)
    if not ecoms:
        return "no %s route under %s" % (kind, rd)
    for ecom in ecoms:
        rts = ecom.split()
        if want not in rts or gone in rts:
            return "%s route under %s: %s" % (kind, rd, ecom)
    return None


def auto_rd(tgen):
    "The automatic RD of VNI 100 in r1's bgpd."
    out = tgen.gears["r1"].vtysh_cmd("show bgp l2vpn evpn vni 100 json", isjson=True)
    return out.get("rd")


def config(tgen, text):
    "text given to r1's vtysh: what it printed."
    return tgen.gears["r1"].vtysh_cmd(text)


#
# the tests
#


def test_start(tgen):
    """r2 has r1's RT-3 of VNI 100 and the silent host's RT-2 under
    65000:100, with the export route target 65000:999."""
    expect(check_rt3, tgen, ["65000:100"])
    expect(check_mac, tgen, ["65000:100"])
    expect(
        check_rts, tgen, "multicast", "10.0.0.1", "65000:100", "RT:65000:999", AUTO_RT
    )
    expect(check_rts, tgen, "macip", SILENT_MAC, "65000:100", "RT:65000:999", AUTO_RT)


def test_no_vni_with_rd_and_export_route_target(tgen):
    """no vni 100: the RD and the export route target go back to the
    automatic ones in one transaction. r2 has the RT-3 and the host's RT-2
    under the automatic RD only, each with the automatic route target and
    without 65000:999."""
    config(tgen, EVPN + "no vni 100\n")
    rd = auto_rd(tgen)
    assert rd and rd != "65000:100", "VNI 100's RD after no vni: %s" % rd
    expect(check_rt3, tgen, [rd])
    expect(check_mac, tgen, [rd])
    expect(check_rts, tgen, "multicast", "10.0.0.1", rd, AUTO_RT, "RT:65000:999")
    expect(check_rts, tgen, "macip", SILENT_MAC, rd, AUTO_RT, "RT:65000:999")


def test_no_vni_with_rd_and_flooding(tgen):
    """VNI 100 with rd 65000:101 and flooding disable: the host's RT-2 at
    r2, no RT-3. no vni 100: the automatic RD and head-end replication in
    one transaction. r2 has the RT-3 and the silent host's RT-2 under the
    automatic RD, nothing under 65000:101."""
    config(tgen, VNI + "rd 65000:101\nflooding disable\n")
    expect(check_mac, tgen, ["65000:101"])
    expect(check_rt3, tgen, [])
    config(tgen, EVPN + "no vni 100\n")
    rd = auto_rd(tgen)
    assert rd and rd != "65000:101", "VNI 100's RD after no vni: %s" % rd
    expect(check_rt3, tgen, [rd])
    expect(check_mac, tgen, [rd])


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
