#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The classic control: a classic
bgpd gets upstream's behaviour whatever frr-services declares. zebra has
EVPN on by the classic flag (advertise-all-vni) alone, every VNI with it;
a declared domain and its bridge domains change nothing.

r1 runs a classic bgpd, without advertise-all-vni at first. r2 is a
classic VTEP with advertise-all-vni and every VNI, the remote view (see
evpn_mode_lib). h1 behind r1's VNI 100, h2 behind r2's VNI 100. Both have
VXLAN devices for the VNIs 100, 200 and 300; r1's br300 is in VRF RED.
The tenant RED of r1 declares bd100 and bd300; VNI 200 is never declared.

The tests run in order and each starts from the state the one before left.
"""

import os
import sys

import pytest
from lib import topotest
from lib.mgmt_edit import config, edit_ok
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from evpn_mode_lib import (
    ROOT,
    add_vni,
    check_evpn_off,
    check_evpn_on,
    check_r1_at_r2,
    check_vni_type,
    expect,
    services,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.mgmtd,
    pytest.mark.skip(
        reason="its subject is a classic bgpd: the classic control of the admission"
    ),
]

H1, H2 = "10.10.100.11", "10.10.100.12"
BGP_EVPN = "configure terminal\nrouter bgp 65000\naddress-family l2vpn evpn\n"


def build_topo(tgen):
    "r1 and r2 on s1, h1 behind r1, h2 behind r2."
    switch = tgen.add_switch("s1")
    for name in ("r1", "r2"):
        tgen.add_router(name)
        switch.add_link(tgen.gears[name])
    for host, router, ip in (("h1", "r1", H1), ("h2", "r2", H2)):
        tgen.add_host(host, "%s/24" % ip, "via 10.10.100.1")
        switch = tgen.add_switch("s-%s" % host)
        switch.add_link(tgen.gears[router])
        switch.add_link(tgen.gears[host])


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        router.cmd_raises("ip link add RED type vrf table 10")
        router.cmd_raises("ip link set RED up")
        for vni in (100, 200, 300):
            add_vni(router, vni, "RED" if (name, vni) == ("r1", 300) else None)
        router.cmd_raises("ip link set %s-eth1 master br100" % name)
        router.load_frr_config(os.path.join(CWD, "admission/%s/frr.conf" % name))
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def check_ping(tgen):
    "h1 reaches h2 over VNI 100."
    status, out, err = tgen.gears["h1"].net.cmd_status(
        "ping -c 1 -W 1 %s" % H2, warn=False
    )
    return None if status == 0 else out + err


def check_none_of_r1(tgen, r1):
    "zebra of r1 has no VNI, r2 has nothing of r1 in any VNI."
    for vni in (100, 200, 300):
        result = check_vni_type(r1, vni, None) or check_r1_at_r2(tgen, vni, False)
        if result:
            return result
    return None


def test_nothing_declared_evpn_off(tgen):
    """Without a domain and without advertise-all-vni zebra has EVPN off:
    no VNI, nothing of r1 at r2 (whose VNI 100 is there)."""
    r1 = tgen.gears["r1"]
    expect(check_vni_type, tgen.gears["r2"], 100, "L2")
    expect(check_evpn_off, r1)
    expect(check_none_of_r1, tgen, r1)


def test_declared_domain_ignored_by_classic(tgen):
    """A declared domain with bridge domains does not turn EVPN on for a
    classic bgpd: zebra stays off, r2 has nothing of r1."""
    r1 = tgen.gears["r1"]
    edit_ok(r1, "merge", ROOT, services((100, 300)))
    expect(check_evpn_off, r1)
    expect(check_none_of_r1, tgen, r1)


def test_classic_flag_admits_every_vni(tgen):
    """advertise-all-vni with the domain declared: every VNI as upstream,
    the undeclared 200 too. r2 has r1 in each, h1 reaches h2."""
    r1 = tgen.gears["r1"]
    config(r1, BGP_EVPN + "advertise-all-vni\n")
    expect(
        check_evpn_on,
        r1,
        evpnMode="classic",
        advertiseAllVni=True,
        declaredDomain=True,
    )
    for vni in (100, 200, 300):
        expect(check_vni_type, r1, vni, "L2")
        expect(check_r1_at_r2, tgen, vni, True)
    expect(check_ping, tgen)


def test_classic_flag_cleared_evpn_off(tgen):
    """no advertise-all-vni with the domain declared: EVPN off, as
    upstream. zebra has no VNI, r2 loses r1 in each."""
    r1 = tgen.gears["r1"]
    config(r1, BGP_EVPN + "no advertise-all-vni\n")
    expect(check_evpn_off, r1)
    expect(check_none_of_r1, tgen, r1)


def test_services_removed_classic_flag_set(tgen):
    """The services removed, the flag set again: every VNI, the services
    never counted for a classic bgpd."""
    r1 = tgen.gears["r1"]
    edit_ok(r1, "remove", ROOT)
    config(r1, BGP_EVPN + "advertise-all-vni\n")
    expect(
        check_evpn_on,
        r1,
        evpnMode="classic",
        advertiseAllVni=True,
        declaredDomain=False,
    )
    for vni in (100, 200, 300):
        expect(check_vni_type, r1, vni, "L2")
        expect(check_r1_at_r2, tgen, vni, True)
    expect(check_ping, tgen)


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
