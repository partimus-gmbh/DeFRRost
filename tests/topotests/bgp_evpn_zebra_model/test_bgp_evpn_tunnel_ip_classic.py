#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The tunnel source of an L2VNI is a martian next hop of bgpd (its
tunnel-ip database, show bgp martian next-hop) while the VNI is live: one
reference per live VNI, given back by every way the VNI stops being live.

r1 runs a classic bgpd with advertise-all-vni and the L2VNI 100 (br100,
no VRF), tunnel source 10.0.0.1. r2 is a classic VTEP without VNIs. The
steps: VNI 100 live (one reference), advertise-all-vni off (none),
on again (one), vxlan100 deleted (none).

The tests run in order and each starts from the state the one before left.
"""

import os
import re
import sys

import pytest
from lib import topotest
from lib.mgmt_edit import config
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from evpn_mode_lib import LO, add_vni, expect

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.skip(reason="its subject is a classic bgpd: a classic EVPN bgpd"),
]

EVPN = "configure terminal\nrouter bgp 65000\naddress-family l2vpn evpn\n"


def build_topo(tgen):
    "r1 and r2 on s1."
    switch = tgen.add_switch("s1")
    for name in ("r1", "r2"):
        tgen.add_router(name)
        switch.add_link(tgen.gears[name])


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    add_vni(tgen.gears["r1"], 100)
    for name, router in tgen.routers().items():
        router.load_frr_config(
            os.path.join(CWD, "tunnel_ip_classic/%s/frr.conf" % name)
        )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


#
# what the routers show
#


def tunnel_ip_count(r1):
    """The references of r1's tunnel source in bgpd's tunnel-ip database
    (0: absent), None where the show printed no database."""
    out = r1.vtysh_cmd("show bgp martian next-hop")
    if "Tunnel-ip database:" not in out:
        return None
    tunnel = out.split("Tunnel-ip database:", 1)[1]
    found = re.search(r"addr: %s, count: (\d+)" % re.escape(LO["r1"]), tunnel)
    return int(found.group(1)) if found else 0


def check_count(r1, want):
    got = tunnel_ip_count(r1)
    return None if got == want else "tunnel-ip references %s, not %d" % (got, want)


def check_live(r1, live):
    "bgpd has VNI 100 live, or not live (absent or not in the kernel)."
    out = r1.vtysh_json("show bgp l2vpn evpn vni 100 json")
    if out is None:
        return "no answer of r1's bgpd"
    got = out.get("inKernel") == "True"
    return None if got == live else "VNI 100: %s" % out


#
# the tests
#


def test_live_vni_holds_one_reference(tgen):
    "VNI 100 live: its tunnel source has one reference."
    r1 = tgen.gears["r1"]
    expect(check_live, r1, True, count=90)
    expect(check_count, r1, 1)


def test_evpn_disabled_gives_it_back(tgen):
    "advertise-all-vni off: VNI 100 is no longer live, no reference."
    r1 = tgen.gears["r1"]
    config(r1, EVPN + "no advertise-all-vni\n")
    expect(check_count, r1, 0)


def test_evpn_enabled_again_takes_one(tgen):
    """advertise-all-vni on: VNI 100 live again, one reference (two where
    the disable kept the first)."""
    r1 = tgen.gears["r1"]
    config(r1, EVPN + "advertise-all-vni\n")
    expect(check_live, r1, True, count=90)
    expect(check_count, r1, 1)


def test_vni_deleted_gives_it_back(tgen):
    "vxlan100 deleted: VNI 100 is gone from bgpd, no reference."
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link del vxlan100")
    expect(check_live, r1, False)
    expect(check_count, r1, 0)


def test_memory_leaks(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
