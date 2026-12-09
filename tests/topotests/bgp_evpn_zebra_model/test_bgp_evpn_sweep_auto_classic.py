#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The sweep of a classic bgpd after zebra's replay over instances it made
itself: zebra's L3VNI add of a VRF that has no BGP instance makes one
(an automatic instance), and the L3VNI's end deletes it again.

r1 runs a classic bgpd with advertise-all-vni and no VRF instance. zebra
has "vrf RED / vni 4001" and "vrf BLUE / vni 4002". The L3 VXLAN devices
come one after the other, RED's first: bgpd makes RED's automatic
instance, then BLUE's, which stands behind RED in bgpd's list of
instances. zebra is stopped, both L3 VXLAN devices are deleted (the VRF
devices stay), zebra is started: neither L3VNI comes back, the sweep after
the replay deletes RED's instance and still gets to BLUE's behind it.

r2 is a classic VTEP, the session peer.

The tests run in order and each starts from the state the one before left.
"""

import json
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


def build_topo(tgen):
    "r1 and r2 on s1."
    switch = tgen.add_switch("s1")
    for name in ("r1", "r2"):
        tgen.add_router(name)
        switch.add_link(tgen.gears[name])


def add_vrf(router, vrf, table):
    router.cmd_raises("ip link add %s type vrf table %d" % (vrf, table))
    router.cmd_raises("ip link set %s up" % vrf)


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    add_vrf(r1, "RED", 10)
    add_vrf(r1, "BLUE", 20)
    for name, router in tgen.routers().items():
        router.load_frr_config(
            os.path.join(CWD, "sweep_auto_classic/%s/frr.conf" % name)
        )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


#
# what the routers show
#


def bgp_vrfs(r1):
    """The instances of r1's bgpd in its order (show bgp vrfs json), name to
    entry. A reply that is no JSON object with the instances fails: no
    answer is no empty list."""
    out = json.loads(r1.vtysh_cmd("show bgp vrfs json"))
    assert isinstance(out, dict) and "vrfs" in out, "show bgp vrfs: %s" % out
    return out["vrfs"]


def check_instances(r1, want):
    """A check: r1's bgpd runs exactly the VRF instances of want (name to
    L3VNI), in that order, besides the default one."""

    def check():
        got = [
            (name, entry.get("l3vni"))
            for name, entry in bgp_vrfs(r1).items()
            if entry.get("type") != "DFLT"
        ]
        return None if got == list(want.items()) else "instances %s" % got

    return check


def check_session(tgen):
    out = tgen.gears["r2"].vtysh_cmd("show bgp neighbors 10.0.0.1 json", isjson=True)
    state = out.get("10.0.0.1", {}).get("bgpState")
    return None if state == "Established" else "r2 to r1: %s" % state


#
# the tests
#


def test_automatic_instances(tgen):
    "RED's L3 VXLAN device, then BLUE's: bgpd makes RED's instance, then BLUE's."
    r1 = tgen.gears["r1"]
    expect(check_session, tgen)
    expect(check_instances(r1, {}))
    add_vni(r1, 4001, "RED")
    expect(check_instances(r1, {"RED": 4001}))
    add_vni(r1, 4002, "BLUE")
    expect(check_instances(r1, {"RED": 4001, "BLUE": 4002}))


def test_sweep_deletes_automatic_instances(tgen):
    """zebra stopped, both L3 VXLAN devices deleted, zebra started: the
    sweep deletes RED's automatic instance and BLUE's behind it, and bgpd
    still runs."""
    r1 = tgen.gears["r1"]
    r1.net.killRouterDaemons(["zebra"])
    r1.cmd_raises("ip link del vxlan4001")
    r1.cmd_raises("ip link del vxlan4002")
    error = r1.net.startRouterDaemons(["zebra"])
    assert not error, "starting zebra: %s" % error
    expect(check_session, tgen, count=90)
    expect(check_instances(r1, {}), count=90)


def test_memory_leaks(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
