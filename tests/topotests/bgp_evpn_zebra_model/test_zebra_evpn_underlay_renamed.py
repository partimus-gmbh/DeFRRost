#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The VRF of the underlay gets its name after zebra has the declaration.

r1 declares the domain dc over the VRF UL, and the only VRF for it is called
SPARE. No bgpd is there. SPARE is renamed to UL, and then the first bgpd comes:
r2, a VTEP of a model bgpd, gets the multicast route of bd100 and the prefix
route of the tenant RED. No commit says anything about it.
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
from evpn_mode_lib import LO, add_vni, check_evpn_off, expect

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

L3VNI = 4001
# what zebra has of mgmtd (a test hook)
STATE = "mgmt backend test apply-state"


def add_devices(router):
    """The tenant RED: the L3VNI 4001 and VNI 100, each with a VXLAN device in
    a bridge of its own. The bridge of VNI 100 has a subnet, and a second
    device of RED one that no VNI has."""
    router.cmd_raises("ip link add RED type vrf table 1010")
    router.cmd_raises("ip link set RED up")
    for vni in (L3VNI, 100):
        add_vni(router, vni, "RED")
    router.cmd_raises("ip addr add 10.1.1.%s/24 dev br100" % router.name[1:])
    router.cmd_raises("ip link add net1 type dummy")
    router.cmd_raises("ip link set net1 master RED")
    router.cmd_raises("ip addr add 10.9.%s.1/24 dev net1" % router.name[1:])
    router.cmd_raises("ip link set net1 up")


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link add SPARE type vrf table 1005")
    r1.cmd_raises("ip link set SPARE up")
    r1.cmd_raises("ip link set r1-eth0 master SPARE")
    for router in tgen.routers().values():
        add_devices(router)
    # named one by one: the configuration alone would start a bgpd too
    r1.load_frr_config(
        os.path.join(CWD, "underlay_renamed/r1/frr.conf"), daemons=["zebra", "staticd"]
    )
    tgen.gears["r2"].load_frr_config(
        os.path.join(CWD, "without_bgpd/r2/frr.conf"),
        extra_daemons=[("bgpd", "--model")],
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def routes_of_r1(tgen, kind):
    "The prefixes of r2's EVPN routes of kind that r1 originates."
    out = tgen.gears["r2"].vtysh_cmd(
        "show bgp l2vpn evpn route type %s json" % kind, isjson=True
    )
    return sorted(
        prefix
        for rd, entry in out.items()
        if isinstance(entry, dict) and rd.startswith(LO["r1"] + ":")
        for prefix in entry
        if prefix.startswith("[")
    )


def check_routes_at_r2(tgen):
    "r2 has the multicast route of VNI 100 and the prefix route of RED from r1."
    multicast = routes_of_r1(tgen, "multicast")
    prefix = routes_of_r1(tgen, "prefix")
    if any("[%s]" % LO["r1"] in p for p in multicast) and any(
        "[10.9.1.0]" in p for p in prefix
    ):
        return None
    return "r2 has from r1 the multicast routes %s, the prefix routes %s" % (
        multicast,
        prefix,
    )


def start_bgpd(router):
    router.net.daemons["bgpd"] = 1
    router.net.daemons_options["bgpd"] = "--model"
    error = router.net.startRouterDaemons(["bgpd"], replay_config=False)
    assert error == "", "starting bgpd: %s" % error


def check_configured(router):
    "mgmtd has sent zebra the whole configuration, and zebra took it."
    try:
        state = json.loads(router.cmd("vtysh -d zebra -c '%s'" % STATE))
    except ValueError:
        return "zebra gave no answer"
    return None if state.get("initialConfig") else "zebra's configuration: %s" % state


def check_vrf(router, name):
    "zebra has the VRF name, active."
    out = router.vtysh_cmd("show vrf json", isjson=True)
    return None if name in json.dumps(out) else "zebra has the VRFs %s" % out


def test_vrf_renamed_before_the_first_bgpd(tgen):
    "The first bgpd's request finds the VRF by its new name."
    r1 = tgen.gears["r1"]
    expect(check_configured, r1)
    assert check_evpn_off(r1) is None
    r1.cmd_raises("ip link set SPARE down")
    r1.cmd_raises("ip link set SPARE name UL")
    r1.cmd_raises("ip link set UL up")
    expect(check_vrf, r1, "UL")
    start_bgpd(r1)
    expect(check_routes_at_r2, tgen)
