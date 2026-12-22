#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The lifetime of zebra's EVPN
objects, with a model bgpd on r1:

- a retired L2VNI is no Ethernet-segment base, also while bgpd
  is down (its ready bit goes with it, and it leaves the table before a new
  base is searched);
- the removal of the whole domain drops the multicast (S,G)
  reference of a VNI as the removal of its bridge domain does (one
  destructor);
- a second device that carries a bound VNI takes it down as ambiguous,
  and its removal brings the VNI up on the first device again;
- a commit that changes nothing zebra applies of EVPN
  sends bgpd nothing.

r1 and r2 have traditional VXLAN devices for 100 and 200, r1 one for 300
with the multicast group 239.1.1.30. r2 is a VTEP of a model bgpd that
declares a bridge domain for each of its VNIs.

The tests run in order and each starts from the state the one before left.
"""

import os
import sys

import pytest
from lib import topotest
from lib.mgmt_edit import (
    edit_ok,
    edits_ok,
    vrf_edits,
)
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from evpn_mode_lib import (
    merge_default_bgp,
    ROOT,
    add_vni,
    check_evpn_off,
    check_evpn_on,
    check_l2_vnis,
    check_vni_type,
    evpn_show,
    expect,
    log_count,
    log_length,
    services,
    strict_json,
    services_beside_bgp,
    zebra_allocations,
    zebra_vni,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.mgmtd,
]

VPLS = ROOT + "/vpls"
BASE = {
    "frr-bgp:bgp": {
        "autonomous-system": 65000,
        "router-id": "10.0.0.1",
        "neighbor-defaults": {
            "timers": {"connect-retry": 1},
            "address-family": {
                "ipv4-unicast": {"admin-state": "disable"},
                "l2vpn-evpn": {"admin-state": "enable"},
            },
        },
        "neighbor": [{"address": "192.168.1.2", "remote-as": 65000}],
    }
}
SG = "zebra VxLAN multicast group"
AMBIGUOUS = "VNI 100 is carried by"
DECLARED = "frr-services: domain declared, underlay VRF"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        for vni in (100, 200):
            add_vni(router, vni)
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link add br300 type bridge")
    r1.cmd_raises(
        "ip link add vxlan300 type vxlan id 300 dstport 4789 local 10.0.0.1"
        " group 239.1.1.30 dev r1-eth0 nolearning"
    )
    r1.cmd_raises("ip link set vxlan300 master br300 addrgenmode none")
    r1.cmd_raises("ip link set br300 up")
    r1.cmd_raises("ip link set vxlan300 up")
    r1.load_frr_config(
        os.path.join(CWD, "zebra_es/r1/frr.conf"), extra_daemons=[("bgpd", "--model")]
    )
    tgen.gears["r2"].load_frr_config(
        os.path.join(CWD, "zebra_es/r2/frr.conf"), extra_daemons=[("bgpd", "--model")]
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def check_backend(router):
    out = router.vtysh_cmd("show mgmt backend-adapter all")
    return None if "bgpd" in out else "bgpd is no backend of mgmtd: %s" % out


def check_es_base(router, vni):
    "zebra's Ethernet-segment base is the L2VNI vni, none with vni None."
    got = evpn_show(router).get("esBaseVni")
    return None if got == vni else "ES base VNI %s, not %s" % (got, vni)


def check_sg_count(router, want):
    got = zebra_allocations(router, SG)
    return None if want(got) else "%d (S,G) and (*,G) entries" % got


def check_log(router, text, count, at=0):
    got = log_count(router, text, at)
    return None if got == count else "%d times %r, not %d" % (got, text, count)


def restart_bgpd(r1):
    "Start r1's bgpd in model mode again."
    r1.net.daemons_options["bgpd"] = "--model"
    error = r1.net.startRouterDaemons(["bgpd"], replay_config=False)
    assert error == "", error
    expect(check_backend, r1)


def test_es_base_follows_retirement(tgen):
    """bd100 and bd200 declared, VNI 100 the ES base (the first sent to
    bgpd). bgpd stops; bd100 removed: the base is 200, the live VNI.
    bd200 removed: no base. The retirement clears the
    ready bit while no client is there, and the destructor does not search
    the table it is still in (the freed VNI would become the base again)."""
    r1 = tgen.gears["r1"]
    expect(check_backend, r1)
    merge_default_bgp(r1, BASE)
    edits_ok(r1, vrf_edits("merge", services((100,))))
    expect(check_l2_vnis, r1, [100])
    expect(check_es_base, r1, 100)
    edits_ok(r1, vrf_edits("merge", services((100, 200))))
    expect(check_l2_vnis, r1, [100, 200])
    assert check_es_base(r1, 100) is None, check_es_base(r1, 100)

    r1.net.killRouterDaemons(["bgpd"])
    edit_ok(r1, "remove", VPLS + "[name='bd100']")
    expect(check_l2_vnis, r1, [200])
    expect(check_es_base, r1, 200)
    edit_ok(r1, "remove", VPLS + "[name='bd200']")
    expect(check_l2_vnis, r1, [])
    expect(check_es_base, r1, None)
    restart_bgpd(r1)
    expect(check_evpn_on, r1, evpnMode="model", declaredDomain=True)
    assert check_es_base(r1, None) is None, check_es_base(r1, None)


def test_whole_domain_removal_drops_sg(tgen):
    """VNI 300's device has a multicast group: declared, zebra holds its
    (S,G) and (*,G). The services removed but for the BGP of vrf default:
    none left, as when only its bridge domain goes (declared again, then
    bd300 removed)."""
    r1 = tgen.gears["r1"]
    assert zebra_allocations(r1, SG) == 0, zebra_allocations(r1, SG)
    edits_ok(r1, vrf_edits("merge", services((300,))))
    expect(check_l2_vnis, r1, [300])
    expect(lambda: topotest.json_cmp(zebra_vni(r1, 300), {"mcastGroup": "239.1.1.30"}))
    expect(check_sg_count, r1, lambda n: n > 0)
    services_beside_bgp(r1, "remove", None, BASE)
    expect(check_evpn_off, r1)
    expect(check_sg_count, r1, lambda n: n == 0)

    edits_ok(r1, vrf_edits("merge", services((300,))))
    expect(check_l2_vnis, r1, [300])
    expect(check_sg_count, r1, lambda n: n > 0)
    edit_ok(r1, "remove", VPLS + "[name='bd300']")
    expect(check_l2_vnis, r1, [])
    expect(check_sg_count, r1, lambda n: n == 0)


def check_ambiguous(router):
    "zebra's VNI 100 is down as ambiguous on vxlan100 and vxlan100b."
    out = zebra_vni(router, 100)
    result = topotest.json_cmp(
        out, {"vni": 100, "type": "L2", "downReason": "ambiguous"}
    )
    if result is not None:
        return result
    got = sorted(out.get("ambiguousVxlanIntfs", []))
    return None if got == ["vxlan100", "vxlan100b"] else "ambiguous on %s" % got


def test_second_device_takes_the_vni_down(tgen):
    """bd100 declared on vxlan100. vxlan100b carries VNI 100 on another
    port in a bridge of its own: VNI 100 is down as ambiguous with both
    devices and zebra says so. vxlan100b deleted: VNI 100 is up on
    vxlan100 again."""
    r1 = tgen.gears["r1"]
    services_beside_bgp(r1, "replace", services((100,)), BASE)
    expect(check_l2_vnis, r1, [100])
    expect(
        lambda: topotest.json_cmp(zebra_vni(r1, 100), {"vxlanInterface": "vxlan100"})
    )
    at = log_length(r1)
    try:
        r1.cmd_raises("ip link add br100b type bridge")
        r1.cmd_raises(
            "ip link add vxlan100b type vxlan id 100 dstport 4790"
            " local 10.0.0.1 nolearning"
        )
        r1.cmd_raises("ip link set vxlan100b master br100b addrgenmode none")
        r1.cmd_raises("ip link set br100b up")
        r1.cmd_raises("ip link set vxlan100b up")
        expect(lambda: None if log_count(r1, AMBIGUOUS, at) else "no ambiguity said")
        expect(check_ambiguous, r1)
    finally:
        r1.run("ip link del vxlan100b")
        r1.run("ip link del br100b")

    def device_gone():
        "show interface answers {} for one zebra does not have, a failed show none"
        out = strict_json(r1, "show interface vxlan100b json")
        if out is None:
            return "show interface vxlan100b json gave no JSON answer"
        return None if out == {} else "zebra still has vxlan100b"

    expect(device_gone)
    expect(check_vni_type, r1, 100, "L2")
    expect(
        lambda: topotest.json_cmp(
            zebra_vni(r1, 100),
            {"vxlanInterface": "vxlan100", "downReason": None},
        )
    )
    expect(check_l2_vnis, r1, [100])


def evpn_messages(router):
    "The EVPN messages zebra sent to bgpd's asynchronous session, by kind."
    sessions = strict_json(router, "show zebra client json")["bgp"]
    return next(s["evpn"] for s in sessions if s["asynchronous"])


def test_unchanged_set_sends_nothing(tgen):
    """A commit of a node-level community setting changes nothing zebra
    applies of EVPN: zebra takes the declaration (said in its debug log) and
    tells bgpd nothing. A commit that declares bd200: 200 admitted, one
    VNI_ADD, and one more for each request bgpd makes for it (it asks where
    zebra's add was there before its own object)."""
    r1 = tgen.gears["r1"]
    before = evpn_messages(r1)
    at = log_length(r1)
    edit_ok(
        r1,
        "merge",
        ROOT,
        {
            "frr-services:services": {
                "evpn": {"default-gateway-community": {"receive": "as-static"}}
            }
        },
    )
    expect(check_log, r1, DECLARED, 1, at)
    after = evpn_messages(r1)
    assert after == before, f"r1: EVPN messages {after}, not {before}"
    at = log_length(r1)
    edits_ok(r1, vrf_edits("merge", services((100, 200))))
    expect(check_l2_vnis, r1, [100, 200])

    def check_adds():
        asked = log_count(r1, "Recv EVPN_REPLAY scope l2vni VNI 200", at)
        after = evpn_messages(r1)["vni"]
        want = {
            "add": before["vni"]["add"] + 1 + asked,
            "delete": before["vni"]["delete"],
        }
        return None if after == want else f"r1: VNI messages {after}, not {want}"

    expect(check_adds)


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
