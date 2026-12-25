#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
zebra applies what is declared for EVPN whether a bgpd is there or not.

r1 starts with the domain dc, the tenant RED with the L3VNI 4001 and the bridge
domain bd100, and no bgpd. r2 is a VTEP of a model bgpd with the same.

- without a bgpd zebra has EVPN on, and the L2 and the L3 instance on their
  devices. The one ends and the other is down without the VXLAN transport, and
  both come back with it;
- the first bgpd gets both: r2 has the multicast route and the prefix route;
- the same with an underlay whose BGP has no AS: the bgpd that is there runs no
  EVPN, and zebra has the instances all the same. With the AS come the routes.

Each test that needs a zebra no bgpd has talked to starts one.
"""

import json
import os
import sys

import pytest
from lib import topotest
from lib.mgmt_edit import edit_ok, edits_ok
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from evpn_mode_lib import (
    DEFAULT,
    LO,
    ROOT,
    add_vni,
    check_evpn_on,
    check_l2_vnis,
    default_entry,
    expect,
    strict_json,
    zebra_vni,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

L3VNI = 4001
BGP = DEFAULT + "/frr-bgp:bgp"
PREFIX_ROUTES = (
    "/frr-vrf:vrf[name='RED']/frr-services:l3vpn/domain[name='dc']/evpn"
    "/ip-prefix-routes"
)
# what zebra has of mgmtd (a test hook)
STATE = "mgmt backend test apply-state"
VXLAN = ROOT + "/domain[name='dc']/transport/vxlan"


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
    for router in tgen.routers().values():
        add_devices(router)
    # named one by one: the configuration alone would start a bgpd too
    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "without_bgpd/r1/frr.conf"), daemons=["zebra", "staticd"]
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


def zebra_alone(router):
    "A new zebra, that no bgpd has talked to, with its configuration."
    router.net.killRouterDaemons(["bgpd"])
    router.net.killRouterDaemons(["zebra"])
    error = router.net.startRouterDaemons(["zebra"], replay_config=False)
    assert error == "", "starting zebra: %s" % error
    expect(check_configured, router)


def check_configured(router):
    "mgmtd has sent zebra the whole configuration, and zebra took it."
    try:
        state = json.loads(router.cmd("vtysh -d zebra -c '%s'" % STATE))
    except ValueError:
        return "zebra gave no answer"
    return None if state.get("initialConfig") else "zebra's configuration: %s" % state


def check_evpn_in_default(router):
    "zebra has EVPN on, in the underlay VRF."
    return check_evpn_on(router, evpnVrf="default")


def check_instances(router):
    "zebra has bd100 and the L3VNI of RED, each on its VXLAN device."
    want = {
        "100": {"type": "L2", "vxlanIf": "vxlan100", "tenantVrf": "RED"},
        str(L3VNI): {"type": "L3", "vxlanIf": "vxlan4001", "tenantVrf": "RED"},
    }
    got = strict_json(router, "show evpn vni json")
    wrong = topotest.json_cmp(got or {}, want)
    return wrong or topotest.json_cmp(zebra_vni(router, L3VNI), {"state": "Up"})


def check_no_instance(router):
    "zebra has no L2 instance, and the L3VNI of RED is not up."
    l3 = zebra_vni(router, L3VNI)
    if l3.get("state") == "Up":
        return "the L3VNI is up: %s" % l3
    return check_l2_vnis(router, [])


def test_declared_without_bgpd(tgen):
    "No bgpd was ever there: EVPN is on, with both instances."
    r1 = tgen.gears["r1"]
    expect(check_configured, r1)
    expect(check_evpn_in_default, r1, count=20)
    expect(check_instances, r1, count=20)


def test_transport_off_and_on_without_bgpd(tgen):
    "The transport off ends the L2 instance and takes the L3VNI down, on brings both back."
    r1 = tgen.gears["r1"]
    edit_ok(
        r1, "merge", VXLAN + "/admin-state", {"frr-services:admin-state": "disable"}
    )
    expect(check_no_instance, r1)
    edit_ok(r1, "remove", VXLAN + "/admin-state", None)
    expect(check_instances, r1, count=20)


def test_first_bgpd(tgen):
    "The first bgpd in zebra's life announces what zebra has."
    r1 = tgen.gears["r1"]
    start_bgpd(r1)
    expect(check_routes_at_r2, tgen)
    expect(check_instances, r1)


def test_bgpd_whose_underlay_has_no_as(tgen):
    """The BGP of the underlay goes, so a bgpd runs no EVPN, and with it RED's
    prefix routes, which are refused without it. A new zebra has the declaration
    before that bgpd comes."""
    r1 = tgen.gears["r1"]
    edits_ok(r1, [("remove", PREFIX_ROUTES, None), ("remove", BGP, None)])
    zebra_alone(r1)
    start_bgpd(r1)
    expect(check_evpn_in_default, r1)
    expect(check_instances, r1, count=20)


def test_the_as_is_added(tgen):
    "With the AS that bgpd runs EVPN and announces both."
    r1 = tgen.gears["r1"]
    bgp = {
        "autonomous-system": 65000,
        "router-id": LO["r1"],
        "neighbor-defaults": {
            "timers": {"connect-retry": 1},
            "address-family": {
                "ipv4-unicast": {"admin-state": "disable"},
                "l2vpn-evpn": {"admin-state": "enable"},
            },
        },
        "neighbor": [{"address": "192.168.1.2", "remote-as": 65000}],
    }
    routes = {"frr-services:ip-prefix-routes": {"ipv4": {"advertise": "enable"}}}
    edits_ok(
        r1,
        [default_entry({"frr-bgp:bgp": bgp}), ("merge", PREFIX_ROUTES, routes)],
    )
    expect(check_routes_at_r2, tgen)
    expect(check_instances, r1)
