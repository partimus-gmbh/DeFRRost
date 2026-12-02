# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What the VPN configuration commands of bgpd answer and change, command by
command: the exact bytes and the result code of every answer, taken from
bgpd's vty socket, and the complete change of bgpd's running
configuration (lib/vty_recorder.py).

The tests pin today's behaviour, the odd parts included, so that a change
of the code behind the commands shows here. Each table is a list of steps
(context, command): the command is given in a session of its own after
the lines of the context. What is due is not written here. It is the
recorded table of the same name under vty_rows/, taken from the code
before the commands were touched (pytest option --vty-record) and never
written by a comparing run.
"""

import functools
import json
import os

import pytest
from lib import topotest, vty_recorder
from lib.topogen import Topogen

pytestmark = [pytest.mark.bgpd]

CWD = os.path.dirname(os.path.realpath(__file__))

DEF = ["router bgp 65001"]
RED = ["router bgp 65001 vrf RED"]
R4 = ["router bgp 65001 vrf RED", "address-family ipv4 unicast"]
R6 = ["router bgp 65001 vrf RED", "address-family ipv6 unicast"]
D4 = ["router bgp 65001", "address-family ipv4 unicast"]
D6 = ["router bgp 65001", "address-family ipv6 unicast"]
V4 = ["router bgp 65001", "address-family ipv4 vpn"]
V6 = ["router bgp 65001", "address-family ipv6 vpn"]
SR = ["router bgp 65001", "segment-routing srv6"]
RM = ["route-map RM1 permit 10"]

EXCLUSION = [
    (R4, "import vrf BLUE"),
    (R4, "rd vpn export 65001:1"),
    (R4, "no rd vpn export 65001:1"),
    (R4, "label vpn export 100"),
    (R4, "no label vpn export"),
    (R4, "label vpn export allocation-mode per-nexthop"),
    (R4, "no label vpn export allocation-mode per-vrf"),
    (R4, "sid vpn export auto"),
    (R4, "no sid vpn export auto"),
    (R4, "nexthop vpn export 10.0.0.9"),
    (R4, "no nexthop vpn export"),
    (R4, "rt vpn both 65001:1"),
    (R4, "no rt vpn both 65001:1"),
    (R4, "route-map vpn import RM1"),
    (R4, "no route-map vpn import RM1"),
    (R4, "rt redirect import 65001:1"),
    (R4, "no rt redirect import 65001:1"),
    (R4, "no import vrf BLUE"),
    (R4, "export vpn"),
    (R4, "import vrf BLUE"),
    (R4, "no import vrf BLUE"),
    (R4, "import vrf route-map RM1"),
    (R4, "no import vrf route-map"),
    (R4, "no export vpn"),
]

RD = [
    (R4, "rd vpn export 65001:1"),
    (R4, "rd vpn export 65001:1"),
    (R4, "rd vpn export 65001:2"),
    (R4, "no rd vpn export"),
    (R4, "no rd vpn export 65001:9"),
    (R4, "no rd vpn export 65001:9"),
]

LABEL = [
    (R4, "label vpn export 100"),
    (R4, "label vpn export 100"),
    (R4, "no label vpn export 200"),
    (R4, "no label vpn export auto"),
    (R4, "no label vpn export 0"),
    (R4, "label vpn export auto"),
    (R4, "label vpn export auto"),
    (R4, "no label vpn export 200"),
    (R4, "label vpn export 300"),
    (R4, "no label vpn export 300"),
    (R4, "label vpn export auto"),
    (R4, "no label vpn export"),
]

LABEL_MODE = [
    (R4, "no label vpn export allocation-mode per-nexthop"),
    (R4, "label vpn export allocation-mode per-vrf"),
    (R4, "label vpn export allocation-mode per-nexthop"),
    (R4, "label vpn export allocation-mode per-nexthop"),
    (R4, "no label vpn export allocation-mode per-vrf"),
    (R4, "no label vpn export allocation-mode per-nexthop"),
    (R4, "label vpn export allocation-mode per-nexthop"),
    (R4, "label vpn export allocation-mode per-vrf"),
]

SID_VPN = [
    (R4, "no sid vpn export auto"),
    (R4, "sid vpn export 5"),
    (R4, "sid vpn export 6"),
    (R4, "sid vpn export auto"),
    (R4, "sid vpn export explicit 2001:db8::5"),
    (RED, "sid vpn per-vrf export auto"),
    (R4, "no sid vpn export 9"),
    (R4, "sid vpn export auto"),
    (R4, "sid vpn export auto"),
    (R4, "sid vpn export 5"),
    (R4, "sid vpn export explicit 2001:db8::5"),
    (R4, "no sid vpn export auto"),
    (R4, "sid vpn export explicit 2001:db8::5"),
    (R4, "sid vpn export explicit 2001:db8::6"),
    (R4, "sid vpn export 5"),
    (R4, "sid vpn export auto"),
    (R4, "no sid vpn export auto"),
]

SID_PER_VRF = [
    (RED, "no sid vpn per-vrf export"),
    (RED, "sid vpn per-vrf export 7"),
    (RED, "sid vpn per-vrf export 8"),
    (R4, "sid vpn export auto"),
    (RED, "sid vpn per-vrf export auto"),
    (RED, "sid vpn per-vrf export explicit 2001:db8::7"),
    (RED, "no sid vpn per-vrf export"),
    (RED, "sid vpn per-vrf export auto"),
    (RED, "sid vpn per-vrf export 7"),
    (RED, "sid vpn per-vrf export explicit 2001:db8::7"),
    (RED, "no sid vpn per-vrf export 7"),
    (RED, "sid vpn per-vrf export explicit 2001:db8::7"),
    (RED, "sid vpn per-vrf export 7"),
    (RED, "sid vpn per-vrf export auto"),
    (RED, "no sid vpn per-vrf export"),
]

SID_UNICAST = [
    (R4, "sid export auto"),
    (D4, "sid vpn export auto"),
    (D4, "sid export auto"),
    (D4, "no sid vpn export auto"),
    (DEF, "sid vpn per-vrf export auto"),
    (D4, "sid export auto"),
    (DEF, "no sid vpn per-vrf export"),
    (D4, "no sid export auto"),
    (D4, "sid export auto route-map RM1"),
    (D4, "sid export auto route-map RM1"),
    (D4, "sid export auto"),
    (D4, "sid export auto behavior dt46"),
    (D4, "sid export auto route-map RM2"),
    (D4, "sid export 5"),
    (D4, "sid export explicit 2001:db8::5"),
    (D4, "sid vpn export auto"),
    (DEF, "sid vpn per-vrf export auto"),
    (D4, "no sid export 9"),
    (D4, "sid export 5"),
    (D4, "sid export 6"),
    (D4, "sid export auto"),
    (D4, "sid export explicit 2001:db8::5"),
    (D4, "no sid export 5"),
    (D4, "sid export explicit 2001:db8::5"),
    (D4, "sid export auto"),
    (D4, "sid export 5"),
    (D4, "no sid export auto"),
    (D4, "sid export 5 behavior dt46"),
    (D6, "sid export auto behavior dt46"),
    (D6, "sid export 6 behavior dt46"),
    (D6, "sid export 5 behavior dt46"),
    (D6, "no sid export 5"),
    (D4, "no sid export 5"),
    (D4, "sid export explicit 2001:db8::5 behavior dt46"),
    (D6, "sid export explicit 2001:db8::6 behavior dt46"),
    (D4, "no sid export auto"),
]

NEXTHOP = [
    (R4, "nexthop vpn export"),
    (R4, "nexthop vpn export 10.0.0.9"),
    (R4, "nexthop vpn export 10.0.0.9"),
    (R4, "nexthop vpn export 2001:db8::9"),
    (R4, "no nexthop vpn export"),
    (R4, "no nexthop vpn export 10.0.0.9"),
]

RT = [
    (R4, "rt vpn both"),
    (R4, "rt vpn import 65001:1 foo"),
    (R4, "rt vpn both 65001:1 65001:2"),
    (R4, "no rt vpn export"),
    (R4, "route-target vpn export 65001:3"),
    (R4, "no rt vpn import 65001:9"),
    (R4, "no rt vpn both 65001:9"),
]

RMAP = [
    (R4, "route-map vpn import NOPE"),
    (R4, "route-map vpn export RM1"),
    (R4, "route-map vpn import RM2"),
    (R4, "no route-map vpn import"),
    (R4, "no route-map vpn import NOPE"),
    (R4, "no route-map vpn export RM1"),
]

IMPORT_VRF = [
    (R4, "import vrf route-map"),
    (R4, "import vrf RED"),
    (R4, "no import vrf RED"),
    (D4, "import vrf default"),
    (R4, "import vrf BLUE"),
    (R4, "import vrf BLUE"),
    (R4, "import vrf GONE"),
    (R4, "no import vrf GONE"),
    (R4, "import vrf route-map NOPE"),
    (R4, "import vrf route-map RM1"),
    (R4, "no import vrf BLUE"),
    (R4, "rd vpn export 65001:1"),
    (R4, "no import vrf route-map"),
    (R4, "rd vpn export 65001:1"),
    (R4, "no rd vpn export 65001:1"),
]

REDIRECT = [
    (R4, "rt6 redirect import 2001:db8::1:1"),
    (R4, "no rt6 redirect import 2001:db8::1:1"),
    (R4, "rt redirect import foo"),
    (R4, "rt redirect import 65001:5"),
    (R4, "route-target redirect import 65001:6 65001:7"),
    (R4, "no rt redirect import 65001:9"),
    (R6, "rt6 redirect import 2001:db8::1:1"),
    (R6, "no route-target6 redirect import 2001:db8::1:1"),
]

SRV6 = [
    (SR, "no locator loc1"),
    (SR, "locator loc1"),
    (SR, "locator loc1"),
    (SR, "locator loc2"),
    (SR, "no locator loc2"),
    (SR, "no locator loc1"),
    (SR, "locator loc2"),
    (SR, "encap-behavior H_Encaps_Red"),
    (DEF, "no segment-routing srv6"),
    (DEF, "no segment-routing srv6"),
]

RMAP_SET = [
    (RM, "set ipv4 vpn next-hop 2001:db8::1"),
    (RM, "set ipv6 vpn next-hop 10.0.0.1"),
    (RM, "set ipv4 vpn next-hop 10.0.0.1"),
    (RM, "set ipv6 vpn next-hop 2001:db8::1"),
    (RM, "no set ipv4 vpn next-hop"),
    (RM, "no set ipv6 vpn next-hop"),
]

NETWORK = [
    (V4, "no network 10.1.1.0/24 rd 65001:1 label 100"),
    (V4, "network 10.1.1.0/24 rd 65001:1 label 100"),
    (V4, "network 10.1.1.0/24 rd 65001:1 label 100"),
    (V4, "network 10.1.2.0/24 rd 65001:1 label 100 route-map RM1"),
    (V4, "no network 10.1.1.0/24 rd 65001:9 label 100"),
    (V4, "no network 10.9.9.0/24 rd 65001:1 label 100"),
    (V4, "no network 10.1.2.0/24 rd 65001:1 label 100"),
    (V6, "network fe80::/64 rd 65001:1 label 100"),
    (V6, "no network fe80::/64 rd 65001:1 label 100"),
    (V6, "network 2001:db8:1::/64 rd 65001:1 label 100 route-map RM1"),
    (V6, "network 2001:db8:1::/64 rd 65001:1 label 100"),
    (V6, "no network 2001:db8:9::/64 rd 65001:1 label 100"),
    (V6, "no network 2001:db8:1::/64 rd 65001:1 label 100"),
]

NET4 = "network 10.1.1.0/24 rd 65001:1 label 100"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"

    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        router.load_frr_config()
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def check(tgen, name, steps):
    "The steps answer and change what the recorded table of name says."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    bad = vty_recorder.check_table(
        tgen.gears["r1"],
        steps,
        os.path.join(CWD, "vty_rows", name + ".json"),
        tgen.logdir,
        vty_recorder.recording(),
    )
    assert not bad, "\n".join(bad)


def test_vpn_and_import_vrf_commands_exclude_each_other(tgen):
    check(tgen, "exclusion", EXCLUSION)


def test_rd_vpn_export(tgen):
    check(tgen, "rd", RD)


def test_label_vpn_export(tgen):
    check(tgen, "label", LABEL)


def test_label_vpn_export_allocation_mode(tgen):
    check(tgen, "label_mode", LABEL_MODE)


def test_sid_vpn_export(tgen):
    check(tgen, "sid_vpn", SID_VPN)


def test_sid_vpn_per_vrf_export(tgen):
    check(tgen, "sid_per_vrf", SID_PER_VRF)


def test_sid_export(tgen):
    check(tgen, "sid_unicast", SID_UNICAST)


def test_nexthop_vpn_export(tgen):
    check(tgen, "nexthop", NEXTHOP)


def test_rt_vpn(tgen):
    check(tgen, "rt", RT)


def test_route_map_vpn(tgen):
    check(tgen, "rmap", RMAP)


def test_import_vrf(tgen):
    check(tgen, "import_vrf", IMPORT_VRF)


def test_rt_redirect_import(tgen):
    check(tgen, "redirect", REDIRECT)


def test_srv6_locator(tgen):
    check(tgen, "srv6", SRV6)


def test_set_vpn_next_hop(tgen):
    check(tgen, "rmap_set", RMAP_SET)


def test_network_rd(tgen):
    check(tgen, "network", NETWORK)


def vpn_prefixes(r1):
    "The prefixes per RD in the IPv4 VPN table, without the RDs that have none."
    out = json.loads(r1.vtysh_cmd("show bgp ipv4 vpn json"))
    rds = out.get("routes", {}).get("routeDistinguishers", {})
    return {rd: sorted(prefixes) for rd, prefixes in rds.items() if prefixes}


def test_network_rd_originates_the_route(tgen):
    "An accepted network with an RD is in the VPN table, a removed one is not."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    check(tgen, "network_rd_route_set", [(V4, NET4)])
    want = {"65001:1": ["10.1.1.0/24"]}
    _, got = topotest.run_and_expect(
        functools.partial(vpn_prefixes, r1), want, count=30, wait=1
    )
    assert got == want, got
    check(tgen, "network_rd_route_unset", [(V4, "no " + NET4)])
    _, got = topotest.run_and_expect(
        functools.partial(vpn_prefixes, r1), {}, count=30, wait=1
    )
    assert got == {}, got
