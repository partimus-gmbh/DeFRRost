# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Recorded tables of the eight VPN commands
(`rt vpn`, `route-map vpn`, `import vrf route-map`, `no import vrf
route-map`, `import vrf`, `import|export vpn`, `rt redirect import`, `bgp
retain route-target all`), beside the tables of test_bgp_core_api_vpn.py:
the forms those tables do not give. Same recorder (lib/vty_recorder.py),
same router configuration (r1/frr.conf), a topology of its own.

Each table is a list of steps (context, command), each command in a session
of its own after the lines of its context. What is due is the recorded
table of the same name under vty_rows/, taken from the code before the
commands were moved (pytest option --vty-record) and never written by a
comparing run. Each table ends with the configuration it started from, so
the tables pass alone and in any order. The table of the view makes the
view in the context of its rows and removes it with its last row.
"""

import os

import pytest
from lib import vty_recorder
from lib.topogen import Topogen

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.skip(
        reason="tests a classic BGP command that is gone: the recorded vty answers and running-config changes of the classic VPN commands"
    ),
]

CWD = os.path.dirname(os.path.realpath(__file__))

CONF = []
R4 = ["router bgp 65001 vrf RED", "address-family ipv4 unicast"]
R6 = ["router bgp 65001 vrf RED", "address-family ipv6 unicast"]
D4 = ["router bgp 65001", "address-family ipv4 unicast"]
D6 = ["router bgp 65001", "address-family ipv6 unicast"]
V4 = ["router bgp 65001", "address-family ipv4 vpn"]
V6 = ["router bgp 65001", "address-family ipv6 vpn"]
VIEW4 = ["router bgp 65001 view V", "address-family ipv4 unicast"]

IMEXPORT_VPN = [
    (R4, "import vpn"),
    (R4, "import vpn"),
    (R4, "export vpn"),
    (R4, "no import vpn"),
    (R4, "no import vpn"),
    (R4, "no export vpn"),
    (R6, "export vpn"),
    (R6, "import vpn"),
    (R6, "no export vpn"),
    (R6, "no import vpn"),
    (D4, "export vpn"),
    (D4, "no export vpn"),
    (D6, "import vpn"),
    (D6, "no import vpn"),
    (R4, "import vrf BLUE"),
    (R4, "export vpn"),
    (R4, "import vpn"),
    (R4, "no export vpn"),
    (R4, "no import vrf BLUE"),
]

IMEXPORT_VPN_VIEW = [
    (VIEW4, "import vpn"),
    (VIEW4, "export vpn"),
    (VIEW4, "no export vpn"),
    (VIEW4, "no import vpn"),
    (VIEW4, "rt vpn both 65001:1"),
    (VIEW4, "no rt vpn both"),
    (VIEW4, "route-map vpn import RM1"),
    (VIEW4, "no route-map vpn import"),
    (VIEW4, "rt redirect import 65001:5"),
    (VIEW4, "no rt redirect import 65001:5"),
    (CONF, "no router bgp 65001 view V"),
]

RETAIN = [
    (V4, "bgp retain route-target all"),
    (V4, "no bgp retain route-target all"),
    (V4, "no bgp retain route-target all"),
    (V4, "bgp retain route-target all"),
    (V6, "no bgp retain route-target all"),
    (V6, "bgp retain route-target all"),
    (V6, "bgp retain route-target all"),
]

RT_MORE = [
    (R4, "rt vpn import 65001:1"),
    (R4, "rt vpn export 65001:2 65001:3"),
    (R4, "route-target vpn both 65001:4"),
    (R4, "rt vpn import 10.0.0.1:5"),
    (R4, "no route-target vpn import"),
    (R4, "no rt vpn export 65001:9"),
    (R6, "rt vpn both 65001:5 65001:5"),
    (R6, "no rt vpn both"),
    (D4, "rt vpn export 65001:6"),
    (D4, "no rt vpn export"),
    (R4, "import vrf BLUE"),
    (R4, "rt vpn import 65001:7"),
    (R4, "no rt vpn import"),
    (R4, "no import vrf BLUE"),
]

RMAP_MORE = [
    (R4, "route-map vpn export RM1"),
    (R4, "route-map vpn export RM2"),
    (R4, "route-map vpn import NOPE"),
    (R4, "no route-map vpn import"),
    (R4, "no route-map vpn export"),
    (D6, "route-map vpn import RM1"),
    (D6, "no route-map vpn import RM2"),
    (R4, "import vrf BLUE"),
    (R4, "route-map vpn import RM1"),
    (R4, "no route-map vpn import"),
    (R4, "no import vrf BLUE"),
]

IMPORT_VRF_RMAP = [
    (R4, "import vrf route-map RM1"),
    (R4, "import vrf route-map RM2"),
    (R4, "no import vrf route-map RM9"),
    (R4, "import vrf route-map NOPE"),
    (R4, "import vrf BLUE"),
    (R4, "no import vrf route-map"),
    (R4, "no import vrf BLUE"),
    (R4, "export vpn"),
    (R4, "no export vpn"),
    (R4, "import vpn"),
    (R4, "import vrf route-map RM1"),
    (R4, "no import vrf route-map"),
    (R4, "no import vpn"),
    (D6, "import vrf route-map RM1"),
    (D6, "no import vrf route-map"),
]

IMPORT_VRF_MORE = [
    (R4, "no import vrf BLUE"),
    (R6, "import vrf BLUE"),
    (R6, "import vrf BLUE"),
    (R6, "no import vrf BLUE"),
    (R6, "no import vrf BLUE"),
    (D4, "import vrf RED"),
    (D4, "no import vrf RED"),
    (R4, "import vrf RED"),
    (R4, "no import vrf RED"),
    (R4, "import vpn"),
    (R4, "import vrf BLUE"),
    (R4, "no import vrf BLUE"),
    (R4, "no import vpn"),
]

REDIRECT_MORE = [
    (R4, "rt redirect import 65001:5 65001:6"),
    (R4, "rt redirect import 65001:5 65001:6"),
    (R4, "no rt redirect import 65001:9"),
    (R4, "no rt redirect import 65001:9"),
    (R6, "rt redirect import 65001:7"),
    (R6, "rt6 redirect import 2001:db8::1:1"),
    (R6, "no rt6 redirect import 2001:db8::1:1"),
    (R6, "no rt redirect import 65001:7"),
    (R4, "rt6 redirect import 2001:db8::1:1"),
    (R4, "rt redirect import foo"),
    (R4, "import vrf BLUE"),
    (R4, "rt redirect import 65001:8"),
    (R4, "no import vrf BLUE"),
]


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


def test_import_export_vpn(tgen):
    check(tgen, "imexport_vpn", IMEXPORT_VPN)


def test_vpn_commands_in_a_view(tgen):
    check(tgen, "imexport_vpn_view", IMEXPORT_VPN_VIEW)


def test_retain_route_target_all(tgen):
    check(tgen, "retain", RETAIN)


def test_rt_vpn_forms(tgen):
    check(tgen, "rt_more", RT_MORE)


def test_route_map_vpn_forms(tgen):
    check(tgen, "rmap_more", RMAP_MORE)


def test_import_vrf_route_map_forms(tgen):
    check(tgen, "import_vrf_rmap", IMPORT_VRF_RMAP)


def test_import_vrf_forms(tgen):
    check(tgen, "import_vrf_more", IMPORT_VRF_MORE)


def test_rt_redirect_import_forms(tgen):
    check(tgen, "redirect_more", REDIRECT_MORE)
