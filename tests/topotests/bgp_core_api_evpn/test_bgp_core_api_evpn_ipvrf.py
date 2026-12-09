# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Recorded tables of the thirteen EVPN commands: `[no] advertise-all-vni`, the RD
of an IP-VRF (`rd`, `no rd RD`, `no rd` in the instance node), its manual
route-targets (`[no] route-target <both|import|export> RTLIST...`), its
automatic route-targets (`[no] auto-route-target ...`, the deprecated `[no]
route-target <dir> auto`) and the hidden `[no] test es ESI [state ...]` and
`[no] test es ESI vni N`.

Same recorder as the other bgp_core_api suites (lib/vty_recorder.py), a
topology of its own with the configuration r1/frr_ipvrf.conf: the default
instance 65001 and the VRF instance RED, EVPN off.

Each table is a list of steps (context, command), each command in a session
of its own after the lines of its context. What is due is the recorded
table of the same name under vty_rows_ipvrf/, taken from the code before the
commands were moved (pytest option --vty-record) and never written by hand
or by a comparing run. Each table ends with the configuration it started
from, so the tables pass alone and in any order. The ES of the test hooks
is no configuration: the table of the hooks removes what it made, and an ES
that a failed run leaves behind changes the answers of a later run of that
table only.
"""

import os

import pytest
from lib import vty_recorder
from lib.topogen import Topogen

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.skip(
        reason="tests a classic BGP command that is gone: the recorded vty answers of the classic EVPN commands"
    ),
]

CWD = os.path.dirname(os.path.realpath(__file__))

CONF = []
D = ["router bgp 65001"]
DE = ["router bgp 65001", "address-family l2vpn evpn"]
R = ["router bgp 65001 vrf RED"]
RE = ["router bgp 65001 vrf RED", "address-family l2vpn evpn"]

ESI = "00:11:22:33:44:55:66:77:88:99"

ADVERTISE_ALL_VNI = [
    (DE, "advertise-all-vni"),
    (DE, "advertise-all-vni"),
    (DE, "no advertise-all-vni"),
    (DE, "no advertise-all-vni"),
    (RE, "advertise-all-vni"),
    # refused: RED is the EVPN instance and has EVPN on
    (DE, "advertise-all-vni"),
    # accepted: makes the default instance the EVPN instance again
    (DE, "no advertise-all-vni"),
    (RE, "no advertise-all-vni"),
]

VRF_RD = [
    (RE, "rd 65001:10"),
    (RE, "rd 65001:10"),
    (RE, "rd 10.0.0.1:20"),
    (RE, "no rd 65001:11"),
    (RE, "no rd 10.0.0.1:20"),
    (RE, "no rd 10.0.0.1:20"),
    (RE, "no rd 1.2.3.4:70000"),
    (RE, "rd 65001:10"),
    (R, "no rd"),
    (R, "no rd"),
    (D, "no rd"),
    (DE, "rd 65001:30"),
    (DE, "no rd 65001:30"),
]

VRF_RT = [
    (RE, "route-target import 65001:1 65001:2"),
    (RE, "route-target import 65001:1 65001:3"),
    (RE, "route-target both 65001:1"),
    (RE, "route-target export 65001:4 65001:4"),
    (RE, "route-target import *:5"),
    (RE, "route-target export *:5"),
    (RE, "route-target both 10.0.0.1:6"),
    (RE, "route-target import 65001"),
    (RE, "route-target import 65001:8 65001"),
    (RE, "no route-target import 65001:9 65001:3"),
    (RE, "no route-target both 65001:1"),
    (RE, "no route-target export 65001:4"),
    (RE, "no route-target import *:5"),
    (RE, "no route-target both 10.0.0.1:6"),
    (RE, "no route-target import 65001:2"),
    (RE, "no route-target import 65001:2"),
    (RE, "no route-target export *:5"),
    (DE, "route-target import 65001:7"),
    (DE, "no route-target import 65001:7"),
]

AUTO_RT = [
    (RE, "auto-route-target both add-never"),
    (RE, "auto-route-target import add-always"),
    (RE, "auto-route-target export add-if-no-manual"),
    (RE, "auto-route-target both rfc8365-compatible"),
    (RE, "auto-route-target both rfc8365-compatible"),
    (RE, "no auto-route-target export rfc8365-compatible"),
    (RE, "no auto-route-target export rfc8365-compatible"),
    (RE, "no auto-route-target import add-never"),
    (RE, "no auto-route-target import add-always"),
    (RE, "no auto-route-target export"),
    (RE, "no auto-route-target"),
    (RE, "route-target both auto"),
    (RE, "no route-target export auto"),
    (RE, "no route-target export auto"),
    (RE, "auto-route-target import add-never"),
    (RE, "no route-target import auto"),
    (RE, "no auto-route-target both add-never"),
    (RE, "no auto-route-target import"),
    (RE, "no auto-route-target both"),
    (RE, "no auto-route-target"),
]

TEST_ES = [
    (DE, "test es %s state up" % ESI),
    # no VNI 100 in bgpd yet: the reference and its removal fail
    (DE, "test es %s vni 100" % ESI),
    (DE, "no test es %s vni 100" % ESI),
    (DE, "vni 100"),
    (DE, "test es %s vni 100" % ESI),
    (DE, "no test es %s vni 100" % ESI),
    (DE, "no vni 100"),
    # in RED's node the hooks act on the EVPN instance
    (RE, "test es %s state down" % ESI),
    (RE, "test es %s" % ESI),
    (DE, "no test es %s" % ESI),
    (DE, "no test es %s" % ESI),
    (DE, "test es foo"),
    (DE, "no test es foo vni 100"),
]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"

    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        router.load_frr_config(os.path.join(CWD, "r1", "frr_ipvrf.conf"))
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
        os.path.join(CWD, "vty_rows_ipvrf", name + ".json"),
        tgen.logdir,
        vty_recorder.recording(),
    )
    assert not bad, "\n".join(bad)


def test_advertise_all_vni(tgen):
    check(tgen, "advertise_all_vni", ADVERTISE_ALL_VNI)


def test_vrf_rd(tgen):
    check(tgen, "vrf_rd", VRF_RD)


def test_vrf_route_target(tgen):
    check(tgen, "vrf_rt", VRF_RT)


def test_vrf_auto_route_target(tgen):
    check(tgen, "vrf_auto_rt", AUTO_RT)


def test_es_hooks(tgen):
    check(tgen, "test_es", TEST_ES)


if __name__ == "__main__":
    import sys

    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
