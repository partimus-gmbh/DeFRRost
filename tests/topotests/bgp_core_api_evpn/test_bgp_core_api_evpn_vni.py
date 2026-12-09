# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Recorded tables of the thirteen commands of the VNI node: `vni`, `no vni`,
`[no] flooding`, `rd`, `no rd` with and without a value, `[no] route-target
<both|import|export> RTLIST`, `no route-target <import|export>`, `[no]
auto-route-target`, `[no] advertise-subnet`. Each command's answer bytes,
result code and the change of bgpd's running configuration
(lib/vty_recorder.py), on a router of its own (r1/frr_vni.conf: the default
instance with EVPN on, VRF instance RED with the EVPN address family and EVPN
off).

Each table is a list of steps (context, command), each command in a
session of its own after the lines of its context. What is due is the
recorded table of the same name under vty_rows_vni/, taken from the code
before the commands were moved (pytest option --vty-record) and never
written by a comparing run. Each table ends with the configuration it
started from, so the tables pass alone and in any order: the first row
whose context enters a VNI makes it in its setup, the last rows remove it.

What the tables do not see: no VNI is live here (r1 has no VXLAN device),
so the withdrawals and announcements of a live VNI, the messages to zebra
and the refusal of `vni` for the L3VNI of an instance are not in a row.
The probe tests/bgpd/test_bgp_evpn_cli_vni.c observes those calls.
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

E = ["router bgp 65001", "address-family l2vpn evpn"]
V = E + ["vni 100"]
V101 = E + ["vni 101"]
RE = ["router bgp 65001 vrf RED", "address-family l2vpn evpn"]
RV = RE + ["vni 200"]

VNI = [
    (E, "vni 100"),
    (E, "vni 100"),
    (E, "no vni 100"),
    (E, "no vni 100"),
    (E, "vni 16777215"),
    (E, "no vni 16777215"),
    (E, "vni 0"),
    (RE, "vni 200"),
    (RE, "no vni 200"),
    (RE, "no vni 200"),
]

FLOODING = [
    (V, "flooding disable"),
    (V, "flooding disable"),
    (V, "no flooding head-end-replication"),
    (V, "no flooding disable"),
    (V, "flooding head-end-replication"),
    (V, "flooding disable"),
    (V, "no flooding head-end-replication"),
    (RV, "flooding head-end-replication"),
    (RV, "no flooding disable"),
    (RE, "no vni 200"),
    (E, "no vni 100"),
]

RD = [
    (V, "rd 65001:5"),
    (V, "rd 65001:5"),
    (V, "rd 65001:6"),
    (V, "rd foo"),
    (V, "no rd 65001:9"),
    (V, "no rd foo"),
    (V101, "rd 65001:6"),
    (E, "no vni 101"),
    (V, "no rd 65001:6"),
    (V, "no rd 65001:6"),
    (V, "no rd"),
    (V, "rd 10.0.0.1:7"),
    (V, "no rd"),
    (RV, "rd 65001:7"),
    (RV, "rd foo"),
    (RV, "no rd 65001:7"),
    (RV, "no rd"),
    (RE, "no vni 200"),
    (E, "no vni 100"),
]

RT = [
    (V, "route-target import 65001:1"),
    (V, "route-target import 65001:1"),
    (V, "route-target export 65001:2"),
    (V, "route-target both 65001:1"),
    (V, "route-target both 65001:1"),
    (V, "route-target import 65001:8 65001:8 65001:9"),
    (V, "route-target both 65001:10"),
    (V, "route-target import *:5"),
    (V, "route-target export *:5"),
    (V, "route-target both *:5"),
    (V, "route-target import foo"),
    (V, "route-target import 10.0.0.1:3"),
    (V, "route-target export 4200000000:3"),
    (V, "route-target import 65001:11 foo"),
    (V, "route-target import auto"),
    (V, "no route-target import 65001:99"),
    (V, "no route-target both 65001:1"),
    (V, "no route-target import 65001:8 65001:99 65001:9"),
    (V, "no route-target export *:2"),
    (V, "no route-target import *:5"),
    (V, "no route-target both 65001:10"),
    (V, "no route-target import"),
    (V, "no route-target import"),
    (V, "no route-target export"),
    (V, "no route-target export"),
    (RV, "route-target import 65001:1"),
    (RV, "no route-target import 65001:1"),
    (RV, "no route-target import"),
    (RE, "no vni 200"),
    (E, "no vni 100"),
]

AUTO_RT = [
    (V, "auto-route-target both add-never"),
    (V, "auto-route-target both add-never"),
    (V, "auto-route-target export add-always"),
    (V, "auto-route-target import add-if-no-manual"),
    (V, "no auto-route-target import add-always"),
    (V, "no auto-route-target both add-never"),
    (V, "no auto-route-target both add-always"),
    (V, "no auto-route-target"),
    (V, "no auto-route-target"),
    (V, "auto-route-target both add-always"),
    (V, "no auto-route-target export"),
    (V, "no auto-route-target import add-never"),
    (V, "no auto-route-target export"),
    (V, "no auto-route-target import add-always"),
    (RV, "auto-route-target both add-never"),
    (RV, "no auto-route-target"),
    (RE, "no vni 200"),
    (E, "no vni 100"),
]

SUBNET = [
    (V, "advertise-subnet"),
    (V, "advertise-subnet"),
    (V, "no advertise-subnet"),
    (V, "no advertise-subnet"),
    (RV, "advertise-subnet"),
    (RV, "no advertise-subnet"),
    (RE, "no vni 200"),
    (E, "no vni 100"),
]

NO_VNI = [
    (V, "rd 65001:3"),
    (V, "route-target export 65001:3"),
    (V, "route-target import 65001:4"),
    (V, "auto-route-target both add-always"),
    (V, "flooding disable"),
    (V, "advertise-subnet"),
    (E, "no vni 100"),
    (V, "no advertise-subnet"),
    (E, "no vni 100"),
]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"

    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        router.load_frr_config(os.path.join(CWD, router.name, "frr_vni.conf"))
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
        os.path.join(CWD, "vty_rows_vni", name + ".json"),
        tgen.logdir,
        vty_recorder.recording(),
    )
    assert not bad, "\n".join(bad)


def test_vni(tgen):
    check(tgen, "vni", VNI)


def test_flooding(tgen):
    check(tgen, "flooding", FLOODING)


def test_rd(tgen):
    check(tgen, "rd", RD)


def test_route_target(tgen):
    check(tgen, "rt", RT)


def test_auto_route_target(tgen):
    check(tgen, "auto_rt", AUTO_RT)


def test_advertise_subnet(tgen):
    check(tgen, "subnet", SUBNET)


def test_no_vni_with_settings(tgen):
    check(tgen, "no_vni", NO_VNI)
