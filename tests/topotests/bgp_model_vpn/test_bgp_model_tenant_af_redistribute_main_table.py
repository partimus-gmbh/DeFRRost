#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The default VRF's routes are redistributed by the base instance while a
VRF device on the main table (254) exists, as a kernel VRF of End.DT4 and
End.DT6 of the default VRF has it.

Topology tenant_af/ (tenant_af_lib.py), with the VRF mainvrf on table 254
made before r1's daemons start: the main table is the own table of the
default VRF and of mainvrf. The base instance redistributes connected and
static:

- the connected route of r1-eth0 and a static route of the default VRF
  are its paths, and the static one reaches r2;
- the connected route of mainvrf's dummy interface, a route of mainvrf in
  the same table, is none of its paths.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.mgmt_edit import config, edit_ok
from tenant_af_lib import bgp_has, start, up
from tenant_lib import BGP, wait_for

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd, pytest.mark.staticd]

# the VRF on the main table: its table and the address of its dummy
# interface, whose connected route is mainvrf's
MAIN_VRF = {"mainvrf": (254, "10.0.9.1")}
MAIN_CONNECTED = "10.0.9.1/32"
# the connected route of r1-eth0 and a static route of the default VRF
CONNECTED = "192.0.2.0/24"
STATIC = "10.43.0.0/24"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request, MAIN_VRF)
    yield tgen
    tgen.stop_topology()


def test_the_instances_run(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    up(tgen)


def test_the_default_vrf_routes_of_a_shared_main_table(tgen):
    """The base instance redistributes connected and static: it has the
    default VRF's connected and static routes, not mainvrf's connected one,
    and r2 has the static one."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    config(r1, "configure terminal\nip route %s blackhole\n" % STATIC)
    edit_ok(
        r1,
        "merge",
        BGP,
        {
            "frr-bgp:bgp": {
                "address-family": {
                    "ipv4-unicast": {
                        "redistribute": [
                            {"protocol": "connected"},
                            {"protocol": "static"},
                        ]
                    }
                }
            }
        },
    )
    wait_for(
        bgp_has(r1, None, {CONNECTED: [0], STATIC: [0], MAIN_CONNECTED: None}),
        "the base instance's routes of the main table",
    )
    wait_for(bgp_has(r2, None, {STATIC: [0]}), "the static route at r2")


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
