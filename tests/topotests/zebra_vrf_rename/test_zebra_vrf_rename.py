#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The kernel renames a VRF device under a running zebra: zebra's VRF takes
the new name with what it holds. The settings of the router of a vrf entry
follow the name, not the VRF: the renamed VRF holds what the vrf entry of its
new name wants, never what the vrf entry of its earlier name did.

r1 has the kernel VRF RED. The router of the vrf entry RED sets RED's
router-id and its install filter of static routes (the route-map DENY).
The tests run in order and each starts from the state the one before left.
"""

import os
import sys

import pytest
from lib import topotest
from lib.router_model import install_filter, vrf_router_merge
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

pytestmark = [pytest.mark.mgmtd]

RED_ID = "10.9.9.9"
BLUE_ID = "10.8.8.8"
RED_ROUTER = dict(install_filter("static", "DENY"), **{"router-id": RED_ID})


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link add RED type vrf table 30")
    r1.cmd_raises("ip link set RED up")
    r1.load_frr_config(os.path.join(CWD, "r1/frr.conf"))
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def expect(fn, *args):
    "Run fn(*args) until it answers None."
    _, result = topotest.run_and_expect(lambda: fn(*args), None, count=30, wait=1)
    assert result is None, result


def check_vrf(router, vrf):
    "zebra has the VRF vrf active, and no other but the default VRF."
    out = router.vtysh_cmd("show vrf json", isjson=True)
    names = sorted(name for name in out if name != "default")
    if names != [vrf] or not out[vrf].get("active"):
        return "VRFs %s, %s expected active" % (out, vrf)
    return None


def check_router_id(router, vrf, rid):
    """zebra's configured router-id of vrf is rid, none with rid None.
    show ip router-id has no JSON form."""
    out = router.vtysh_cmd("show ip router-id vrf %s" % vrf)
    if rid is None:
        return None if "router-id" not in out else "router-id set: %s" % out
    want = "router-id %s vrf %s" % (rid, vrf)
    return None if want in out else "no %r: %s" % (want, out)


def check_filter(router, vrf, on):
    """vrf filters static routes with DENY (on) or no protocol of it at
    all. show ip protocol has no JSON form."""
    out = router.vtysh_cmd("show ip protocol vrf %s" % vrf)
    lines = [l.split() for l in out.splitlines()]
    bound = [
        l
        for l in lines
        if len(l) == 3 and l[1] == ":" and l[0] != "Protocol" and l[2] != "none"
    ]
    want = [["static", ":", "DENY"]] if on else []
    return None if bound == want else "route-maps of %s: %s" % (vrf, bound)


def rename(router, old, new):
    "The kernel renames the VRF device old to new, down while it does."
    router.cmd_raises("ip link set %s down" % old)
    router.cmd_raises("ip link set %s name %s" % (old, new))
    router.cmd_raises("ip link set %s up" % new)


def test_settings_applied(tgen):
    "The router of the vrf entry RED: zebra applies it to RED."
    r1 = tgen.gears["r1"]
    expect(check_vrf, r1, "RED")
    vrf_router_merge(r1, "RED", RED_ROUTER)
    expect(check_router_id, r1, "RED", RED_ID)
    expect(check_filter, r1, "RED", True)


def test_renamed_vrf_drops_the_earlier_names_settings(tgen):
    """RED renamed BLUE, no vrf entry names BLUE: zebra takes RED's router-id
    and filter back from it."""
    r1 = tgen.gears["r1"]
    rename(r1, "RED", "BLUE")
    expect(check_vrf, r1, "BLUE")
    expect(check_router_id, r1, "BLUE", None)
    expect(check_filter, r1, "BLUE", False)


def test_renamed_back_takes_the_settings_again(tgen):
    "BLUE renamed RED again: zebra applies the vrf entry RED's settings again."
    r1 = tgen.gears["r1"]
    rename(r1, "BLUE", "RED")
    expect(check_vrf, r1, "RED")
    expect(check_router_id, r1, "RED", RED_ID)
    expect(check_filter, r1, "RED", True)


def test_renamed_vrf_takes_the_new_names_settings(tgen):
    """The vrf entry BLUE sets a router-id while zebra has no VRF BLUE. RED
    renamed BLUE: BLUE holds BLUE's router-id and no filter."""
    r1 = tgen.gears["r1"]
    vrf_router_merge(r1, "BLUE", {"router-id": BLUE_ID})
    rename(r1, "RED", "BLUE")
    expect(check_vrf, r1, "BLUE")
    expect(check_router_id, r1, "BLUE", BLUE_ID)
    expect(check_filter, r1, "BLUE", False)


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
