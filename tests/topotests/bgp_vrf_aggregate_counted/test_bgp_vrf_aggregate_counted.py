#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A summary-only aggregate that is added over routes of which one goes because
another one is suppressed.

vrf1 of r1 has the CE r2, which sends 10.30.1.0/24 and 10.30.130.0/24 with the
MED 10, and vrf2 has the CE r3, which sends 10.30.130.0/24 with the MED 20 and
the origin incomplete. Each VRF imports the other's 10.30.130.0/24. vrf2 has the
aggregate 10.30.128.0/17, summary-only, which needs one MED: with both it
suppresses nothing. vrf1 gets the aggregate 10.30.0.0/16, summary-only. It
suppresses r2's 10.30.130.0/24, vrf2 loses its import, its aggregate suppresses
r3's route, and vrf1 loses the import of that, all while the aggregate of vrf1
goes through its routes. It has the two routes of r2 then. r2 withdraws
10.30.1.0/24: r4, a neighbor of vrf1, keeps the summary and reaches the other.
"""

import functools
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import edit_ok
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]

SUMMARY = "10.30.0.0/16"
SHARED = "10.30.130.0/24"
OTHER = "10.30.1.0/24"
MARKER = "10.40.0.0/24"
UNICAST = "/frr-vrf:vrf[name='%s']/frr-bgp:bgp/address-family/ipv4-unicast"


def build_topo(tgen):
    "r1 with r2 and r4 in vrf1 and r3 in vrf2."
    for name in ["r1", "r2", "r3", "r4"]:
        tgen.add_router(name)
    for number, name in enumerate(["r2", "r4", "r3"], 1):
        switch = tgen.add_switch("s%d" % number)
        switch.add_link(tgen.gears["r1"])
        switch.add_link(tgen.gears[name])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    for number, vrf in enumerate(["vrf1", "vrf2"], 11):
        r1.cmd_raises("ip link add %s type vrf table %d" % (vrf, number))
        r1.cmd_raises("ip link set %s up" % vrf)
    for port, vrf in [("r1-eth0", "vrf1"), ("r1-eth1", "vrf1"), ("r1-eth2", "vrf2")]:
        r1.cmd_raises("ip link set %s master %s" % (port, vrf))
    # what r4 sends to a host of r2, and the way back
    r2 = tgen.gears["r2"]
    r2.cmd_raises("ip addr add 10.30.130.1/32 dev lo")
    for name, router in tgen.routers().items():
        router.load_frr_config(
            os.path.join(CWD, name, "frr.conf"), ["zebra", ("bgpd", "--model")]
        )
    tgen.start_router()
    topotest.add_kernel_route(r2, "10.0.1.0/24 via 10.0.0.1")


def teardown_module(_mod):
    get_topogen().stop_topology()


def paths(router, vrf=None):
    "The prefixes router has in BGP, each with the number of its paths."
    show = "show bgp %sipv4 unicast json" % ("vrf %s " % vrf if vrf else "")
    out = get_topogen().gears[router].vtysh_cmd(show, isjson=True)
    return {p: len(of) for p, of in out["routes"].items()} if "routes" in out else None


def wait_for(router, vrf, expected):
    _, result = topotest.run_and_expect(
        functools.partial(paths, router, vrf), expected, count=60, wait=1
    )
    assert result == expected, "%s, %s: not the expected routes" % (router, vrf)


def test_without_aggregate():
    "vrf1 has two paths of the shared prefix, vrf2 as well and no summary."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    wait_for("r1", "vrf1", {OTHER: 1, SHARED: 2})
    wait_for("r1", "vrf2", {OTHER: 1, SHARED: 2})
    wait_for("r4", None, {OTHER: 1, SHARED: 1})


def test_aggregate_added():
    "vrf1 loses its import, and its summary has the origin of what is left."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    aggregate = {"prefix": SUMMARY, "summary-only": True}
    edit_ok(
        tgen.gears["r1"],
        "merge",
        UNICAST % "vrf1",
        {"frr-bgp:ipv4-unicast": {"aggregate": [aggregate]}},
    )
    wait_for("r1", "vrf1", {SUMMARY: 1, OTHER: 1, SHARED: 1})
    wait_for("r4", None, {SUMMARY: 1})
    out = tgen.gears["r4"].vtysh_cmd(
        "show bgp ipv4 unicast %s json" % SUMMARY, isjson=True
    )
    assert [p["origin"] for p in out["paths"]] == [
        "IGP"
    ], "not the origin of r2's routes"


def test_contributor_withdrawn():
    """
    The other route of r2 goes. A route that r2 announces after it has reached
    r4: what r1 made of the withdrawal has as well.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2, r4 = tgen.gears["r2"], tgen.gears["r4"]
    edit_ok(r2, "delete", UNICAST % "default" + "/network[prefix='%s']" % OTHER)
    wait_for("r1", "vrf1", {SUMMARY: 1, SHARED: 1})
    edit_ok(
        r2,
        "merge",
        UNICAST % "default",
        {"frr-bgp:ipv4-unicast": {"network": [{"prefix": MARKER}]}},
    )
    wait_for("r4", None, {SUMMARY: 1, MARKER: 1})
    r4.cmd_raises("ping -c 3 -W 2 10.30.130.1")


def test_aggregate_removed():
    "The routes are back in both VRFs, and none stays suppressed."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    edit_ok(
        tgen.gears["r1"],
        "delete",
        UNICAST % "vrf1" + "/aggregate[prefix='%s']" % SUMMARY,
    )
    wait_for("r1", "vrf1", {SHARED: 2, MARKER: 1})
    wait_for("r1", "vrf2", {SHARED: 2, MARKER: 1})
    wait_for("r4", None, {SHARED: 1, MARKER: 1})


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
