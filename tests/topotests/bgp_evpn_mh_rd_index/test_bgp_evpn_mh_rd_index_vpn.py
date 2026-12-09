#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A VRF-to-VRF source of a classic bgpd made while no RD index is free: its
export RD and route targets are derived from the index it waits for, and
its importer gets its routes once the index comes, with no command in
between.

The index space is filled with the test-only holder ("test bgp rd-index
hold-free", bgpd/bgp_rd_index.c). Then RED (a connected prefix,
redistributed) and BLUE, which imports RED ("import vrf RED"), are made:
neither instance has an index, RED has no RD to export with and BLUE gets
nothing of it. "test bgp rd-index release all" frees the space: RED gets
an index, derives its export RD, and BLUE gets RED's prefix. The test
commands exist in a development build only: without them the module is
skipped.
"""

import os

import pytest
from lib import topotest
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.skip(
        reason="its subject is a classic bgpd: a classic bgpd's RD index allocation"
    ),
]

PREFIX = "10.99.0.0/24"


def build_topo(tgen):
    "r1 alone."
    tgen.add_router("r1")


def skip_without_test_commands(tgen):
    """Skip the module where r1's bgpd has no RD index test commands: they
    exist in a development build only. Giving back all of the test holder,
    which holds nothing yet, changes nothing."""
    out = tgen.gears["r1"].vtysh_cmd("test bgp rd-index release all")
    if "Unknown command" in out:
        tgen.stop_topology()
        pytest.skip("bgpd has no RD index test commands (no development build)")


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(os.path.join(CWD, "vpn/r1/frr.conf"))
    tgen.start_router()
    skip_without_test_commands(tgen)
    yield tgen
    tgen.stop_topology()


def expect(check, what, count=60, wait=1):
    "Run check until it answers None (topotest.run_and_expect()), else fail."
    _, result = topotest.run_and_expect(check, None, count=count, wait=wait)
    assert result is None, "%s: %s" % (what, result)


def routes_of(r1, vrf):
    "The IPv4 unicast prefixes of vrf at r1, None where the show failed."
    out = r1.vtysh_json("show bgp vrf %s ipv4 unicast json" % vrf)
    if out is None or "routes" not in out:
        return None
    return sorted(out["routes"])


CONFIG = """configure terminal
router bgp 65000 vrf RED
 bgp router-id 10.0.0.1
 address-family ipv4 unicast
  redistribute connected
 exit-address-family
exit
router bgp 65000 vrf BLUE
 bgp router-id 10.0.0.1
 address-family ipv4 unicast
  import vrf RED
 exit-address-family
exit
"""


def test_fill(tgen):
    "The test holder takes every free index."
    out = tgen.gears["r1"].vtysh_cmd("test bgp rd-index hold-free")
    assert "indexes held by the test holder" in out, out
    count = int(out.split()[0])
    assert count > 65000, "only %d indexes held: %s" % (count, out)


def test_source_without_index_exports_nothing(tgen):
    """RED and its importer BLUE are made: RED has its connected prefix,
    BLUE gets nothing of RED, RED has no RD to export with."""
    r1 = tgen.gears["r1"]
    for name, table in (("RED", 10), ("BLUE", 20)):
        r1.cmd_raises("ip link add %s type vrf table %d" % (name, table))
        r1.cmd_raises("ip link set %s up" % name)
    r1.cmd_raises("ip link add lored type dummy")
    r1.cmd_raises("ip link set lored master RED")
    r1.cmd_raises("ip addr add 10.99.0.1/24 dev lored")
    r1.cmd_raises("ip link set lored up")
    r1.vtysh_cmd(CONFIG)

    def red_has_prefix():
        got = routes_of(r1, "RED")
        return None if got is not None and PREFIX in got else "RED holds %s" % got

    expect(red_has_prefix, "RED does not have its connected prefix")

    def blue_has_nothing_of_red():
        got = routes_of(r1, "BLUE")
        if got is None:
            return "no answer from BLUE"
        return None if PREFIX not in got else "BLUE holds %s" % got

    expect(blue_has_nothing_of_red, "BLUE got RED's prefix without RED's RD")


def test_release_gives_importer_the_routes(tgen):
    """The indexes come back, no command in between: RED derives its
    export RD and BLUE gets RED's prefix."""
    r1 = tgen.gears["r1"]
    r1.vtysh_cmd("test bgp rd-index release all")

    def blue_has_red():
        got = routes_of(r1, "BLUE")
        return None if got is not None and PREFIX in got else "BLUE holds %s" % got

    expect(blue_has_red, "BLUE does not get RED's prefix after the release")


def test_memory_leaks(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
