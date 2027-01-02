#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
zebra starts gracefully while the VLAN of an L2 instance is blocked: the kernel
has the rows of remote hosts of before. A host the other VTEP withdrew in the
meantime is gone from the kernel at the end of the start, with its neighbor, and
one that is still there has both when the VLAN forwards again.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.common_config import kill_router_daemons
from stand import (
    VLANS,
    bridge_row,
    expect,
    serves,
    sh,
    show,
    start,
    started,
    withdrawn,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

HOST = "00:00:5e:00:53:%02x"


@pytest.fixture(scope="module", name="tgen")
def fixture_tgen(request):
    tgen = started(request)
    yield tgen
    tgen.stop_topology()


def write_host(router, index):
    "A static host of VNI 300 behind router: MAC and neighbor."
    address, ip = HOST % index, "10.30.0.%d" % index
    sh(
        router,
        "bridge fdb replace %s dev h30 master static vlan 30" % address,
        "ip neigh replace %s lladdr %s dev vlan30 nud permanent" % (ip, address),
    )


def remove_host(router, index):
    router.run("ip neigh del 10.30.0.%d dev vlan30" % index)
    router.run("bridge fdb del %s dev h30 master static vlan 30" % (HOST % index))


def placed(router, index, there):
    "The kernel of router has the remote host's row and neighbor, or neither."
    dev = "vxlan0" if router.name == "r2" else "vxlan300"
    wrong = bridge_row(router, dev, HOST % index, [30] if there else [])
    if wrong:
        return "%s, zebra has the MACs %s" % (
            wrong,
            sorted((show(router, "show evpn mac vni 300 json") or {}).get("macs", {})),
        )
    rows = json.loads(router.cmd_raises("ip -j neigh show dev vlan30") or "[]")
    got = [row for row in rows if row["dst"] == "10.30.0.%d" % index]
    if bool(got) == there:
        return None
    return "%s: the neighbors 10.30.0.%d on vlan30 are %s" % (router.name, index, got)


@pytest.mark.parametrize("when", ["after the start", "during the start"])
@pytest.mark.parametrize("name", ["r1", "r2"])
def test_blocked_at_the_start(tgen, name, when):
    """The VLAN forwards again after the end of the graceful start or before it.
    bgpd runs all the time."""
    router = tgen.gears[name]
    peer = tgen.gears["r2" if name == "r1" else "r1"]
    state = "bridge vlan set dev %s vid 30 state %%s" % (
        "vxlan0" if name == "r2" else "vxlan300"
    )
    stays, goes = 0x71 if name == "r1" else 0x73, 0x72 if name == "r1" else 0x74
    for each in (router, peer):
        expect(serves, each, 300)
    for index in (stays, goes):
        write_host(peer, index)
        expect(placed, router, index, True)
    options = router.net.daemons_options.get("zebra", "")
    kill_router_daemons(tgen, name, ["zebra"], save_config=False)
    # -K30: the time is an optional argument, "-K 30" would leave the default
    try:
        sh(router, state % "blocking")
        remove_host(peer, goes)
        router.net.daemons_options["zebra"] = (options + " -K30").strip()
        start(router, "zebra")
        expect(serves, router, 100)
        expect(withdrawn, router, 300)
        assert placed(router, stays, True) is None
        if when == "after the start":
            expect(placed, router, goes, False, count=60)
        sh(router, state % "forwarding")
        expect(serves, router, 300)
        expect(placed, router, stays, True)
        expect(placed, router, goes, False, count=60)
        assert placed(router, stays, True) is None
    finally:
        sh(router, state % "forwarding")
        router.net.daemons_options["zebra"] = options
        for index in (stays, goes):
            remove_host(peer, index)
        kill_router_daemons(tgen, name, ["zebra"], save_config=False)
        start(router, "zebra")
        for index in (stays, goes):
            router.run("ip neigh del 10.30.0.%d dev vlan30" % index)
        for vni in VLANS:
            expect(serves, router, vni)


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
