#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A node gets its first Ethernet segment while it has hosts. From then on it
tells its peers of a host only while the host answers, and the kernel says
nothing by itself of one that has not answered for a while.

leaf1 of bgp_evpn_l3vni_way_out has no segment at its start. Two hosts are in
its bridge domain, one of them has not answered for a while (STALE).
"""

import functools
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(os.path.join(CWD, "../bgp_evpn_l3vni_way_out"))
sys.path.append(CWD)

# pylint: disable=C0413
import way_out as wo
from lib import topotest
from lib.evpn_segment import segment_ok, type3
from neigh_rows_common import check_rows, holds, kind, rows

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

# the bridge of the bridge domain and its SVI, on both leaves
BRIDGE = "vb100"
SVI = "br100"
QUIET = "02:00:00:00:77:77"
ANSWERS = "02:00:00:00:78:78"
HOSTS = {
    "10.100.0.77": QUIET,
    "fd00:100::77": QUIET,
    "10.100.0.78": ANSWERS,
    "fd00:100::78": ANSWERS,
}


@pytest.fixture(scope="module", name="tgen")
def fixture_tgen(request):
    tgen = wo.start(request.module.__name__)
    leaf = tgen.gears["leaf1"]
    wo.run(
        leaf,
        "ip link add hosts type dummy",
        f"ip link set hosts master {BRIDGE} up",
        "ip link add hostbond1 type bond mode active-backup miimon 100",
        f"ip link set hostbond1 master {BRIDGE} up",
        f"bridge fdb replace {QUIET} dev hosts master static vlan 1",
        f"bridge fdb replace {ANSWERS} dev hosts master static vlan 1",
    )
    yield tgen
    tgen.stop_topology()


def check_told(tgen, macs):
    "leaf2 has the hosts with these MACs from leaf1, and no other"
    leaf = tgen.gears["leaf2"]
    want = {ip: ("remote", mac) for ip, mac in HOSTS.items() if mac in macs}
    wrong = check_rows(leaf, want, SVI)
    if wrong:
        return wrong
    found = rows(leaf, SVI)
    more = [ip for ip in HOSTS if ip not in want and kind(found.get(ip)) == "remote"]
    return "leaf2 has %s too" % more if more else None


def test_no_segment(tgen):
    "each host counts that the kernel has a MAC for"
    for ip, mac in HOSTS.items():
        # a permanent row does not age, for what the kernel does it answers
        for state in ("reachable", "stale" if mac == QUIET else "permanent"):
            wo.run(
                tgen.gears["leaf1"],
                f"ip neigh replace {ip} lladdr {mac} dev {SVI} nud {state}",
            )
    _, wrong = topotest.run_and_expect(
        functools.partial(check_told, tgen, {QUIET, ANSWERS}), None, count=60, wait=1
    )
    assert wrong is None, wrong


def test_first_segment(tgen):
    "the host that has not answered for a while is taken back, by itself"
    segment_ok(tgen.gears["leaf1"], "hostbond1", type3("44:38:39:ff:ee:01", 1))
    topotest.expect_within(
        functools.partial(check_told, tgen, {ANSWERS}), None, 10, wait=0.2
    )
    wrong = holds(check_told, tgen, {ANSWERS})
    assert wrong is None, wrong


def test_kernel_drops_a_permanent_row(tgen):
    "with another MAC of the SVI the rows are gone, the permanent ones too"
    leaf = tgen.gears["leaf1"]
    wo.run(leaf, f"ip link set {SVI} address 02:00:00:00:79:79")
    left = [ip for ip in HOSTS if ip in rows(leaf, SVI)]
    assert not left, f"the kernel has still {left}"
    topotest.expect_within(
        functools.partial(check_told, tgen, set()), None, 10, wait=0.2
    )
    wrong = holds(check_told, tgen, set())
    assert wrong is None, wrong


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
