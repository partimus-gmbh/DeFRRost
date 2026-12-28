#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A port of a node gets an Ethernet segment while the node has hosts, and loses it.
At the segment a peer can hear a host too, so the node tells of a host there only
while the host answers. A host at any other port nobody else hears: it is here as
long as the kernel has it, whether it has answered lately or not. The kernel says
nothing by itself of a host that has not answered for a while.

leaf1 of bgp_evpn_l3vni_way_out has no segment at its start. Its bridge domain has
two hosts at a port that never gets one, one of them has not answered for a while
(STALE), and a third one, silent too, at the bond that does. The kernel asks that
one when the bond gets the segment: it can be behind another node.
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
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.evpn_segment import no_segment_ok, segment_ok, type3
from neigh_rows_common import check_rows, holds, kind, rows

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

# the bridge of the bridge domain and its SVI, on both leaves
BRIDGE = "vb100"
SVI = "br100"
QUIET = "02:00:00:00:77:77"
ANSWERS = "02:00:00:00:78:78"
# silent, at the bond
AT_BOND = "02:00:00:00:76:76"
HOSTS = {
    "10.100.0.76": AT_BOND,
    "fd00:100::76": AT_BOND,
    "10.100.0.77": QUIET,
    "fd00:100::77": QUIET,
    "10.100.0.78": ANSWERS,
    "fd00:100::78": ANSWERS,
}


def bond_learns(leaf):
    "the port forgets its MACs when it gets or loses a segment"
    wo.run(leaf, f"bridge fdb replace {AT_BOND} dev hostbond1 master static vlan 1")


@pytest.fixture(scope="module", name="tgen")
def fixture_tgen(request):
    tgen = wo.start(request.module.__name__)
    leaf = tgen.gears["leaf1"]
    wo.run(
        leaf,
        "ip link add hosts type dummy",
        f"ip link set hosts master {BRIDGE} up",
        "ip link add member type dummy",
        "ip link add hostbond1 type bond mode active-backup miimon 100",
        "ip link set member master hostbond1",
        "ip link set member up",
        f"ip link set hostbond1 master {BRIDGE} up",
        f"bridge fdb replace {QUIET} dev hosts master static vlan 1",
        f"bridge fdb replace {ANSWERS} dev hosts master static vlan 1",
    )
    bond_learns(leaf)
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
        for state in ("reachable", "permanent" if mac == ANSWERS else "stale"):
            wo.run(
                tgen.gears["leaf1"],
                f"ip neigh replace {ip} lladdr {mac} dev {SVI} nud {state}",
            )
    _, wrong = topotest.run_and_expect(
        functools.partial(check_told, tgen, {QUIET, ANSWERS, AT_BOND}),
        None,
        count=60,
        wait=1,
    )
    assert wrong is None, wrong


def test_first_segment(tgen):
    "the silent host there is taken back, and no other one"
    leaf = tgen.gears["leaf1"]
    segment_ok(leaf, "hostbond1", type3("44:38:39:ff:ee:01", 1))
    topotest.expect_within(
        functools.partial(check_told, tgen, {QUIET, ANSWERS}), None, 10, wait=0.2
    )
    bond_learns(leaf)
    wrong = holds(check_told, tgen, {QUIET, ANSWERS})
    assert wrong is None, wrong


def test_zebra_starts_again(tgen):
    "it reads the rows and the segment anew, and says the same"
    leaf = tgen.gears["leaf1"]
    kill_router_daemons(tgen, "leaf1", ["zebra"], save_config=False)
    start_router_daemons(tgen, "leaf1", ["zebra"])
    bond_learns(leaf)

    def hosts():
        out = leaf.vtysh_cmd("show evpn arp-cache vni 100 json", isjson=True)
        return {ip: out.get(ip, {}).get("localInactive", ip in out) for ip in HOSTS}

    _, wrong = topotest.run_and_expect(
        functools.partial(check_told, tgen, {QUIET, ANSWERS}), None, count=90, wait=1
    )
    assert wrong is None, "%s, zebra of leaf1: %s" % (wrong, hosts())
    wrong = holds(check_told, tgen, {QUIET, ANSWERS}, seconds=15)
    assert wrong is None, "%s, zebra of leaf1: %s" % (wrong, hosts())


def test_last_segment_goes(tgen):
    """The host at the bond has not answered the question where it is, and its
    rows are gone. It says its addresses again, and counts though it is silent."""
    leaf = tgen.gears["leaf1"]
    no_segment_ok(leaf, "hostbond1")
    bond_learns(leaf)
    for ip in (ip for ip, mac in HOSTS.items() if mac == AT_BOND):
        wo.run(leaf, f"ip neigh replace {ip} lladdr {AT_BOND} dev {SVI} nud stale")
    _, wrong = topotest.run_and_expect(
        functools.partial(check_told, tgen, {QUIET, ANSWERS, AT_BOND}),
        None,
        count=60,
        wait=1,
    )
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
