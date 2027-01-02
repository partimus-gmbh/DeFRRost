#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
10,000 silent hosts at the port of an Ethernet segment. Each is asked before its route
goes, so the other leaf has all of them all the time, and no more than so many are asked
in one second.

leaf1 of bgp_evpn_l3vni_way_out has 5,000 MACs at the segment, each with an IPv4 and an
IPv6 address. Each has answered once (REACHABLE) and says nothing from then on, so they
grow old together. All of them answer when they are asked.
"""

import json
import os
import subprocess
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
from lib.topolog import logger
from neigh_rows_common import kind, rows
from test_neigh_rows_many_hosts import ADDRESSES, BRIDGE, MACS, SVI, batch, host

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

# zebra's pace, with what is on its way at the edge of a second
MOST = 550
# The rows grow old twice in it: the kernel calls them REACHABLE for 45 s at most, and
# asking all of them takes 20 s
WATCH = 140


@pytest.fixture(scope="module", name="tgen")
def fixture_tgen(request):
    # from gc_thresh2 on the kernel deletes rows that were not written for 5 s
    for family in ("ipv4", "ipv6"):
        for number, count in ((2, 4 * MACS), (3, 8 * MACS)):
            name = "net.%s.neigh.default.gc_thresh%d" % (family, number)
            topotest.sysctl_atleast(None, name, count, raises=True)
    tgen = wo.start(request.module.__name__)
    for name in ("leaf1", "leaf2"):
        topotest.neigh_gc_stale_time(tgen.gears[name], devs=[SVI])
        topotest.neigh_reachable_time(tgen.gears[name], devs=[SVI])
    wo.run(
        tgen.gears["leaf1"],
        "ip link add member type veth peer name hosts",
        "ip link add hostbond1 type bond mode active-backup miimon 100",
        "ip link set member master hostbond1",
        "ip link set member up",
        "ip link set hosts up",
        f"ip link set hostbond1 master {BRIDGE} up",
    )
    yield tgen
    tgen.stop_topology()


def missing(tgen):
    "how many of the hosts leaf2 has no row for"
    found = rows(tgen.gears["leaf2"], SVI)
    return sum(kind(found.get(ip)) != "remote" for ip in ADDRESSES)


def vteps(leaf):
    shown = leaf.vtysh_cmd("show evpn vni 100 json", isjson=True)
    return shown.get("numRemoteVteps", 0)


def known(leaf):
    "whether zebra has the MACs of all hosts"
    shown = leaf.vtysh_cmd("show evpn mac vni 100 json", isjson=True)
    return shown.get("numMacs", 0) >= MACS


def test_many_silent_hosts(tgen):
    leaf = tgen.gears["leaf1"]
    # zebra holds the port of a new segment down until the first routes are in
    _, there = topotest.run_and_expect(lambda: vteps(leaf), 2, count=60, wait=1)
    assert there == 2, "leaf1 has %s of the other leaves" % there
    segment_ok(leaf, "hostbond1", type3("44:38:39:ff:ee:01", 1))
    args = [sys.executable, os.path.join(CWD, "answers.py"), "hosts", str(WATCH + 90)]
    hosts = leaf.popen(args, stdout=subprocess.PIPE, text=True)
    macs = [host(n)[0] for n in range(MACS)]
    batch(
        leaf,
        "bridge",
        ["fdb replace %s dev hostbond1 master static vlan 1" % mac for mac in macs],
    )
    # a host that speaks in front of its MAC is asked for that
    _, there = topotest.run_and_expect(lambda: known(leaf), True, count=30, wait=1)
    assert there, "leaf1's zebra lacks MACs of the hosts"
    batch(
        leaf,
        "ip",
        [
            "neigh replace %s lladdr %s dev %s nud reachable" % (ip, host(n)[0], SVI)
            for n in range(MACS)
            for ip in host(n)[1:]
        ],
    )
    _, left = topotest.run_and_expect(lambda: missing(tgen), 0, count=30, wait=1)
    lost = [missing(tgen) for _ in range(WATCH // 2) if not topotest.sleep(2)]
    states = "ip neigh show dev %s | grep -oE '[A-Z]+( proto zebra)?$' | sort | uniq -c"
    states = leaf.cmd(states % SVI)
    hosts.terminate()
    out, _ = hosts.communicate(timeout=30)
    result = json.loads(out)
    asked = result["asked"]
    logger.info("RESULT questions in each second: %s, missing: %s", result, lost)
    logger.info("RESULT rows of leaf1 at the end: %s", states.split())
    assert left == 0, "leaf2 lacks %d hosts at the start" % left
    assert not any(lost), "leaf2 lacked so many hosts: %s" % lost
    assert max(asked) <= MOST, "so many questions in each second: %s" % asked
    assert sum(asked) >= 2 * len(ADDRESSES), "%d questions" % sum(asked)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
