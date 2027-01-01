#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2027 Robin Christ for partimus GmbH
#

"""
zebra starts on a kernel that has the rows of quiet hosts at an Ethernet segment. The
hosts have said nothing for a while (STALE), so nobody knows whether they are there. Each
is asked once: one that answers is announced within seconds, one that does not is not
announced and not asked again.

leaf2 of bgp_evpn_l3vni_way_out has 100 MACs at the segment, each with an IPv4 and an IPv6
address, and five of the hosts are dead. The segment has leaf3 as its other leaf, or nobody.
"""

import json
import os
import subprocess
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(os.path.join(CWD, "../bgp_evpn_l3vni_way_out"))
sys.path.append(CWD)

# pylint: disable=C0413
import way_out as wo
from lib import topotest
from lib.common_config import kill_router_daemons
from lib.evpn import evpn_zebra_es
from lib.topolog import logger
from neigh_rows_common import kind, rows
from test_neigh_rows_many_hosts import SVI, batch, host

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

ESI = "03:44:38:39:ff:ff:01:00:00:01"
MACS = 100
DEAD = 5
LIVING = {ip for n in range(DEAD, MACS) for ip in host(n)[1:]}
GONE = {ip for n in range(DEAD) for ip in host(n)[1:]}
# the daemons, their sessions and the questions. The start of zebra is over behind 120 s
SOON = 30
# the kernel sends so many frames for one question to a host that it knows (ucast_solicit)
FRAMES = 3


@pytest.fixture(scope="module", name="tgen", params=["two leaves", "one leaf"])
def fixture_tgen(request):
    devices = wo.devices
    alone = request.param == "one leaf"
    wo.devices = lambda leaf: devices(leaf, segment=not alone or leaf.name == "leaf2")
    try:
        tgen = wo.start(request.module.__name__ + ("_alone" if alone else ""))
    finally:
        wo.devices = devices
    tgen.alone = alone
    for name in wo.VTEPS:
        topotest.neigh_gc_stale_time(tgen.gears[name], devs=[SVI])
        topotest.neigh_reachable_time(tgen.gears[name], devs=[SVI])
    yield tgen
    tgen.stop_topology()


def soon(func, wanted, what, count=90):
    _, got = topotest.run_and_expect(func, wanted, count=count, wait=1)
    assert got == wanted, "%s: %s" % (what, got)


def lacks(tgen, addresses):
    "how many of addresses leaf1 has no route for"
    found = rows(tgen.gears["leaf1"], SVI)
    return sum(kind(found.get(ip)) != "remote" for ip in addresses)


def peers(leaf):
    shown = evpn_zebra_es(leaf, ESI) or {}
    return [v.get("vtep") for v in shown.get("vteps", [])]


def not_stale(leaf):
    found = rows(leaf, SVI)
    return sum(
        found.get(ip, {"state": "gone"})["state"] != "STALE" for ip in LIVING | GONE
    )


def all_announced(tgen):
    "Each host has answered once, the dead ones too, and leaf1 has them all"
    leaf = tgen.gears["leaf2"]
    if not tgen.alone:
        soon(lambda: peers(leaf), [wo.VTEPS["leaf3"]], "leaf2 sees leaf3")
        soon(
            lambda: peers(tgen.gears["leaf3"]), [wo.VTEPS["leaf2"]], "leaf3 sees leaf2"
        )
    macs = [host(n)[0] for n in range(MACS)]
    batch(
        leaf,
        "bridge",
        ["fdb replace %s dev hostbond1 master static vlan 1" % mac for mac in macs],
    )

    def known():
        shown = leaf.vtysh_cmd("show evpn mac vni 100 json", isjson=True)
        return shown.get("numMacs", 0) >= MACS

    soon(known, True, "leaf2's zebra has the MACs")
    batch(
        leaf,
        "ip",
        [
            "neigh replace %s lladdr %s dev %s nud reachable" % (ip, host(n)[0], SVI)
            for n in range(MACS)
            for ip in host(n)[1:]
        ],
    )
    soon(lambda: lacks(tgen, LIVING | GONE), 0, "the hosts that leaf1 lacks")


def start(tgen, name, options):
    "zebra with options, and bgpd"
    net = tgen.gears[name].net
    before = net.daemons_options.get("zebra", "")
    net.daemons_options["zebra"] = (before + " " + options).strip()
    try:
        error = net.startRouterDaemons(["zebra", "bgpd"])
    finally:
        net.daemons_options["zebra"] = before
    assert not error, "%s does not start: %s" % (name, error)


def has_carrier(leaf):
    return leaf.cmd_raises("cat /sys/class/net/%s/carrier" % SVI).strip() == "1"


def links(tgen, leaves, state):
    "The ports of the bridge: without one the SVI has no carrier"
    for name in leaves:
        for port in ("hostbond1", "vxlan100"):
            tgen.gears[name].cmd_raises("ip link set %s %s" % (port, state))
        soon(
            lambda: has_carrier(tgen.gears[name]),
            state == "up",
            "%s: the carrier of the SVI" % name,
        )


def quiet_hosts_come_back(tgen, leaves, options="", dark=False):
    """The daemons of leaves end, the rows there grow old, and the daemons start again.
    dark: the SVIs have no carrier then, and get it when zebra has read the rows"""
    for name in leaves:
        kill_router_daemons(tgen, name, ["zebra", "bgpd"], save_config=False)
    for name in leaves:
        soon(lambda: not_stale(tgen.gears[name]), 0, name + ": rows that are not stale")
    soon(lambda: lacks(tgen, LIVING), len(LIVING), "nobody announces the hosts")
    args = [sys.executable, os.path.join(CWD, "answers.py"), "bond0", "600"]
    args += [host(n)[0] for n in range(DEAD)]
    hosts = tgen.gears["hm"].popen(args, stdout=subprocess.PIPE, text=True)
    try:
        topotest.sleep(1, "the hosts answer")
        if dark:
            links(tgen, leaves, "down")
            # the kernel keeps the rows with the mark without a carrier
            for name in leaves:
                assert not not_stale(tgen.gears[name]), name + " has lost rows"
        for name in leaves:
            start(tgen, name, options)
        if dark:
            topotest.sleep(10, "zebra runs without the carrier")
            assert lacks(tgen, LIVING) == len(LIVING)
            links(tgen, leaves, "up")
        begin = time.monotonic()
        _, left = topotest.run_and_expect(
            lambda: lacks(tgen, LIVING), 0, count=SOON, wait=1
        )
        took = time.monotonic() - begin
        said = len(GONE)
        for _ in range(20):
            said = min(said, lacks(tgen, GONE))
            topotest.sleep(1)
    finally:
        hosts.terminate()
        out, _ = hosts.communicate(timeout=30)
    unanswered = json.loads(out)["unanswered"]
    logger.info(
        "RESULT %s %s: %d of %d are missing behind %.1f s, questions to the dead: %s",
        leaves,
        options,
        left,
        len(LIVING),
        took,
        unanswered,
    )
    assert left == 0, "%d of %d hosts are not announced behind %d s" % (
        left,
        len(LIVING),
        took,
    )
    assert said == len(GONE), "a host is announced that does not answer"
    assert set(unanswered) == GONE, "not all dead hosts were asked: %s" % unanswered
    most = FRAMES * len(leaves)
    assert max(unanswered.values()) <= most, "asked again and again: %s" % unanswered


@pytest.mark.parametrize("options", ["", "-K 300"], ids=["plain", "graceful"])
def test_leaf_starts_alone(tgen, options):
    "The other leaf is down, or the segment has none"
    all_announced(tgen)
    if not tgen.alone:
        kill_router_daemons(tgen, "leaf3", ["zebra", "bgpd"], save_config=False)
        soon(lambda: peers(tgen.gears["leaf2"]), [], "leaf2 knows that leaf3 is away")
    try:
        quiet_hosts_come_back(tgen, ["leaf2"], options)
    finally:
        if not tgen.alone:
            start(tgen, "leaf3", "")


@pytest.mark.parametrize("options", ["", "-K 300"], ids=["plain", "graceful"])
def test_both_leaves_start(tgen, options):
    "Their rows have the mark of a synchronized neighbor"
    if tgen.alone:
        pytest.skip("the segment has one leaf")
    all_announced(tgen)
    quiet_hosts_come_back(tgen, ["leaf2", "leaf3"], options)


def test_both_leaves_start_without_a_carrier(tgen):
    "Nobody can be asked when zebra reads the rows, and the kernel tells nothing more of them"
    if tgen.alone:
        pytest.skip("the segment has one leaf")
    all_announced(tgen)
    quiet_hosts_come_back(tgen, ["leaf2", "leaf3"], dark=True)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
