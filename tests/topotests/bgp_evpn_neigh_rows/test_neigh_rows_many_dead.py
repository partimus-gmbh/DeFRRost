#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
10,000 silent hosts of an Ethernet segment with two leaves: one of them dies, a leaf starts
again, all of them die.

hm of bgp_evpn_l3vni_way_out, which is at leaf2 and leaf3, has 5,000 MACs more, each with an
IPv4 and an IPv6 address. leaf2 hears them. leaf1 sees who is announced, by its rows.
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
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.evpn import evpn_zebra_es
from lib.topolog import logger
from neigh_rows_common import kind, rows
from test_neigh_rows_many_hosts import ADDRESSES, MACS, SVI, batch, host

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

ESI = "03:44:38:39:ff:ff:01:00:00:01"
# zebra asks 500 hosts a second
ROUND = len(ADDRESSES) // 500
# REACHABLE, 5 s and three questions, unanswered-hold, three questions, and a look takes some
ONE = 45 + 8 + 10 + 3 + 10
DEAD = 7


@pytest.fixture(scope="module", name="tgen")
def fixture_tgen(request):
    # from gc_thresh2 on the kernel deletes rows that were not written for 5 s
    for family in ("ipv4", "ipv6"):
        for number, count in ((2, 4 * MACS), (3, 8 * MACS)):
            name = "net.%s.neigh.default.gc_thresh%d" % (family, number)
            topotest.sysctl_atleast(None, name, count, raises=True)
    tgen = wo.start(request.module.__name__)
    for name in ("leaf1", "leaf2", "leaf3"):
        topotest.neigh_gc_stale_time(tgen.gears[name], devs=[SVI])
        topotest.neigh_reachable_time(tgen.gears[name], devs=[SVI])
    tgen.hosts_answer = None
    yield tgen
    if tgen.hosts_answer:
        tgen.hosts_answer.kill()
    tgen.stop_topology()


def missing(tgen):
    "the hosts that leaf1 has no row for"
    found = rows(tgen.gears["leaf1"], SVI)
    return {ip for ip in ADDRESSES if kind(found.get(ip)) != "remote"}


def answer(tgen, *dead):
    "From now on the hosts answer, but for those with a number of dead. None: nobody does."
    before = tgen.hosts_answer
    tgen.hosts_answer = None
    if dead != (None,):
        script = os.path.join(CWD, "answers.py")
        args = [sys.executable, script, "bond0", "3600"]
        args += [host(number)[0] for number in dead]
        tgen.hosts_answer = tgen.gears["hm"].popen(args, stdout=subprocess.PIPE)
        topotest.sleep(1, "the hosts answer")
    if before:
        before.terminate()
        before.communicate(timeout=30)


def peers(leaf):
    shown = evpn_zebra_es(leaf, ESI)
    return [v.get("vtep") for v in shown.get("vteps", [])]


def soon(func, wanted, what, count=60):
    _, got = topotest.run_and_expect(func, wanted, count=count, wait=1)
    assert got == wanted, "%s: %s" % (what, got)


def segment_is_whole(tgen):
    for name, other in (("leaf2", "leaf3"), ("leaf3", "leaf2")):
        soon(
            lambda: peers(tgen.gears[name]),
            [wo.VTEPS[other]],
            "%s: the other leaves of the segment" % name,
            count=120,
        )


def lost_until(tgen, seconds, wanted):
    """Look at leaf1 until wanted are missing, for seconds at most. Returns the looks at
    which their number was another one: when, and how many."""
    begin = time.monotonic()
    looks = []
    while time.monotonic() - begin < seconds:
        left = missing(tgen)
        if not looks or looks[-1][1] != len(left):
            looks.append((round(time.monotonic() - begin, 1), len(left)))
        if left == wanted:
            return looks
        topotest.sleep(1, "leaf1 has %d hosts less" % len(left))
    assert False, "%d hosts are missing, not %d: %s" % (len(left), len(wanted), looks)


def test_the_hosts_are_announced(tgen):
    leaf = tgen.gears["leaf2"]
    segment_is_whole(tgen)
    answer(tgen)
    macs = [host(n)[0] for n in range(MACS)]
    batch(
        leaf,
        "bridge",
        ["fdb replace %s dev hostbond1 master static vlan 1" % mac for mac in macs],
    )

    def known():
        shown = leaf.vtysh_cmd("show evpn mac vni 100 json", isjson=True)
        return shown.get("numMacs", 0) >= MACS

    # a host that speaks in front of its MAC is asked for that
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
    soon(lambda: len(missing(tgen)), 0, "the hosts that leaf1 lacks")


def test_one_of_them_dies(tgen):
    "The others are asked at the same time, and none of them is lost."
    answer(tgen, DEAD)
    looks = lost_until(tgen, ONE + ROUND, set(host(DEAD)[1:]))
    logger.info("RESULT one of 10,000 dies: %s", looks)
    for _ in range(20):
        assert missing(tgen) == set(host(DEAD)[1:])
        topotest.sleep(1)


def test_a_leaf_starts_again(tgen):
    """leaf2 hears the hosts and is away for some seconds. They stay announced, also when
    its Ethernet Segment route is back and its 10,000 routes come behind that."""
    answer(tgen)
    dead = set(host(DEAD)[1:])
    leaf3 = tgen.gears["leaf3"]

    def routes():
        text = "show bgp l2vpn evpn summary json"
        shown = leaf3.vtysh_cmd(text, isjson=True).get("peers", {})
        return shown.get(wo.VTEPS["leaf2"], {}).get("pfxRcd", 0)

    kill_router_daemons(tgen, "leaf2", ["zebra", "bgpd"], save_config=False)
    soon(lambda: peers(leaf3), [], "leaf3 knows that leaf2 is away")
    start_router_daemons(tgen, "leaf2", ["zebra", "bgpd"])
    begin = time.monotonic()
    came, log = None, []
    while time.monotonic() - begin < 2 * (ONE + ROUND):
        now = time.monotonic() - begin
        if came is None and peers(leaf3):
            came = now
        count = routes()
        if not log or log[-1][1] != count:
            log.append((round(now, 1), count))
        left = missing(tgen)
        assert left <= dead, "%d hosts are lost %d s behind the start" % (
            len(left - dead),
            now,
        )
        topotest.sleep(0.5)
    logger.info(
        "RESULT leaf2 starts again: its segment's route after %.1f s, its routes at leaf3: %s",
        came or -1,
        log,
    )
    assert came is not None and log[-1][1] >= len(ADDRESSES) - len(dead)


def test_all_of_them_die(tgen):
    answer(tgen, None)
    looks = lost_until(tgen, ONE + 3 * ROUND, ADDRESSES)
    logger.info("RESULT 10,000 die: %s", looks)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
