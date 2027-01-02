#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What a far leaf loses to a host of a segment that says nothing by itself.

hm answers when it is asked, and its answers go to r1. h3 sits behind r3 and reaches hm
by the host routes of r1 and r2 alone, their subnet is not announced. Nobody sends to hm
for longer than its row stays fresh and the hold time runs: then the first requests of h3
are answered, by whichever leaf they go. The same behind a port that went down and behind
a restart of r1, and what is lost while that happens is counted.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import config, edit_ok, vrf_xpath
from lib.topolog import logger
from leaf_lib import (
    FAMILIES,
    HM,
    SOURCES,
    Stream,
    VTEP,
    advertised,
    begin,
    fabric_is_whole,
    flows_answered,
    host_vteps,
    kill,
    poll,
    speaks_through,
    start,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

HOLD = 30
# The longest time for which the kernel calls a neighbor REACHABLE, and for its questions
AGE = 45
ANSWER = 8
SILENCE = AGE + HOLD + 2 * ANSWER
# Of ten requests a second, while a port goes down or the daemons are away
LOST = {"port": 10, "restart": 60}


@pytest.fixture(scope="module", name="tgen")
def fixture_tgen(request):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = start(request.module.__name__)
    for leaf in ("r1", "r2"):
        # the kernel's collection takes no row of a silent host
        topotest.neigh_gc_stale_time(tgen.gears[leaf])
        # and it calls a neighbor REACHABLE for no longer than AGE
        topotest.neigh_reachable_time(tgen.gears[leaf])
        settings(tgen.gears[leaf])
    yield tgen
    tgen.stop_topology()


def settings(leaf):
    "The hold time, and no route to the subnet of hm, whatever the leaf has now."
    config(leaf, "configure terminal\nevpn mh neigh-holdtime %d\n" % HOLD)
    for family in FAMILIES:
        path = "%s/frr-bgp:bgp/address-family/%s-unicast" % (vrf_xpath("red"), family)
        path += "/redistribute[protocol='connected']"
        entry = {"frr-bgp:redistribute": [{"protocol": "connected"}]}
        edit_ok(leaf, "merge", path, entry)
        edit_ok(leaf, "remove", path)


def first_requests(tgen, what, leaves=("r1", "r2")):
    """r3 has hm by the leaves. Every flow of h3 is answered, and a stream loses
    nothing."""
    h3, r3 = tgen.gears["h3"], tgen.gears["r3"]
    wanted = sorted(VTEP[leaf] for leaf in leaves)
    for family in FAMILIES:
        found = host_vteps(r3, HM[family])
        assert found == wanted, "%s, %s: r3 has hm by %s" % (what, family, found)
    for family in FAMILIES:
        found = advertised(r3, HM[family])
        answered = flows_answered(h3, HM[family], family)
        assert (
            answered == SOURCES[family]
        ), "%s, %s: %d of %d flows are answered, by %s" % (
            what,
            family,
            len(answered),
            len(SOURCES[family]),
            found,
        )
    streams = {family: Stream(h3, HM[family], 3) for family in FAMILIES}
    lost = {family: stream.lost() for family, stream in streams.items()}
    logger.info("RESULT %s: lost of sent %s", what, lost)
    assert not any(n for n, _ in lost.values()), "%s: %s" % (what, lost)


def streams_during(tgen, what, seconds, change):
    "h3 sends while change() is made and behind it."
    h3 = tgen.gears["h3"]
    streams = {family: Stream(h3, HM[family], seconds) for family in FAMILIES}
    change()
    lost = {family: stream.lost() for family, stream in streams.items()}
    logger.info("RESULT %s, while it happens: lost of sent %s", what, lost)
    assert max(n for n, _ in lost.values()) <= LOST[what], "%s: %s" % (what, lost)


def silent(tgen, seconds, what):
    topotest.sleep(seconds, "nobody sends to hm, %s" % what)


def begins(tgen):
    fabric_is_whole(tgen)
    speaks_through(tgen.gears["hm"], "r1", HM.values())


def test_hm_was_silent(tgen):
    begins(tgen)
    silent(tgen, 2 * SILENCE, "nothing happens")
    first_requests(tgen, "hm was silent")


def test_the_port_of_r1(tgen):
    r1 = tgen.gears["r1"]
    begins(tgen)
    silent(tgen, AGE, "its row grows old")
    try:
        streams_during(
            tgen, "port", 10, lambda: r1.cmd_raises("ip link set r1-hm down")
        )
        silent(tgen, SILENCE, "r2 alone has it")
        first_requests(tgen, "the port of r1 is down", ["r2"])
    finally:
        r1.cmd_raises("ip link set r1-hm up")


def test_r1_restarts(tgen):
    r1 = tgen.gears["r1"]
    begins(tgen)
    silent(tgen, AGE, "its row grows old")

    def change():
        for daemon in ("bgpd", "zebra"):
            kill(r1, daemon)
        topotest.sleep(5, "zebra and bgpd of r1 are away")
        for daemon in ("zebra", "bgpd"):
            begin(r1, daemon)
        settings(r1)

    streams_during(tgen, "restart", 40, change)
    for family in FAMILIES:
        poll(
            lambda: advertised(tgen.gears["r3"], HM[family]),
            sorted([VTEP["r1"], VTEP["r2"]]),
            "r3: who announces hm behind the restart",
            count=120,
        )
    silent(tgen, SILENCE, "r1 is back")
    first_requests(tgen, "r1 has restarted")


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
