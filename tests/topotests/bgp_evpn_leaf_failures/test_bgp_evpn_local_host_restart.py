#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A leaf's bgpd starts again with graceful restart, and a host begins to
speak at the leaf while the selection waits: the leaf announces the host
when the wait ends, also when another leaf announced it before.

The wait takes select-defer-time, since one neighbor of r1 is not there.

- moved: hv was behind r2 and moves to r1, where it goes on to speak to its
  gateway, or speaks once. What r2 withdraws of it leaves the kernel of r1 at
  once, the tenant's host route and the neighbor entry too: its requests in
  the wait are answered, and r1 learns its addresses from what it says once.
  r1 announces it when the wait ends.
- session_lost: bgpd of r2 is away for some seconds of the wait. That is no
  word about its hosts: r1 goes on to send to them by r2.
- moved_back: hv goes back to r2 in the same wait. r1 has announced it by then,
  and can go on with that until the wait ends. From then on r2 alone has it, and
  nothing of hv is lost.
- segment: a new address of hm, on the segment of r1 and r2. r2 has seen it
  first. r2 loses its link to hm afterwards.
"""

import os
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from leaf_lib import (
    DEFER,
    FAMILIES,
    GATEWAY,
    HM_NEW,
    HV,
    LENGTH,
    MAC,
    Stream,
    VTEP,
    advertised,
    announced,
    begin,
    fabric_is_whole,
    host_vteps,
    kill,
    neighbor_away,
    ping,
    poll,
    restart,
    restarting,
    sends_through,
    show,
    speaks_through,
    start,
    startup_ends,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

# the requests, ten a second, that a host may lose when it moves
MOVE = 30
# the seconds behind the end of the wait until a host is right everywhere
HEALS = 10


@pytest.fixture(scope="module")
def tgen(request):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = start(request.module.__name__)
    yield tgen
    tgen.stop_topology()


def local_at(leaf, mac, addresses):
    "Which of addresses zebra of leaf has as local and spoken for."
    rows = show(leaf, "evpn arp-cache vni 100")
    return [
        address
        for address in addresses
        if rows.get(address, {}).get("type") == "local"
        and rows[address].get("mac") == mac
    ]


def waiting(r1):
    "The tables of r1 whose end zebra or the neighbors have not heard of."
    return [
        (name, table["addressFamily"])
        for name, vrf in show(r1, "bgp vrfs")["vrfs"].items()
        for table in vrf["gracefulRestartTables"]
        if table.get("zebraWord", "none") != "none" or table["neighborWord"] != "none"
    ]


def no_wait_is_open(r1):
    """The wait of an earlier restart is over in every instance of r1, also of one
    that could still begin to wait: 120 s behind the start of its bgpd."""
    poll(
        lambda: waiting(r1),
        [],
        "r1: the tables that wait for the end of a restart",
        count=DEFER + 120,
    )


def said_all(router, address):
    "Whether the End-of-RIB of the neighbor's EVPN routes came."
    entry = show(router, "bgp neighbors %s" % address).get(address, {})
    received = entry.get("gracefulRestartInfo", {}).get("endOfRibRecv", {})
    return received.get("l2VpnEvpn", False)


def bgpd_waits(tgen, waits):
    """bgpd of r1 starts again and waits for a neighbor that is not there, or not.
    The other leaves have said all they have."""
    r1 = tgen.gears["r1"]
    if not waits:
        return
    neighbor_away(r1, "default", True)
    restart(r1, "bgpd")
    for address in ("10.0.0.2", "10.0.0.3"):
        poll(
            lambda: restarting(r1, "default", address),
            False,
            "r1: whether %s says that it restarts" % address,
        )
        poll(
            lambda: said_all(r1, address),
            True,
            "r1: whether the End-of-RIB of %s came" % address,
        )
    assert ("default", "l2VpnEvpn") in waiting(r1), "r1: the tables that wait"


def all_answer(tgen, addresses, leaves, limit):
    """r3 sends to addresses by leaves, within limit seconds, and h3 gets an
    answer to each request."""
    r3, h3 = tgen.gears["r3"], tgen.gears["h3"]
    wanted = {address: leaves for address in addresses}
    topotest.run_and_expect(
        lambda: {address: host_vteps(r3, address) for address in addresses},
        wanted,
        count=limit,
        wait=1,
    )
    streams = {address: Stream(h3, address, 10) for address in addresses}
    found = {
        address: {
            "announced by r1": VTEP["r1"] in advertised(r3, address),
            "sent to": host_vteps(r3, address),
            "lost": stream.lost()[0],
        }
        for address, stream in streams.items()
    }
    assert found == {
        address: {"announced by r1": True, "sent to": leaves, "lost": 0}
        for address in addresses
    }, ("r3: the hosts behind %s, and what h3 loses of 100 requests" % leaves)


@pytest.mark.parametrize("waits", [False, True], ids=["running", "restarted"])
def test_segment(tgen, waits):
    gears = tgen.gears
    hm = gears["hm"]
    no_wait_is_open(gears["r1"])
    fabric_is_whole(tgen)
    addresses = [HM_NEW[family] for family in FAMILIES]
    bgpd_waits(tgen, waits)
    try:
        for family in FAMILIES:
            hm.cmd_raises(
                "ip addr add %s/%d dev bond0 %s"
                % (HM_NEW[family], LENGTH[family], "nodad" * (family == "ipv6"))
            )
        speaks_through(hm, "r2", addresses)
        for address in addresses:
            poll(
                lambda: VTEP["r2"] in advertised(gears["r1"], address),
                True,
                "r1: whether r2 announces %s" % address,
            )
        speaks_through(hm, "r1", addresses)
        poll(
            lambda: local_at(gears["r1"], MAC["hm"], addresses),
            addresses,
            "r1: the addresses of hm that are local",
        )
        both = sorted([VTEP["r1"], VTEP["r2"]])
        r3 = gears["r3"]
        topotest.run_and_expect(
            lambda: [advertised(r3, address) for address in addresses],
            [both, both],
            count=DEFER + 20,
            wait=1,
        )
        gears["r2"].cmd_raises("ip link set r2-hm down")
        all_answer(tgen, addresses, [VTEP["r1"]], 30)
    finally:
        gears["r2"].cmd_raises("ip link set r2-hm up")
        for family in FAMILIES:
            hm.run("ip addr del %s/%d dev bond0" % (HM_NEW[family], LENGTH[family]))


@pytest.mark.parametrize("speaks", ["on", "once"])
@pytest.mark.parametrize("waits", [False, True], ids=["running", "restarted"])
def test_moved(tgen, waits, speaks):
    gears = tgen.gears
    r1, hv = gears["r1"], gears["hv"]
    no_wait_is_open(r1)
    fabric_is_whole(tgen, segment=False)
    addresses = [HV[family] for family in FAMILIES]
    bgpd_waits(tgen, waits)
    for address in addresses:
        poll(
            lambda: advertised(r1, address),
            [VTEP["r2"]],
            "r1: the leaves that announce %s" % address,
        )
    sends_through(hv, "r1")
    seconds = (DEFER if waits else 0) + 10 if speaks == "on" else 1
    streams = {family: Stream(hv, GATEWAY[family], seconds) for family in FAMILIES}
    lost = {family: stream.lost() for family, stream in streams.items()}
    if speaks == "on":
        late = {family: number for family, (number, _) in lost.items() if number > MOVE}
        assert not late, "hv: what it loses of %d requests to its gateway" % (
            seconds * 10
        )
    poll(
        lambda: announced(gears["r3"], "macip", "[48]:[%s]" % MAC["hv"]),
        [VTEP["r1"]],
        "r3: the leaves that announce the MAC address of hv",
        count=DEFER + 20,
    )
    all_answer(tgen, addresses, [VTEP["r1"]], 60)


def test_session_lost(tgen):
    gears = tgen.gears
    r1, r2 = gears["r1"], gears["r2"]
    no_wait_is_open(r1)
    fabric_is_whole(tgen, segment=False)
    addresses = [HV[family] for family in FAMILIES]

    def announced_by():
        return [advertised(r1, address) for address in addresses]

    def sent_to():
        "Where r1 sends what goes to hv, by the kernel and by zebra's neighbors."
        rows = show(r1, "evpn arp-cache vni 100")
        return [
            (host_vteps(r1, address), rows.get(address, {}).get("remoteVtep"))
            for address in addresses
        ]

    # hv is behind r1 or r2, by the case before
    sends_through(gears["hv"], "r2")
    speaks_through(gears["hv"], "r2", addresses)
    poll(announced_by, [[VTEP["r2"]]] * 2, "r1: the leaves that announce hv")
    by_r2 = [([VTEP["r2"]], VTEP["r2"])] * 2
    poll(sent_to, by_r2, "r1: where it sends what goes to hv")
    bgpd_waits(tgen, True)
    poll(announced_by, [[VTEP["r2"]]] * 2, "r1: the leaves that announce hv")
    try:
        kill(r2, "bgpd")
        poll(announced_by, [[], []], "r1: the leaves that announce hv")
        assert sent_to() == by_r2, "r1: where it sends what goes to hv, r2 is away"
    finally:
        begin(r2, "bgpd")
    poll(announced_by, [[VTEP["r2"]]] * 2, "r1: the leaves that announce hv")
    assert sent_to() == by_r2, "r1: where it sends what goes to hv, r2 is back"
    assert ("default", "l2VpnEvpn") in waiting(r1), "r1: the tables that wait"


def goes_to(tgen, leaf, left):
    """hv sends to its gateway through leaf and says no more. r1 has heard that
    leaf has it, and nothing of the leaf left any more if it is not r1."""
    r1, hv = tgen.gears["r1"], tgen.gears["hv"]
    sends_through(hv, leaf)
    for family in FAMILIES:
        ping(hv, GATEWAY[family], HV[family])
    text = "[48]:[%s]" % MAC["hv"]

    def heard():
        leaves = announced(r1, "macip", text)
        return VTEP[leaf] in leaves and (left == "r1" or VTEP[left] not in leaves)

    poll(heard, True, "r1: whether hv is known at %s, and no more at %s" % (leaf, left))


def in_the_wait_of_r1(tgen):
    """hv is behind r2, then bgpd of r1 starts again and waits. r2 does not say
    any more that it restarts, as it does behind a case that ended its bgpd."""
    no_wait_is_open(tgen.gears["r1"])
    startup_ends(tgen.gears["r2"])
    fabric_is_whole(tgen, segment=False)
    bgpd_waits(tgen, True)


def test_moved_back(tgen):
    """hv comes back to r2 in the wait. r1 can hold on to hv until the wait ends,
    so hv may lose what it asks its gateway. The end of the wait repairs it: r2
    alone has hv, and every request is answered."""
    r1, r2, r3 = (tgen.gears[name] for name in ("r1", "r2", "r3"))
    hv = tgen.gears["hv"]
    addresses = [HV[family] for family in FAMILIES]
    routes = [MAC["hv"]] + addresses

    def leaves():
        "Which leaves announce the routes of hv, by r3."
        return {text: announced(r3, "macip", "[%s]" % text) for text in routes}

    def whose():
        "Who has hv, by zebra of r1 and of r2, by the kernels and by r3."
        rows = show(r1, "evpn arp-cache vni 100")
        return {
            "announced by": leaves(),
            "local at r2": local_at(r2, MAC["hv"], addresses),
            "at r1 behind": [rows.get(a, {}).get("remoteVtep") for a in addresses],
            "r1 sends to": [host_vteps(r1, a) for a in addresses],
            "r3 sends to": [host_vteps(r3, a) for a in addresses],
        }

    in_the_wait_of_r1(tgen)
    speaks_through(hv, "r1", addresses)
    poll(
        lambda: [text for text, by in leaves().items() if VTEP["r1"] not in by],
        [],
        "r3: the routes of hv that r1 does not announce",
        count=20,
    )
    goes_to(tgen, "r2", "r1")
    assert ("default", "l2VpnEvpn") in waiting(r1), "r1: the tables that wait"

    poll(
        lambda: waiting(r1),
        [],
        "r1: the tables that wait",
        count=DEFER + 20,
    )
    streams = {family: Stream(hv, GATEWAY[family], HEALS + 10) for family in FAMILIES}
    only_r2 = [VTEP["r2"]]
    ended = time.monotonic()
    poll(
        whose,
        {
            "announced by": {text: only_r2 for text in routes},
            "local at r2": addresses,
            "at r1 behind": only_r2 * 2,
            "r1 sends to": [only_r2] * 2,
            "r3 sends to": [only_r2] * 2,
        },
        "who has hv behind the wait",
        count=20,
    )
    took = time.monotonic() - ended
    assert took < HEALS, "the seconds behind the wait until r2 alone has hv"
    lost = {family: stream.lost(behind=HEALS)[0] for family, stream in streams.items()}
    assert lost == {family: 0 for family in FAMILIES}, (
        "hv: what it loses of the requests to its gateway, from %d s behind the wait on"
        % HEALS
    )
