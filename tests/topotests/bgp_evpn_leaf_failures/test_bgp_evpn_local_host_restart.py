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
  gateway, or speaks once. What r2 withdraws of it stays in the kernel of r1
  until the wait ends, the tenant's host route among it: its requests in the
  wait are not judged. So does its neighbor entry, and the kernel of r1 learns
  no address of hv from what hv says in the wait: r1 announces the MAC address
  when the wait ends. A host that is silent by then has no route for its
  addresses until it speaks or r1 asks for it, so they are not judged.
- segment: a new address of hm, on the segment of r1 and r2. r2 has seen it
  first. r2 loses its link to hm afterwards.
"""

import os
import sys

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
    fabric_is_whole,
    host_vteps,
    neighbor_away,
    poll,
    restart,
    restarting,
    sends_through,
    show,
    speaks_through,
    start,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

# the requests, ten a second, that a host may lose when it moves
MOVE = 30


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


def bgpd_waits(tgen, waits):
    "bgpd of r1 starts again and waits for a neighbor that is not there, or not."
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
    }, "r3: the hosts of r1, and what h3 loses of 100 requests"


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
    if speaks == "on" and not waits:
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
    if waits and speaks == "once":
        return
    all_answer(tgen, addresses, [VTEP["r1"]], 60)
