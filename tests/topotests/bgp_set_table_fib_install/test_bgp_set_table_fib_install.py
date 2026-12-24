#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
advertise-after-fib-install, and a route whose import route map moves it to
another table of zebra: r1 advertises the route of the new table after zebra
installed it there. What zebra had, or says late, of the table before counts
for nothing.

    s1 (speaker) --- r1 (default) --- r2
    s2 (speaker) --- r1 (red)     --- r2

The community of a route says its table: 1001, 1002, or that of the VRF. r1
passes it on, so it says too which route r2 has.
"""

import os
import signal
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import bgp_feed, topotest
from lib.mgmt_edit import config_loads_ok, edits_ok, vrf_xpath
from lib.topogen import Topogen

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.mgmtd,
]

ZEBRA_PID = "/var/run/frr/zebra.pid"
FIRST, SECOND, OWN = 1001, 1002, 1
MOVES = [(FIRST, SECOND), (OWN, FIRST), (FIRST, OWN)]
FAMILIES = ["ipv4", "ipv6"]
# VRF of r1: the speaker, its number in the addresses, the address r2 knows r1 by
VRFS = {"default": ("s1", 1, "10.0.3.1"), "red": ("s2", 2, "10.0.4.1")}


def build_topo(tgen):
    "A speaker, r1 and r2 in a row, twice."
    r1, r2 = tgen.add_router("r1"), tgen.add_router("r2")
    for speaker, number, _ in VRFS.values():
        gateway = "via 10.0.%d.1" % number
        switch = tgen.add_switch("sw%d" % number)
        switch.add_link(r1)
        switch.add_link(tgen.add_host(speaker, address_of(number) + "/24", gateway))
    for number in (3, 4):
        switch = tgen.add_switch("sw%d" % number)
        switch.add_link(r1)
        switch.add_link(r2)


def address_of(number):
    "The address of the speaker on link number."
    return "10.0.%d.2" % number


@pytest.fixture(scope="module", name="tgen")
def fixture_tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link add red type vrf table 10 && ip link set red up")
    for interface in ("r1-eth1", "r1-eth3"):
        r1.cmd_raises("ip link set %s master red" % interface)
    for router in tgen.routers().values():
        router.load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def start_feeds(tgen, feeds):
    "Start the speakers, until all sessions are up."
    for vrf, (speaker, number, _) in VRFS.items():
        feeds[vrf] = bgp_feed.Feed(
            tgen.gears[speaker], address_of(number), "10.0.%d.1" % number, 65002
        )
    expect(check_sessions, tgen.gears["r1"])


@pytest.fixture(scope="module", name="feeds")
def fixture_feeds(tgen):
    "The speakers, all sessions up."
    for router in tgen.routers().values():
        config_loads_ok(router)
    feeds = {}
    start_feeds(tgen, feeds)
    yield feeds
    for feed in feeds.values():
        feed.stop()


def expect(check, *args, count=60):
    "Run check(*args) until it answers None."
    _, result = topotest.run_and_expect(lambda: check(*args), None, count=count, wait=1)
    assert result is None, result


def check_sessions(router):
    "The sessions with the speakers and with r2 are up."
    for vrf, (_, number, _) in VRFS.items():
        out = router.vtysh_cmd(
            "show bgp vrf %s ipv4 unicast summary json" % vrf, isjson=True
        )
        up = {"state": "Established"}
        peers = {address_of(number): up, address_of(number + 2): up}
        result = topotest.json_cmp(out, {"peers": peers})
        if result is not None:
            return "%s: %s" % (vrf, result)
    return None


def announce(vrf, prefixes, table, med=0):
    "The UPDATE of the speaker of vrf with a route for the table."
    first = prefixes if isinstance(prefixes, str) else prefixes[0]
    number = VRFS[vrf][1]
    next_hop = "2001:db8:%d::2" % number if ":" in first else address_of(number)
    return bgp_feed.announce(
        prefixes, next_hop, as_path=[65002], communities=[(65002, table)], med=med
    )


def show(router, daemon, command):
    "The answer of one daemon: the other one can be held."
    return router.vtysh_cmd(command, isjson=True, daemon=daemon)


def state(router, vrf, prefix):
    "The table of bgpd's path for prefix, and whether it is installed or waits."
    family = "ipv6" if ":" in prefix else "ipv4"
    out = show(
        router, "bgpd", "show bgp vrf %s %s unicast %s json" % (vrf, family, prefix)
    )
    for path in out.get("paths", []):
        table = int(path["community"]["string"].split(":")[1])
        mark = [name for name in ("fibInstalled", "fibPending") if path.get(name)]
        return table, mark
    return None


def check_state(router, vrf, prefix, *want):
    "The state of prefix is want."
    got = state(router, vrf, prefix)
    return None if got == want else "%s in %s: %s, not %s" % (prefix, vrf, got, want)


def received(r2, vrf, prefix):
    "The table of the route that r2 has from r1's VRF."
    family = "ipv6" if ":" in prefix else "ipv4"
    out = show(r2, "bgpd", "show bgp %s unicast %s json" % (family, prefix))
    for path in out.get("paths", []):
        if path["peer"]["peerId"] == VRFS[vrf][2]:
            return int(path["community"]["string"].split(":")[1])
    return None


def check_received(r2, vrf, prefix, want):
    "r2 has the route of the table want, None for no route."
    got = received(r2, vrf, prefix)
    return (
        None if got == want else "%s of %s at r2: %s, not %s" % (prefix, vrf, got, want)
    )


def check_in_zebra(router, vrf, table, prefix):
    "zebra has installed the route for prefix in the table."
    family = "ipv6" if ":" in prefix else "ip"
    out = show(
        router,
        "zebra",
        "show %s route vrf %s table %d %s json" % (family, vrf, table, prefix),
    )
    routes = out.get(prefix, [])
    return None if any(r.get("installed") for r in routes) else "%s: %s" % (prefix, out)


def prefix_of(family, vrf, number):
    "A prefix for a test."
    if family == "ipv6":
        return "2001:db8:%d:%d::/64" % (VRFS[vrf][1] + 0x100, number)
    return "10.%d.%d.0/24" % (VRFS[vrf][1] + 100, number)


def hold(router, pidfile, held=True):
    "Stop a daemon of router, or let it go on."
    sig = signal.SIGSTOP if held else signal.SIGCONT
    assert router.signal_locked_pidfile(pidfile, sig), "%s: not running" % pidfile


@pytest.mark.parametrize("vrf", list(VRFS))
@pytest.mark.parametrize("family", FAMILIES)
@pytest.mark.parametrize("before,after", MOVES)
def test_installed_route_moves(tgen, feeds, vrf, family, before, after):
    """zebra has the route in one table when it moves to the other, and is slow:
    r2 keeps the route of before until the one of after is installed."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    prefix = prefix_of(family, vrf, 1)
    feeds[vrf].send(announce(vrf, prefix, before))
    expect(check_received, r2, vrf, prefix, before)
    expect(check_state, r1, vrf, prefix, before, ["fibInstalled"])
    other = prefix_of(family, vrf, 2)
    feeds[vrf].send(announce(vrf, other, OWN))
    expect(check_received, r2, vrf, other, OWN)
    hold(r1, ZEBRA_PID)
    try:
        feeds[vrf].send(announce(vrf, prefix, after))
        expect(check_state, r1, vrf, prefix, after, ["fibPending"], count=20)
        # a withdraw needs no installation, r2 has it after anything sent before
        feeds[vrf].send(bgp_feed.withdraw(other))
        expect(check_received, r2, vrf, other, None)
        assert received(r2, vrf, prefix) == before
    finally:
        hold(r1, ZEBRA_PID, False)
    expect(check_received, r2, vrf, prefix, after)
    expect(check_state, r1, vrf, prefix, after, ["fibInstalled"])
    feeds[vrf].send(bgp_feed.withdraw(prefix))
    expect(check_received, r2, vrf, prefix, None)


@pytest.mark.parametrize("vrf", list(VRFS))
@pytest.mark.parametrize("family", FAMILIES)
def test_route_moves_away_and_back(tgen, feeds, vrf, family):
    """The route is in the other table for as long as zebra reads nothing: the
    answers for both tables come one after the other, and the last one stands."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    prefix = prefix_of(family, vrf, 6)
    feeds[vrf].send(announce(vrf, prefix, FIRST))
    expect(check_state, r1, vrf, prefix, FIRST, ["fibInstalled"])
    hold(r1, ZEBRA_PID)
    try:
        for table in (SECOND, FIRST, SECOND):
            feeds[vrf].send(announce(vrf, prefix, table))
            expect(check_state, r1, vrf, prefix, table, ["fibPending"], count=20)
    finally:
        hold(r1, ZEBRA_PID, False)
    expect(check_received, r2, vrf, prefix, SECOND)
    expect(check_state, r1, vrf, prefix, SECOND, ["fibInstalled"])
    feeds[vrf].send(bgp_feed.withdraw(prefix))
    expect(check_received, r2, vrf, prefix, None)


def test_without_the_setting(tgen, feeds):
    "Nothing waits for zebra with the setting off, the other table or not."
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    leaf = "advertise-after-fib-install"
    # a change of the setting resets the sessions, and a speaker ends with its own
    for feed in feeds.values():
        feed.stop()
    edits_ok(
        r1,
        [
            (
                "merge",
                vrf_xpath(vrf) + "/frr-bgp:bgp/" + leaf,
                {"frr-bgp:" + leaf: False},
            )
            for vrf in VRFS
        ],
    )
    start_feeds(tgen, feeds)
    for vrf in VRFS:
        prefix = prefix_of("ipv4", vrf, 5)
        feeds[vrf].send(announce(vrf, prefix, FIRST))
        expect(check_received, r2, vrf, prefix, FIRST)
        expect(check_in_zebra, r1, vrf, FIRST, prefix)
        hold(r1, ZEBRA_PID)
        try:
            feeds[vrf].send(announce(vrf, prefix, SECOND))
            expect(check_received, r2, vrf, prefix, SECOND, count=20)
        finally:
            hold(r1, ZEBRA_PID, False)
        expect(check_in_zebra, r1, vrf, SECOND, prefix)


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
