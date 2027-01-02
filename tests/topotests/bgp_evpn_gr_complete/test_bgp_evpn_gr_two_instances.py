#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The waits of a graceful restart of bgpd in two instances with neighbors.

r1's bgpd waits in every table for the End-of-RIB of its neighbors or the
end of its timer. r1 has a second instance with a neighbor, BLUE (an
underlay VRF as vrf default is one), r2 is that neighbor too, with IPv4
unicast. The tests say which of r2's instances sends its End-of-RIB and
look at what zebra was told and at what r1 advertises:

- a wait that ended does not open again when a configuration is loaded;
- a wait for a neighbor over more than one hop ends by the timers of both
  kinds of neighbors;
- the restart of the whole daemon (bgpd -K) is over when no instance waits
  any more, also when the last one that waited was deleted. Until then r1
  advertises nothing. It opens no wait of an instance whose own is over;
- the domain dc, and with it the family L2VPN EVPN, moves from vrf default
  to BLUE while both wait: each of them tells zebra the end of what it
  announced, and RED, which holds the imports, waits for BLUE.
"""

import os
import re
import sys

import pytest
from lib import topotest
from lib.mgmt_edit import edit_ok, edits_ok, VRF_LIST

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)
from gr_complete_lib import (
    cpu_seconds,
    DEFAULT_BGP,
    deferred,
    AFI,
    expect,
    Heard,
    Log,
    net_of,
    r1_mode,
    r2_end_of_rib,
    RED_BGP,
    RED_KEPT,
    selected,
    session_up,
    session_without_r_bit,
    show,
    Size,
    start,
    start_bgpd,
    told,
    topology,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

# r2 has no IPv4 unicast routes for r1: only r1's own are in that table
SIZE = Size(macs=3, nets=0)
BLUE_ADDR = {"r1": "192.168.2.1", "r2": "192.168.2.2"}
BLUE = "/frr-vrf:vrf[name='BLUE']"
BLUE_BGP = BLUE + "/frr-bgp:bgp"
# r1's networks
NET_DEFAULT = "10.10.7.0/24"
NET_BLUE = "10.40.7.0/24"
NET_LOCAL = "10.10.8.0/24"
# the selection deferral of the tests that wait for its end, and of the others
SHORT = 20
LONG = 300
# the same of the move, longer than the minute RED is watched during the wait
MOVE_TIME = 100
# what the move of the domain leaves for the tests after it
MOVE = {}
# the processor time bgpd used in 5 seconds of the wait for a neighbor that is away:
# {whether routes are advertised only once they are installed: seconds}
AWAY = {}
SUPPRESS = pytest.mark.parametrize(
    "suppress", [False, True], ids=["plain", "fib-suppress"]
)
# how r1's bgpd is started: the restart of the whole daemon, or of its instances alone
DAEMON = pytest.mark.parametrize("options", ["-K", ""], ids=["daemon", "instances"])


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = topology(request.module.__name__, SIZE)
    for name in ("r1", "r2"):
        router = tgen.gears[name]
        router.cmd_raises("ip link add BLUE type vrf table 20")
        router.cmd_raises("ip link set BLUE up")
        router.cmd_raises("ip link set %s-eth1 master BLUE" % name)
        router.cmd_raises("ip addr add %s/24 dev %s-eth1" % (BLUE_ADDR[name], name))
    yield tgen
    tgen.stop_topology()


def blue(router):
    "The vrf entry BLUE of router with its instance."
    other = BLUE_ADDR["r2" if router.name == "r1" else "r1"]
    bgp = {
        "autonomous-system": 65000,
        "router-id": BLUE_ADDR[router.name],
        "graceful-restart": {"restart-time": 2},
        "neighbor-defaults": {
            "timers": {"connect-retry": 1},
            "address-family": {"ipv4-unicast": {"admin-state": "enable"}},
        },
        "neighbor": [{"address": other, "remote-as": 65000}],
    }
    entry = {"name": "BLUE", "type": "underlay", "frr-bgp:bgp": bgp}
    if router.name == "r1":
        bgp["graceful-restart"] = {"select-defer-time": LONG}
        bgp["address-family"] = {"ipv4-unicast": {"network": [{"prefix": NET_BLUE}]}}
        entry["frr-static:static-routes"] = {
            "route": [{"prefix": NET_BLUE, "blackhole": {}}]
        }
    return {VRF_LIST: [entry]}


def select_defer(r1, bgp, seconds):
    "The selection deferral of r1's instance at the path bgp."
    gr = {"graceful-restart": {"select-defer-time": seconds}}
    edit_ok(r1, "merge", bgp, {"frr-bgp:bgp": gr})


def r2_has(tgen, prefix, vrf=None):
    """A check: r1 has sent its network prefix in vrf to r2 in this session
    (r2 keeps what it had before as stale)."""
    words = "vrf %s " % vrf if vrf else ""
    cmd = "show bgp %sipv4 unicast %s json" % (words, prefix)

    def check():
        out = show(tgen.gears["r2"], cmd)
        if any(not path.get("stale") for path in out.get("paths", [])):
            return None
        return "r2 lacks %s: %s" % (prefix, out)

    return check


def blue_up(tgen):
    "A check: r2's session to r1 in BLUE is Established."

    def check():
        out = show(tgen.gears["r2"], "show bgp vrf BLUE neighbors 192.168.2.1 json")
        state = out.get("192.168.2.1", {}).get("bgpState")
        return None if state == "Established" else "r2 to r1 in BLUE: %s" % state

    return check


def restart(tgen, eor, options="", up=("default", "BLUE"), load=True):
    """r1's bgpd restarts with options, load as start_bgpd() has it. Of r2's
    instances those in eor send their End-of-RIB, the others hold it back.
    Returns with the sessions of the VRFs up Established, zebra's log from the
    start of bgpd on: its record of a graceful restart keeps "complete" from one
    to the next."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    for vrf in ("default", "BLUE"):
        r2_end_of_rib(r2, vrf in eor, vrf)
    old = r1.net.daemons_options.get("bgpd", "")
    r1.net.killRouterDaemons(["bgpd"])
    expect(session_up(tgen, False), "the session stays with bgpd stopped")
    log = Log(r1, "zebra")
    r1.net.daemons_options["bgpd"] = (old + " " + options).strip()
    try:
        start_bgpd(r1, load)
    finally:
        r1.net.daemons_options["bgpd"] = old
    if "default" in up:
        expect(session_without_r_bit(r1), "r1 is to wait for r2", count=90)
    if "BLUE" in up:
        expect(blue_up(tgen), "BLUE's session", count=90)
    return log


def fib_suppress(r1, on):
    "r1 advertises a route only after zebra installed it, or at once."
    if on:
        leaf = {"all-instances": {"advertise-after-fib-install": True}}
        edit_ok(r1, "merge", "/frr-bgp:bgp", {"frr-bgp:bgp": leaf})
    else:
        path = "/frr-bgp:bgp/all-instances/advertise-after-fib-install"
        edit_ok(r1, "remove", path)


def test_start(tgen):
    "Both routers have BLUE, r1 is a restarter in all its instances."
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    start(tgen, SIZE)
    log = Log(r2, "bgpd")
    entry = blue(r2)
    # shut down first: enabling it starts the window with the short restart time
    entry[VRF_LIST][0]["frr-bgp:bgp"]["admin-state"] = "disable"
    edit_ok(r2, "merge", BLUE, entry)
    edit_ok(r2, "remove", BLUE_BGP + "/admin-state")
    expect(log.has("VRF BLUE: Startup timer expired"), "r2's startup window in BLUE")
    edit_ok(r1, "merge", BLUE, blue(r1))
    r1_mode(r1, "instances")
    expect(session_without_r_bit(r1), "the session as a restarter", count=60)
    expect(blue_up(tgen), "BLUE's session", count=60)
    expect(r2_has(tgen, NET_DEFAULT), "r1's network", count=60)
    expect(r2_has(tgen, NET_BLUE, "BLUE"), "r1's network in BLUE", count=60)


def test_configuration_loaded_after_the_wait(tgen):
    """r2's End-of-RIB ended the wait, then the configuration is loaded
    again: r2 sends no other End-of-RIB, so no other wait opens, and r1 selects
    a new route of r2 at once."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    select_defer(r1, DEFAULT_BGP, LONG)
    log = restart(tgen, eor=("BLUE",))
    expect(told(log, "default", "pending", "ipv4", "l2vpn"), "the wait", count=10)
    r2_end_of_rib(r2, True)
    complete = told(log, "default", "complete", "ipv4", "l2vpn")
    expect(complete, "after the End-of-RIB", count=30)
    load = Log(r1, "bgpd")
    r1.cmd_raises("vtysh -f /etc/frr/frr.conf")
    expect(
        load.has("GR peer_unshut_after_cfg: All peers in VRF default "),
        "bgpd's end of the load",
        count=30,
    )
    r2.cmd_raises("ip route add blackhole %s" % net_of(0))
    try:
        expect(selected(r1, net_of(0)), "a route after the load", count=20)
    finally:
        r2.cmd_raises("ip route del blackhole %s" % net_of(0))


def test_configuration_loaded_before_the_tenant_is_selected(tgen):
    """The EVPN wait has ended, RED is about to select its imports, and a load
    of the configuration ends in this second: RED selects them all the same,
    long before a timer."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    select_defer(r1, DEFAULT_BGP, LONG)
    starts = "VRF RED: Starting GR route select timer for IPv4 Unicast"
    loaded = "GR peer_unshut_after_cfg: All peers in VRF default "

    def end_in_that_second():
        log = restart(tgen, eor=("BLUE",))
        expect(told(log, "default", "pending", "ipv4", "l2vpn"), "the wait", count=10)
        expect(deferred(r1, RED_KEPT, "RED"), "RED's import", count=30)
        said = Log(r1, "bgpd")
        r1.cmd_raises("vtysh -f /etc/frr/frr.conf")
        # the load ends a second after this
        r2_end_of_rib(r2, True)
        expect(said.has(loaded), "bgpd's end of the load", count=30, wait=0.5)
        got = said.text()
        return log if -1 < got.find(starts) < got.find(loaded) else None

    log = None
    for _ in range(4):
        log = log or end_in_that_second()
    assert log, "no load ended between the end of the wait and RED's selection"
    expect(selected(r1, RED_KEPT, "RED"), "RED's import", count=15)
    expect(told(log, "RED", "complete", "ipv4"), "RED's wait", count=15)
    expect(told(log, "default", "complete", "ipv4", "l2vpn"), "its wait", count=15)


@SUPPRESS
def test_multihop_neighbor_away(tgen, suppress):
    """bgpd -K, r2 is there and a neighbor over more than one hop with the
    family L2VPN EVPN is not: zebra hears that the EVPN table waits, and its end
    by the timers of both kinds of neighbors, once."""
    r1 = tgen.gears["r1"]
    fib_suppress(r1, suppress)
    select_defer(r1, DEFAULT_BGP, SHORT)
    away = {"address": "10.0.0.9", "remote-as": 65000}
    edit_ok(r1, "merge", DEFAULT_BGP, {"frr-bgp:bgp": {"neighbor": [away]}})
    try:
        log = restart(tgen, eor=("default", "BLUE"), options="-K")
        expect(told(log, "default", "pending", "ipv4", "l2vpn"), "the wait", count=10)
        complete = told(log, "default", "complete", "l2vpn")
        assert complete() is not None, "no wait for the neighbor that is away"
        AWAY[suppress] = cpu_seconds(r1, "bgpd", 5)
        assert complete() is not None, "the wait is over before its time"
        expect(complete, "after the timers", count=2 * SHORT + 30)
        topotest.sleep(SHORT + 5, "a timer that started again would end")
        line = r"Client bgp vrf default\(\d+\) route update complete for AFI %d,"
        ends = len(re.findall(line % AFI["l2vpn"], log.text()))
        assert ends == 1, "zebra heard %d ends" % ends
    finally:
        edit_ok(r1, "remove", DEFAULT_BGP + "/neighbor[address='10.0.0.9']")
        select_defer(r1, DEFAULT_BGP, LONG)
        fib_suppress(r1, False)


@SUPPRESS
def test_multihop_neighbor_away_sleeps(suppress):
    "bgpd uses no processor time while it waits."
    assert suppress in AWAY, "the wait did not come to its end"
    used = AWAY[suppress]
    assert used < 1, "%.1f s of processor time in 5 s" % used


def move_to_blue(r1, *extra, first=()):
    """The domain dc of r1 moves from vrf default to BLUE, and with it the
    family of the neighbors, in one commit with the edits extra, those of first
    before the move."""
    doc = {"domain": [{"name": "dc", "underlay-vrf": "BLUE"}]}
    family = {"address-family": {"l2vpn-evpn": {"admin-state": "enable"}}}
    old = DEFAULT_BGP + "/neighbor-defaults/address-family/l2vpn-evpn"
    edits = [
        ("merge", "/frr-services:services", {"frr-services:services": doc}),
        ("remove", old, None),
        ("merge", BLUE_BGP, {"frr-bgp:bgp": {"neighbor-defaults": family}}),
    ]
    edits_ok(r1, list(first) + edits + list(extra))


def back_from_blue(r1):
    "The domain dc is in vrf default again, and BLUE as test_start made it."
    doc = {"domain": [{"name": "dc", "underlay-vrf": "default"}]}
    family = {"address-family": {"l2vpn-evpn": {"admin-state": "enable"}}}
    edits = [
        ("merge", "/frr-services:services", {"frr-services:services": doc}),
        ("merge", DEFAULT_BGP, {"frr-bgp:bgp": {"neighbor-defaults": family}}),
        ("remove", BLUE_BGP, None),
    ]
    edits_ok(r1, edits)
    edit_ok(r1, "merge", BLUE, blue(r1))


@DAEMON
def test_daemon_restart_waits_for_the_timer(tgen, options):
    """r2 is away in vrf default. bgpd -K: the restart is not over before the
    wait of vrf default ended by its timer, r1 advertises nothing to r2 in BLUE.
    Then it does. The wait of BLUE can open and end before that of vrf default
    opens at the end of bgpd's configuration. Without -K nothing holds BLUE's
    network back."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    select_defer(r1, DEFAULT_BGP, 60)
    r2.cmd_raises("ip link set r2-eth0 down")
    try:
        log = restart(tgen, eor=("default", "BLUE"), options=options, up=("BLUE",))
        expect(told(log, "BLUE", "complete", "ipv4"), "BLUE's own wait", count=20)
        complete = told(log, "default", "complete", "ipv4")
        assert complete() is not None, "vrf default does not wait"
        if options:
            assert (
                r2_has(tgen, NET_BLUE, "BLUE")() is not None
            ), "advertised before the restart is over"
            expect(complete, "the timer", count=80)
            expect(r2_has(tgen, NET_BLUE, "BLUE"), "after the restart", count=30)
        else:
            expect(r2_has(tgen, NET_BLUE, "BLUE"), "BLUE's network", count=20)
            assert complete() is not None, "vrf default waited no longer than BLUE"
    finally:
        r2.cmd_raises("ip link set r2-eth0 up")
        expect(session_up(tgen), "the session with r2 back", count=60)
        select_defer(r1, DEFAULT_BGP, LONG)


@DAEMON
def test_daemon_restart_ends_with_a_deleted_instance(tgen, options):
    """BLUE is the last instance that waits. bgpd -K: it is deleted, then the
    restart is over and r1 advertises its network in vrf default. Without -K
    that one does not wait for BLUE."""
    r1 = tgen.gears["r1"]
    log = restart(tgen, eor=("default",), options=options)
    complete = told(log, "default", "complete", "ipv4", "l2vpn")
    expect(complete, "vrf default's own wait", count=30)
    if not options:
        expect(r2_has(tgen, NET_DEFAULT), "r1's network", count=20)
        assert told(log, "BLUE", "complete", "ipv4")() is not None, "BLUE is complete"
        return
    assert r2_has(tgen, NET_DEFAULT)() is not None, "the restart is over before"
    edit_ok(r1, "remove", BLUE_BGP)
    try:
        expect(r2_has(tgen, NET_DEFAULT), "BLUE's instance is deleted", count=30)
    finally:
        edit_ok(r1, "merge", BLUE, blue(r1))
        expect(blue_up(tgen), "BLUE's session", count=60)


def test_daemon_restart_ends_without_the_new_underlay(tgen):
    """bgpd -K, BLUE's instance is made after the load and gets the domain dc,
    and no neighbor of it comes: RED and the restart wait for BLUE's EVPN
    table as long as its selection deferral lasts. A start of bgpd that finds this
    configuration waits as long. r2 is away until vrf default's timer ended its
    wait: no table has a deferred route of it."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    select_defer(r1, DEFAULT_BGP, 40)
    for link in ("r2-eth0", "r2-eth1"):
        r2.cmd_raises("ip link set %s down" % link)
    edit_ok(r1, "remove", BLUE_BGP)
    try:
        log = restart(tgen, eor=("default", "BLUE"), options="-K", up=())
        expect(told(log, "default", "pending", "ipv4"), "the wait", count=10)
        expect(told(log, "RED", "pending", "ipv4"), "RED's wait", count=10)
        assert told(log, "RED", "complete", "ipv4")() is not None, "RED is complete"
        entry = blue(r1)
        gr = entry[VRF_LIST][0]["frr-bgp:bgp"]["graceful-restart"]
        gr["restart-time"] = SHORT
        gr["select-defer-time"] = 60
        move_to_blue(r1, first=[("merge", BLUE, entry)])
        for made in ("in the restart", "before it"):
            expect(told(log, "default", "complete", "ipv4"), "the timer", count=60)
            assert told(log, "RED", "complete", "ipv4")() is not None, (
                "RED did not wait for BLUE, made %s" % made
            )
            r2.cmd_raises("ip link set r2-eth0 up")
            expect(session_up(tgen), "the session with r2 back", count=60)
            expect(told(log, "RED", "complete", "ipv4"), "BLUE's timer", count=60)
            expect(r2_has(tgen, NET_DEFAULT), "the restart is over", count=20)
            if made == "before it":
                break
            r2.cmd_raises("ip link set r2-eth0 down")
            # frr.conf has the domain in vrf default, mgmtd has what stands
            log = restart(
                tgen, eor=("default", "BLUE"), options="-K", up=(), load=False
            )
    finally:
        for link in ("r2-eth0", "r2-eth1"):
            r2.cmd_raises("ip link set %s up" % link)
        select_defer(r1, DEFAULT_BGP, LONG)
        back_from_blue(r1)
        expect(blue_up(tgen), "BLUE's session", count=60)
        expect(session_up(tgen), "the session", count=60)


@DAEMON
def test_restart_opens_no_wait_behind_the_window(tgen, options):
    """BLUE's instance is made after the load, no neighbor of it comes, and its
    startup window ends. Then it gets the domain dc while vrf default still waits.
    No wait of BLUE opens any more, so RED is complete, whether the rest of bgpd
    still restarts (bgpd -K) or not. The restart ends with vrf default's timer."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    select_defer(r1, DEFAULT_BGP, MOVE_TIME)
    for link in ("r2-eth0", "r2-eth1"):
        r2.cmd_raises("ip link set %s down" % link)
    edit_ok(r1, "remove", BLUE_BGP)
    try:
        log = restart(tgen, eor=("default", "BLUE"), options=options, up=())
        expect(told(log, "RED", "pending", "ipv4"), "RED's wait", count=10)
        bgpd = Log(r1, "bgpd")
        entry = blue(r1)
        bgp = entry[VRF_LIST][0]["frr-bgp:bgp"]
        bgp["graceful-restart"]["restart-time"] = SHORT
        # shut down first: enabling it starts the window with the short restart time
        bgp["admin-state"] = "disable"
        edit_ok(r1, "merge", BLUE, entry)
        edit_ok(r1, "remove", BLUE_BGP + "/admin-state")
        expect(bgpd.has("VRF BLUE: Startup timer expired"), "the window", count=40)
        red_complete = told(log, "RED", "complete", "ipv4")
        assert red_complete() is not None, "RED does not wait for vrf default"
        move_to_blue(r1)
        expect(red_complete, "BLUE has no wait to come", count=20)
        complete = told(log, "default", "complete", "ipv4")
        expect(complete, "vrf default's timer", count=MOVE_TIME)
        r2.cmd_raises("ip link set r2-eth0 up")
        expect(session_up(tgen), "the session with r2 back", count=60)
        expect(r2_has(tgen, NET_DEFAULT), "the restart is over", count=20)
    finally:
        for link in ("r2-eth0", "r2-eth1"):
            r2.cmd_raises("ip link set %s up" % link)
        select_defer(r1, DEFAULT_BGP, LONG)
        back_from_blue(r1)
        expect(blue_up(tgen), "BLUE's session", count=60)
        expect(session_up(tgen), "the session", count=60)


def test_domain_moves_during_the_wait(tgen):
    """vrf default and BLUE wait (r2 is away in BLUE), dc moves to
    BLUE, and in the same commit RED withdraws its network. RED does not
    complete while BLUE waits."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    for bgp in (DEFAULT_BGP, BLUE_BGP):
        select_defer(r1, bgp, MOVE_TIME)
    r2.cmd_raises("ip link set r2-eth1 down")
    log = restart(tgen, eor=(), up=("default",))
    expect(told(log, "default", "pending", "ipv4", "l2vpn"), "the wait", count=10)
    expect(told(log, "RED", "pending", "ipv4"), "RED's wait", count=10)
    red_complete = told(log, "RED", "complete", "ipv4")
    assert red_complete() is not None, "RED does not wait"
    network = RED_BGP + "/address-family/ipv4-unicast/network[prefix='10.30.7.0/24']"
    MOVE["bgpd"] = Log(r1, "bgpd")
    MOVE["log"] = Heard(r1)
    move_to_blue(r1, ("remove", network, None))
    MOVE["moved"] = True
    red_complete = told(MOVE["log"], "RED", "complete", "ipv4")
    _, waits = topotest.run_and_expect(red_complete, None, count=10, wait=1)
    assert waits is not None, "RED is complete while BLUE waits"


def test_new_underlay_told_zebra_that_it_waits(tgen):
    "zebra knows of BLUE's L2VPN EVPN table that waits."
    assert "moved" in MOVE, "the domain did not move"
    expect(told(MOVE["log"], "BLUE", "pending", "l2vpn"), "BLUE's wait", count=10)


def test_new_underlay_waits_before_it_completes(tgen):
    """BLUE's L2VPN EVPN table had opened its wait when it got the domain: zebra
    hears that it waits, and after that its end, once."""
    assert "moved" in MOVE, "the domain did not move"
    log, count = MOVE["log"], MOVE_TIME + 40
    expect(told(log, "BLUE", "complete", "l2vpn"), "the timer", count=count)
    said = [event[0] for event in log.events() if event[1:] == ("BLUE", AFI["l2vpn"])]
    assert said == ["pending", "complete"], "BLUE's L2VPN EVPN table: %s" % said


def test_old_underlay_completes(tgen):
    "vrf default told zebra that its L2VPN EVPN table waits, and that it ended."
    assert "moved" in MOVE, "the domain did not move"
    log, count = MOVE["log"], MOVE_TIME + 20
    expect(told(log, "default", "complete", "ipv4"), "the timer", count=count)
    expect(told(log, "default", "complete", "l2vpn"), "after the timer", count=20)


def test_new_underlay_completes(tgen):
    "BLUE's wait ends by its timer, and RED's with it and not before."
    assert "moved" in MOVE, "the domain did not move"
    log, count = MOVE["log"], MOVE_TIME + 20
    expect(told(log, "BLUE", "complete", "ipv4"), "the timer", count=count)
    expect(told(log, "RED", "complete", "ipv4"), "RED after BLUE", count=30)
    expect(told(log, "BLUE", "complete", "l2vpn"), "after the timer", count=20)
    # that of the first tier: BLUE has had no session at all, so nobody knows how
    # far its neighbor is, and there is nothing that a second tier is for
    ended = MOVE["bgpd"].time_of(
        "VRF BLUE: Starting 1st deferred path selection for L2VPN EVPN"
    )
    red = log.time_of("vrf RED(")
    assert ended and red, "no time of BLUE's timer (%s) or RED's end (%s)" % (
        ended,
        red,
    )
    assert ended <= red, "RED is complete at %s, BLUE waited until %s" % (red, ended)


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
