#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
zebra and bgpd of a leaf of an all-active Ethernet segment, mostly the one that is
not the DF, start again, with the segment's tc filters in the kernel (mh_df_common.py has the
topology):

- What changed while zebra was away is followed: the port, the role, the other
  node, a clear that went.
- Without its configuration zebra takes no filter out, however long it waits.
- With bgpd stopped behind its word that all is told, and with bgpd new too, no
  frame of the overlay comes through this leaf.
- With bgpd new and in the wait of a graceful restart a leaf keeps its filters,
  on the DF too. So it does while bgpd has no session to its neighbor yet.
- bgpd alone, killed or stopped, with and without graceful restart: the filters are
  right at the end, what the host sends never comes back to it, and how long it had
  the overlay's frames twice is written down.
- bgpd of the only node in service: it forwards on, with graceful restart or without,
  until a new bgpd knows better or two minutes are over. One that had another node
  when bgpd ended does not.
- bgpd alone, behind some changes of the segment in a short time.
- bgpd alone, in the wait of a graceful restart: the other node is the segment's
  next hop all the time, though bgpd says its ES route first.
"""

import functools
import os
import signal
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.common_config import (
    kill_router_daemons,
    start_router_daemons,
    stop_router_daemons,
)
from lib.evpn import evpn_bgp_es
from lib.mgmt_edit import edit_ok
from lib.topogen import get_topogen
from lib.topolog import logger

from mh_df_common import (
    BROADCAST,
    ES_IF,
    HM_MEMBER,
    Stream,
    access_port,
    assert_copies,
    case_bum_from_remote_once,
    evpn_zebra_es,
    from_hm,
    port_down,
    port_up,
    restore_prefs,
    running,
    set_pref,
    start,
    stop,
    vtep,
)
from irb_edge_common import holds
from mh_df_filters import (
    CLEARS,
    ENFORCED,
    ES_LEAVES,
    ESI,
    MARKER,
    NON_DF_DROP,
    OF_DF,
    OF_LONE_CLOSED,
    OF_LONE_DF,
    OF_NON_DF,
    SOON,
    START,
    es_filter,
    filters,
    filters_are,
    settled,
    state_is,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, ES_LEAVES)


def teardown_module(_mod):
    stop(get_topogen())


def _start_over(leaf):
    topotest.expect_within(
        lambda: es_filter(leaf)["start"], "over", START, "%s: the start" % leaf.name
    )


def _whole():
    "The topology, with each leaf's filters in force and its zebra's start over."
    tgen = running(ES_LEAVES)
    settled(tgen)
    for name in ES_LEAVES:
        _start_over(tgen.gears[name])
        state_is(tgen.gears[name], ENFORCED)
    return tgen


def _zebra_away(tgen):
    kill_router_daemons(tgen, "leaf2", ["zebra"], save_config=False)


def _zebra_back(tgen):
    start_router_daemons(tgen, "leaf2", ["zebra"])


def test_the_port_left_the_bridge_meanwhile():
    tgen = _whole()
    leaf = tgen.gears["leaf2"]
    _zebra_away(tgen)
    assert filters(leaf) == OF_NON_DF, "a filter went with zebra"
    leaf.cmd_raises("ip link set %s nomaster" % ES_IF)
    _zebra_back(tgen)
    try:
        filters_are(leaf, [], START + 30)
        state_is(leaf, ("none", "not bridged"))
        assert es_filter(leaf)["start"] == "over"
    finally:
        access_port(leaf, ES_IF, 100)
    settled(tgen)
    state_is(leaf, ENFORCED)


def test_the_role_changed_meanwhile():
    tgen = _whole()
    leaf1, leaf2 = (tgen.gears[name] for name in ES_LEAVES)
    _zebra_away(tgen)
    try:
        # leaf1 has the lowest preference now
        set_pref(tgen, "leaf1", 100)
        filters_are(leaf1, OF_NON_DF)
        _zebra_back(tgen)
        filters_are(leaf2, OF_DF, START + 30)
        state_is(leaf2, ENFORCED)
        case_bum_from_remote_once(tgen, ES_LEAVES, "broadcast", df="leaf2")
    finally:
        restore_prefs(tgen, ES_LEAVES)
    settled(tgen)
    state_is(leaf2, ENFORCED)


def test_the_other_node_went_meanwhile():
    """The drop of the run before waits for a node of the segment that does not
    come. It goes a minute after the configuration."""
    tgen = _whole()
    leaf1, leaf2 = (tgen.gears[name] for name in ES_LEAVES)
    _zebra_away(tgen)
    leaf1.cmd_raises("ip link set %s down" % ES_IF)
    _zebra_back(tgen)
    try:
        filters_are(leaf2, OF_LONE_DF, START + 60)
        state_is(leaf2, ENFORCED)
    finally:
        leaf1.cmd_raises("ip link set %s up" % ES_IF)
    settled(tgen)
    state_is(leaf2, ENFORCED)


def test_a_clear_went_meanwhile():
    "The markers go first, and come back behind the clear. The drop stays."
    tgen = _whole()
    leaf = tgen.gears["leaf2"]
    _zebra_away(tgen)
    leaf.cmd_raises("tc filter del dev %s %s chain %d pref %d" % CLEARS[0])
    _zebra_back(tgen)
    seen = []

    def _back():
        seen.append(filters(leaf))
        return seen[-1]

    topotest.expect_within(_back, OF_NON_DF, START, "leaf2: the clear", wait=0.1)
    assert not [s for s in seen if NON_DF_DROP not in s], seen
    began = [s for s in seen if CLEARS[0] in s and MARKER not in s]
    logger.info("leaf2: looks with the clear and without the markers: %d", len(began))
    settled(tgen)
    state_is(leaf, ENFORCED)


class Stopped:
    "A daemon of leaf that is stopped, until go()."

    def __init__(self, leaf, daemon):
        self.what = "%s on %s" % (daemon, leaf.name)
        self.proc = leaf.claim_locked_pidfile("/var/run/frr/%s.pid" % daemon)
        assert self.proc is not None, "%s does not run" % self.what
        assert self.proc.signal(signal.SIGSTOP), "%s exited" % self.what

    def go(self):
        went = self.proc.signal(signal.SIGCONT)
        self.proc.close()
        assert went, "%s exited while it was stopped" % self.what


def _start_zebra(leaf):
    "leaf's zebra as the harness starts it, without waiting for mgmtd."
    leaf.cmd_raises(
        "cd %s && /usr/lib/frr/zebra --command-log-always --log file:zebra.log"
        " --log-level debug -d </dev/null >/dev/null 2>&1" % leaf.gearlogdir
    )


def test_a_start_without_the_configuration():
    "mgmtd does not answer for more than a minute. Then zebra goes on as ever."
    tgen = _whole()
    leaf = tgen.gears["leaf2"]
    _zebra_away(tgen)
    mgmtd = Stopped(leaf, "mgmtd")
    try:
        _start_zebra(leaf)

        def _all_there():
            now = filters(leaf)
            return None if now == OF_NON_DF else "leaf2: the filters are %s" % now

        holds(_all_there, seconds=70)
    finally:
        mgmtd.go()
    leaf.cmd_raises("vtysh -b -d zebra")
    settled(tgen)
    state_is(leaf, ENFORCED, START)
    case_bum_from_remote_once(tgen, ES_LEAVES, "broadcast")


def _logged(leaf, daemon, text):
    return leaf.cmd(
        "grep -c -- '%s' %s/%s.log" % (text, leaf.gearlogdir, daemon)
    ).strip()


def _hold_time(leaf):
    "The hold times of leaf's sessions, in milliseconds."
    out = leaf.vtysh_cmd("show bgp neighbors json", isjson=True)
    return {
        peer.get("bgpTimerHoldTimeMsecs")
        for peer in out.values()
        if isinstance(peer, dict) and peer.get("bgpState") == "Established"
    }


@pytest.mark.parametrize("bgpd", ("runs", "held", "new"))
def test_no_frame_through_this_leaf(bgpd):
    """zebra starts again while broadcast comes from the overlay: bgpd is stopped
    for 10 s when it has said that all is told, or starts again too."""
    tgen = _whole()
    leaf = tgen.gears["leaf2"]
    if bgpd == "held":
        # the session to the spine has to outlive the 10 s
        for name in ("spine", "leaf2"):
            edit_ok(
                tgen.gears[name],
                "merge",
                "/frr-vrf:vrf[name='default']/frr-bgp:bgp/neighbor-defaults/timers",
                {"frr-bgp:timers": {"holdtime": 60}},
            )
        leaf.vtysh_cmd("clear bgp *")
        topotest.expect_within(
            lambda: _hold_time(leaf), {60000}, START, "leaf2: the new hold time"
        )
        tgen = _whole()
    stream = Stream(tgen, ES_LEAVES)
    try:
        told = _logged(leaf, "bgpd", "Tx EVPN_REPLAY_SYNC")
        _zebra_away(tgen)
        if bgpd == "new":
            kill_router_daemons(tgen, "leaf2", ["bgpd"], save_config=False)
        _zebra_back(tgen)
        if bgpd == "held":
            topotest.expect_within(
                lambda: _logged(leaf, "bgpd", "Tx EVPN_REPLAY_SYNC") != told,
                True,
                START,
                "leaf2: bgpd has said all",
                wait=0.05,
            )
            held = Stopped(leaf, "bgpd")
            try:
                holds(
                    lambda: None if NON_DF_DROP in filters(leaf) else "no drop",
                    seconds=10,
                )
            finally:
                held.go()
        elif bgpd == "new":
            start_router_daemons(tgen, "leaf2", ["bgpd"])
        topotest.expect_within(
            lambda: es_filter(leaf)["start"], "over", START + 30, "leaf2: the start"
        )
        settled(tgen)
        state_is(leaf, ENFORCED)
    finally:
        stream.stop()
    lost, doubled = stream.lost_and_doubled()
    assert not stream.through("leaf2"), "%s: %d frames through leaf2" % (
        bgpd,
        len(stream.through("leaf2")),
    )
    assert (lost, doubled) == (0, 0), "%s: %.2f s lost, %.2f s doubled" % (
        bgpd,
        lost,
        doubled,
    )


# how long the DF is closed after its start, in seconds
DF_DELAY = 3
# from the start of zebra to the first update of bgpd that can leave, in seconds:
# about 1 on an idle runner
BGPD_START = 3
INSTANCES = "/frr-bgp:bgp/all-instances"
DEFAULT_BGP = "/frr-vrf:vrf[name='default']/frr-bgp:bgp"


def _restarter(tgen, leaf):
    "leaf's bgpd restarts gracefully from now on."
    restart = {"mode": "restarter", "preserve-forwarding-state": True}
    edit_ok(
        leaf,
        "merge",
        "/frr-bgp:bgp",
        {"frr-bgp:bgp": {"all-instances": {"graceful-restart": restart}}},
    )
    # the mode resets the session
    settled(tgen)
    state_is(leaf, ENFORCED)


def _no_restarter(tgen, leaf):
    for name in ("mode", "preserve-forwarding-state"):
        edit_ok(leaf, "remove", "%s/graceful-restart/%s" % (INSTANCES, name))
    settled(tgen)


def _end_of_rib(spine, send):
    "The spine sends End-of-RIB, or holds it back."
    if send:
        edit_ok(spine, "remove", DEFAULT_BGP + "/graceful-restart/send-end-of-rib")
        return
    held = {"graceful-restart": {"send-end-of-rib": False}}
    edit_ok(spine, "merge", DEFAULT_BGP, {"frr-bgp:bgp": held})


@pytest.fixture(scope="module")
def spine_started():
    """The spine says no more in an OPEN that it has just started itself, which it
    does for its restart time: bgpd waits for no End-of-RIB of a neighbor that
    says so."""
    tgen = running(ES_LEAVES)
    spine = tgen.gears["spine"]
    window = {"admin-state": "disable", "graceful-restart": {"restart-time": 5}}
    ended = "VRF default: Startup timer expired"
    spine.vtysh_cmd("debug bgp graceful-restart")
    edit_ok(spine, "merge", DEFAULT_BGP, {"frr-bgp:bgp": window})
    before = _logged(spine, "bgpd", ended)
    edit_ok(spine, "remove", DEFAULT_BGP + "/admin-state")
    topotest.expect_within(
        lambda: _logged(spine, "bgpd", ended) != before,
        True,
        15,
        "spine: the end of its start",
    )
    edit_ok(spine, "remove", DEFAULT_BGP + "/graceful-restart/restart-time")


def _evpn_waits(leaf):
    "Whether the EVPN table of leaf's bgpd waits for its neighbors."
    vrfs = leaf.vtysh_cmd("show bgp vrfs json", isjson=True).get("vrfs", {})
    tables = vrfs.get("default", {}).get("gracefulRestartTables", [])
    return any(
        table["addressFamily"] == "l2VpnEvpn" and table["zebraWord"] != "none"
        for table in tables
    )


def _waits(leaf):
    "Whether leaf has the first routes of its neighbors, and whether its table waits."
    election = evpn_bgp_es(leaf, ESI).get("election", {})
    return election.get("firstRoutesIn"), election.get("tableWaits")


@pytest.mark.parametrize(
    "name, seconds, own", (("leaf1", 15, OF_DF), ("leaf2", 70, OF_NON_DF))
)
def test_the_wait_of_bgpd(spine_started, name, seconds, own):
    """zebra and bgpd of a leaf start again, bgpd gracefully, and the spine's
    End-of-RIB is late. The zebra is new and kept nothing, so no table waits, but the
    first routes of the neighbors are not in. The leaf has the filters of its former life all the time,
    also for longer than the minute that zebra gives a drop nobody asks for. The new
    zebra has no word of bgpd: the DF is closed until bgpd has waited for the
    routes of others, and not for the End-of-RIB. The wait begins when its own ES
    route can leave, behind the start of bgpd and its first session."""
    tgen = _whole()
    leaf, spine = tgen.gears[name], tgen.gears["spine"]
    other = next(one for one in ES_LEAVES if one != name)

    def _all_there():
        # a DF is closed for its delay as well
        now = filters(leaf)
        missing = [one for one in own if one not in now]
        return "%s: %s are gone" % (name, missing) if missing else None

    _restarter(tgen, leaf)
    _end_of_rib(spine, False)
    stream = Stream(tgen, ES_LEAVES)
    try:
        kill_router_daemons(tgen, name, ["zebra", "bgpd"], save_config=False)
        start_router_daemons(tgen, name, ["zebra", "bgpd"])
        topotest.expect_within(
            lambda: _waits(leaf), (False, False), START, "%s: bgpd waits" % name
        )
        holds(_all_there, seconds=seconds)
        assert _waits(leaf) == (False, False), "%s: the wait was over meanwhile" % name
        got = from_hm(tgen, ES_LEAVES, other)
        assert_copies(
            got, [("hm", HM_MEMBER[name])], 0, "broadcast of hm back through " + name
        )
        _end_of_rib(spine, True)
        topotest.expect_within(
            lambda: es_filter(leaf)["start"], "over", 20, "%s: the start" % name
        )
        settled(tgen)
        state_is(leaf, ENFORCED)
    finally:
        stream.stop()
        _end_of_rib(spine, True)
        _no_restarter(tgen, leaf)
    lost, doubled = stream.lost_and_doubled()
    most = DF_DELAY + BGPD_START if own == OF_DF else 0
    assert lost <= most and not doubled, "%.2f s lost, %.2f s doubled" % (lost, doubled)


def _bgp_passes(spine, leaf, passes):
    "The spine hears leaf's TCP, or nothing of it."
    rule = "INPUT -p tcp -s 10.0.0.%s -j DROP" % leaf.name[-1]
    spine.cmd_raises("iptables %s %s" % ("-D" if passes else "-I", rule))


def _bgpd_has_the_segment(leaf):
    "Whether zebra has told leaf's bgpd all it holds: that the segment is local."
    found = leaf.vtysh_cmd("show bgp l2vpn evpn es json", isjson=True)
    return any(es["esi"] == ESI and "local" in es.get("type", []) for es in found)


@pytest.mark.parametrize("name, own", (("leaf1", OF_DF), ("leaf2", OF_NON_DF)))
def test_a_neighbor_that_is_late(name, own):
    """zebra and bgpd of a leaf start again, bgpd gracefully, and its session to the
    spine comes 15 s after bgpd has told zebra all it knows: that the segment has no
    other node. The spine holds the leaf's routes, so the overlay sends to the leaf
    all the time. The filters of its former life stay until the other node is known."""
    tgen = _whole()
    leaf, spine = tgen.gears[name], tgen.gears["spine"]
    other = next(one for one in ES_LEAVES if one != name)

    def _all_there():
        now = filters(leaf)
        missing = [one for one in own if one not in now]
        return "%s: %s are gone" % (name, missing) if missing else None

    _restarter(tgen, leaf)
    kill_router_daemons(tgen, name, ["zebra", "bgpd"], save_config=False)
    assert _all_there() is None, "%s: a filter went with zebra" % name
    _bgp_passes(spine, leaf, False)
    try:
        start_router_daemons(tgen, name, ["zebra", "bgpd"])
        topotest.expect_within(
            lambda: _bgpd_has_the_segment(leaf),
            True,
            START,
            "%s: bgpd has the segment" % name,
        )
        holds(_all_there, seconds=15)
        assert evpn_zebra_es(leaf, ESI)["bumFilter"]["splitHorizonVteps"] == []
        got = from_hm(tgen, ES_LEAVES, other)
        assert_copies(
            got, [("hm", HM_MEMBER[name])], 0, "broadcast of hm back through " + name
        )
    finally:
        _bgp_passes(spine, leaf, True)
        settled(tgen)
        _no_restarter(tgen, leaf)
    _start_over(leaf)
    state_is(leaf, ENFORCED)


# how long a bgpd that ends is away, in seconds
AWAY = 5


@pytest.mark.parametrize("name", ES_LEAVES)
@pytest.mark.parametrize("graceful", (False, True), ids=("plain", "graceful"))
@pytest.mark.parametrize(
    "end",
    # a kill that saves the configuration would leave the mode to the cases behind it
    (functools.partial(kill_router_daemons, save_config=False), stop_router_daemons),
    ids=("killed", "stopped"),
)
def test_bgpd_alone(end, graceful, name):
    """Without graceful restart zebra loses the other node with bgpd, and what bgpd
    said of the DF: the leaf lets nothing of the overlay out until it is back, and
    the other one forwards. With it the leaf keeps both, whether bgpd was killed or
    ended by itself. What the host sends through the other leaf never comes back."""
    tgen = _whole()
    leaf = tgen.gears[name]
    other = next(one for one in ES_LEAVES if one != name)
    own = OF_DF if name == "leaf1" else OF_NON_DF
    if graceful:
        _restarter(tgen, leaf)
    stream = Stream(tgen, ES_LEAVES)
    # close enough to see a port that is open for a few milliseconds
    site = Stream(tgen, ES_LEAVES, via=other, gap=0.002)
    try:
        end(tgen, name, ["bgpd"])
        try:
            if graceful:
                holds(_stay(leaf, own), seconds=AWAY)
            else:
                filters_are(leaf, OF_LONE_CLOSED)
            peers = evpn_zebra_es(leaf, ESI)["bumFilter"]["splitHorizonVteps"]
            assert [peer["vtep"] for peer in peers] == (
                [vtep(other)] if graceful else []
            )
        finally:
            # the cases behind this one need it
            start_router_daemons(tgen, name, ["bgpd"])
        settled(tgen)
        state_is(leaf, ENFORCED)
    finally:
        site.stop()
        stream.stop()
        if graceful:
            _no_restarter(tgen, leaf)
    assert not site.through(name), "what hm sent came back through %s: %s" % (
        name,
        site.came(name),
    )
    lost, doubled = stream.lost_and_doubled()
    logger.info(
        "bgpd of %s starts again, %s: %.2f s lost, %.2f s doubled",
        name,
        "graceful" if graceful else "plain",
        lost,
        doubled,
    )
    assert doubled == 0
    if graceful or name == "leaf2":
        # leaf1 is the DF all the time
        assert lost == 0
    else:
        # leaf2 is asked at once. When leaf1 is back leaf2 yields to its route,
        # and leaf1 waits for those of others before it opens
        assert lost < DF_DELAY + 2


# enough that bgpd of a leaf is at its end for a while
MANY = 20000


@pytest.fixture
def many_routes():
    "leaf1 has routes for IPv4 from the spine beside those of EVPN."
    tgen = _whole()
    leaf, spine = tgen.gears["leaf1"], tgen.gears["spine"]
    routes = os.path.join(tgen.logdir, "many-routes")
    with open(routes, "w", encoding="ascii") as batch:
        for i in range(MANY):
            batch.write("route add blackhole 100.64.%d.%d\n" % (i >> 8, i & 255))
    spine.cmd_raises("ip -batch %s" % routes)
    unicast = "address-family/ipv4-unicast"
    sessions = [
        (node, "%s/neighbor[address='%s']" % (DEFAULT_BGP, address))
        for node, address in ((spine, "10.0.0.1"), (leaf, "10.0.0.254"))
    ]
    redistribute = "%s/%s/redistribute[protocol='kernel']" % (DEFAULT_BGP, unicast)

    def _has(count):
        topotest.expect_within(
            lambda: int(leaf.cmd_raises("ip route show proto bgp | wc -l")),
            count,
            4 * START,
            "leaf1: the routes of the spine",
        )

    edit_ok(
        spine, "merge", redistribute, {"frr-bgp:redistribute": [{"protocol": "kernel"}]}
    )
    for node, neighbor in sessions:
        path = "%s/%s/admin-state" % (neighbor, unicast)
        edit_ok(node, "merge", path, {"frr-bgp:admin-state": "enable"})
    _has(MANY)
    settled(tgen)
    yield functools.partial(_has, MANY)
    for node, neighbor in sessions:
        edit_ok(node, "remove", "%s/%s/admin-state" % (neighbor, unicast))
    edit_ok(spine, "remove", redistribute)
    spine.cmd_raises("ip route flush type blackhole")
    _has(0)
    settled(tgen)


def test_a_long_end_of_bgpd(many_routes):
    """bgpd of the DF ends without graceful restart and has a lot to take down. The
    other node and the word on the DF go at once, however long that takes: what the
    host sends through the other leaf never comes back."""
    tgen = _whole()
    leaf = tgen.gears["leaf1"]
    many_routes()
    site = Stream(tgen, ES_LEAVES, via="leaf2", gap=0.002)
    try:
        stop_router_daemons(tgen, "leaf1", ["bgpd"])
        try:
            filters_are(leaf, OF_LONE_CLOSED)
        finally:
            start_router_daemons(tgen, "leaf1", ["bgpd"])
        settled(tgen)
        state_is(leaf, ENFORCED)
    finally:
        site.stop()
    assert not site.through("leaf1"), "what hm sent came back through leaf1: %s" % (
        site.came("leaf1")
    )


# seconds, the time for a filter that a change needs: that of the routes, and two passes
AT_ONCE = 5
# longer than zebra holds a write that somebody undoes
RESTED = 12


def test_bgpd_behind_changes():
    """The other node leaves the segment and comes back some times in a short time,
    then bgpd of the DF starts again. Each time the filters that are needed are there
    at once, and the DF opens behind them: what the host sends through the other leaf
    never comes back."""
    tgen = _whole()
    leaf = tgen.gears["leaf1"]
    took = []

    def _change(change, want):
        began = time.monotonic()
        change(tgen, "leaf2", "bond")
        filters_are(leaf, want)
        took.append(round(time.monotonic() - began, 1))

    for _ in range(6):
        _change(port_down, OF_LONE_DF)
        _change(port_up, OF_DF)
    settled(tgen)
    time.sleep(RESTED)
    site = Stream(tgen, ES_LEAVES, via="leaf2")
    try:
        stop_router_daemons(tgen, "leaf1", ["bgpd"])
        time.sleep(1)
        start_router_daemons(tgen, "leaf1", ["bgpd"])
        settled(tgen)
        state_is(leaf, ENFORCED)
    finally:
        site.stop()
    assert not site.through("leaf1"), "what hm sent came back through leaf1: %s" % (
        site.came("leaf1")
    )
    assert max(took) < AT_ONCE, "seconds until the filters of each change: %s" % took


def _told_alone(leaf):
    "Whether leaf's bgpd told zebra that no other node is at the segment."
    evis = leaf.vtysh_cmd("show bgp l2vpn evpn es-evi json detail", isjson=True)
    told = [
        evi.get("election", {}).get("toldAlone") for evi in evis if evi["esi"] == ESI
    ]
    return bool(told) and all(told)


def _alone(tgen):
    "leaf1's port is down, and leaf2 knows that nobody else is there."
    leaf = tgen.gears["leaf2"]
    port_down(tgen, "leaf1", "bond")
    filters_are(leaf, OF_LONE_DF)
    topotest.expect_within(
        lambda: _told_alone(leaf), True, SOON, "leaf2 says that it is alone"
    )


def _stay(leaf, want):
    return lambda: None if filters(leaf) == want else filters(leaf)


class Group:
    """leaf4 goes on sending broadcast to leaf2 without a route of it, as with a
    multicast group in the underlay. The flood entries of the VNI are zebra's, and the
    one to leaf2 goes with that route: the device takes an entry of the broadcast
    address itself in front of them, and zebra has none of those."""

    def __init__(self, tgen):
        self.leaf = tgen.gears["leaf4"]
        self.row = "%s dev vxlan0 src_vni 100 dst %s self" % (BROADCAST, vtep("leaf2"))
        self.leaf.cmd_raises("bridge fdb append %s permanent" % self.row)

    def stop(self):
        self.leaf.cmd_raises("bridge fdb del %s" % self.row)


@pytest.mark.parametrize("graceful", [False, True], ids=["plain", "graceful"])
def test_bgpd_of_the_last_node_in_service(graceful):
    """The other node's port is down when bgpd of leaf2 ends. leaf2 goes on as the DF,
    with graceful restart or without, and what reaches it by a multicast group is let
    out all the time."""
    tgen = _whole()
    leaf = tgen.gears["leaf2"]
    if graceful:
        _restarter(tgen, leaf)
    try:
        _alone(tgen)
        group, stream = Group(tgen), None
        try:
            stream = Stream(tgen, ES_LEAVES)
            kill_router_daemons(tgen, "leaf2", ["bgpd"], save_config=False)
            try:
                # the end of a session that is not kept closes within that time
                holds(_stay(leaf, OF_LONE_DF), seconds=SOON)
            finally:
                start_router_daemons(tgen, "leaf2", ["bgpd"])
            # also while the new bgpd has not said a word
            holds(_stay(leaf, OF_LONE_DF), seconds=DF_DELAY + 5)
            topotest.expect_within(
                lambda: _told_alone(leaf), True, START, "leaf2 is alone again"
            )
        finally:
            if stream:
                stream.stop()
            group.stop()
    finally:
        port_up(tgen, "leaf1", "bond")
        settled(tgen)
        if graceful:
            _no_restarter(tgen, leaf)
    lost, doubled = stream.lost_and_doubled()
    assert doubled == 0
    assert lost == 0 if graceful else lost < 0.5, "%.2f s lost" % lost


def test_the_other_node_goes_behind_the_end_of_bgpd():
    """leaf1's port goes down 3 s behind the end of leaf2's bgpd. leaf2 had another node
    when bgpd ended, and nobody tells it that this one went: it stays closed."""
    tgen = _whole()
    leaf = tgen.gears["leaf2"]
    try:
        kill_router_daemons(tgen, "leaf2", ["bgpd"], save_config=False)
        try:
            filters_are(leaf, OF_LONE_CLOSED)
            time.sleep(3)
            port_down(tgen, "leaf1", "bond")
            holds(_stay(leaf, OF_LONE_CLOSED), seconds=SOON)
        finally:
            start_router_daemons(tgen, "leaf2", ["bgpd"])
        filters_are(leaf, OF_LONE_DF, START)
    finally:
        port_up(tgen, "leaf1", "bond")
        settled(tgen)
    state_is(leaf, ENFORCED)


@pytest.mark.parametrize("back", (True, False), ids=("bgpd-comes", "bgpd-stays-away"))
def test_another_node_comes_while_bgpd_is_away(back):
    """leaf2 was alone and has no bgpd to hear that leaf1 came. A new bgpd hears it and
    closes leaf2. Without one leaf2 closes when its time is over, here 20 s."""
    tgen = _whole()
    leaf = tgen.gears["leaf2"]
    keep = {"rib-stale-time": 120 if back else 20}
    stale_time = INSTANCES + "/graceful-restart/rib-stale-time"
    started = False
    edit_ok(
        leaf,
        "merge",
        "/frr-bgp:bgp",
        {"frr-bgp:bgp": {"all-instances": {"graceful-restart": keep}}},
    )
    try:
        _alone(tgen)
        kill_router_daemons(tgen, "leaf2", ["bgpd"], save_config=False)
        ended = time.monotonic()
        port_up(tgen, "leaf1", "bond")
        filters_are(tgen.gears["leaf1"], OF_LONE_DF, START)
        if back:
            start_router_daemons(tgen, "leaf2", ["bgpd"])
            started = True
            topotest.expect_within(
                lambda: NON_DF_DROP in filters(leaf), True, START, "leaf2 closes"
            )
            assert time.monotonic() - ended < 100, "its time was over, not its word"
        else:
            topotest.expect_within(
                lambda: filters(leaf), OF_LONE_CLOSED, 20 + SOON, "leaf2 closes"
            )
            assert time.monotonic() - ended > 18, "it closed before its time"
    finally:
        if not started:
            start_router_daemons(tgen, "leaf2", ["bgpd"])
        port_up(tgen, "leaf1", "bond")
        edit_ok(leaf, "remove", stale_time)
        settled(tgen)
    state_is(leaf, ENFORCED)


def _the_other_node(leaf):
    "The one node beside leaf that its zebra has for the segment."
    vteps = evpn_zebra_es(leaf, ESI).get("vteps", [])
    return vteps[0] if len(vteps) == 1 else {}


def _bgpd_has_the_es_route(leaf):
    found = leaf.vtysh_cmd("show bgp l2vpn evpn es %s json" % ESI, isjson=True)
    return any("esr" in vtep.get("flags", []) for vtep in found.get("vteps", []))


def test_the_next_hop_while_bgpd_waits(spine_started):
    """bgpd of leaf1 starts again gracefully and the spine's End-of-RIB is late: it
    knows leaf2's ES route and does not know yet whether leaf2 is a next hop.
    zebra keeps the one it has, and the new one is said when the wait ends."""
    tgen = _whole()
    leaf, spine = tgen.gears["leaf1"], tgen.gears["spine"]

    def _next_hop_there():
        other = _the_other_node(leaf)
        return None if "nexthopId" in other else "leaf1: no next hop: %s" % other

    _restarter(tgen, leaf)
    _end_of_rib(spine, False)
    assert _next_hop_there() is None
    before = _the_other_node(leaf)
    try:
        kill_router_daemons(tgen, "leaf1", ["bgpd"], save_config=False)
        assert _next_hop_there() is None, "it went with bgpd"
        start_router_daemons(tgen, "leaf1", ["bgpd"])
        topotest.expect_within(
            lambda: _bgpd_has_the_es_route(leaf), True, START, "leaf1: the ES route"
        )
        assert _evpn_waits(leaf), "leaf1: bgpd does not wait"
        holds(_next_hop_there, seconds=10)
        assert _evpn_waits(leaf), "leaf1: the wait was over meanwhile"
        assert _the_other_node(leaf) == before
        _end_of_rib(spine, True)
        topotest.expect_within(
            lambda: _evpn_waits(leaf), False, 20, "leaf1: the end of the wait"
        )
        holds(_next_hop_there, seconds=5)
    finally:
        _end_of_rib(spine, True)
        _no_restarter(tgen, leaf)
    assert _the_other_node(leaf) == before


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
