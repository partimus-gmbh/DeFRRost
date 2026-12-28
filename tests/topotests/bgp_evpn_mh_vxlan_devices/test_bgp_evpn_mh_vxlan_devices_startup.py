#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A leaf that is new gives its hosts the ports of its segments once it has the
first routes of the others: "evpn mh startup-delay" is the longest wait for them.

leaf2 boots: its daemons are gone, its bridges, VXLAN devices and bonds are made
anew. Its link to the others, leaf2-eth0, comes up when a test says so, and before
that no session can come up. The host's two links are a bond, with LACP or
active-backup. The segment is all-active, single-active or port-active.
"""

import functools
import json
import os
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest  # noqa: E402
from lib.common_config import (  # noqa: E402
    kill_router_daemons,
    start_router_daemons,
)
from lib.evpn import evpn_bgp_es, evpn_zebra_es  # noqa: E402
from lib.evpn_segment import segment_path  # noqa: E402
from lib.mgmt_edit import config, config_loads_ok, edit_ok, vtysh_ok  # noqa: E402
from lib.topogen import get_topogen  # noqa: E402

from mh_devices_common import (  # noqa: E402
    ES_IF,
    ES_LEAVES,
    ESI,
    LEAVES,
    build,
    clear,
    converged,
    running,
    start,
    stop,
    vtep,
)
from mh_host_common import (  # noqa: E402
    HOST_BOND,
    bond,
    host_bond,
    told,
    traffic,
)
from mh_port_down_common import (  # noqa: E402
    AT_ONCE_S,
    OPEN,
    is_now,
    link,
    member,
    reasons,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

START = "startup-delay"
NO_UPLINK = "uplinks-down"
HELD = ((False, 1), [START])
CUT_OFF = ((False, 1), [NO_UPLINK])
# far longer than the routes need, and one that a test can wait for
LONG = 120
SHORT = 15
UPLINK = "leaf2-eth0"
BGP = "/frr-vrf:vrf[name='default']/frr-bgp:bgp"
NEIGHBOR = BGP + "/neighbor[address='%s']"
PREFERENCE = {"leaf1": 50000, "leaf2": 40000}


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, "external")
    for name in LEAVES:
        config_loads_ok(get_topogen().gears[name])


def teardown_module(_mod):
    stop()


@pytest.fixture(scope="module", params=["active-backup", "802.3ad"])
def mode(request):
    running()
    host_bond(request.param)
    return request.param


@pytest.fixture
def leaf(mode):  # pylint: disable=unused-argument
    "leaf2 as it serves, with a long delay and without uplinks that count."
    node = running().gears["leaf2"]
    _uplink(node, "up")
    _delay(node, LONG)
    is_now(node, OPEN, 60)
    converged(running())
    yield node
    _uplink(node, "up")
    _uplink_counts(node, False)


#
# what the tests do
#


def _uplink(node, state):
    node.cmd_raises("ip link set %s %s" % (UPLINK, state))


def _uplink_counts(node, on):
    line = "%sevpn mh uplink" % ("" if on else "no ")
    status, out, err = node.net.cmd_status(
        "vtysh -c 'configure terminal' -c 'interface %s' -c '%s'" % (UPLINK, line),
        warn=False,
    )
    vtysh_ok(node, line, status, out + err)


def _second_uplink(node):
    "uplink0 is good, and leads nowhere."
    config(node, "configure terminal\ninterface uplink0\n evpn mh uplink\n")
    node.cmd_raises("ip link set far0 up")
    node.cmd_raises("ip link set uplink0 up")


def _no_second_uplink(node):
    "An uplink that is configured and is not there counts as one without a link."
    config(node, "configure terminal\ninterface uplink0\n no evpn mh uplink\n")
    node.cmd_raises("ip link del uplink0 || true")


def _delay(node, seconds):
    config(node, "configure terminal\nevpn mh startup-delay %d\n" % seconds)


def _kill(node, *daemons):
    "What is configured now is in the file that a daemon reads at its start."
    node.vtysh_cmd("write memory")
    kill_router_daemons(get_topogen(), node.name, list(daemons), save_config=False)


def _start(node, *daemons):
    failed = start_router_daemons(get_topogen(), node.name, list(daemons))
    assert not failed, failed


def _devices_anew(node, mode):
    clear(node)
    node.cmd_raises("ip link del %s" % ES_IF)
    node.cmd_raises("ip link add %s type bond miimon 100" % ES_IF)
    bond(node, ES_IF, [member(node)], mode)
    build(node, "external")


def _boots(node, mode, *daemons):
    "The node is new, and hears nobody until its link is up."
    _kill(node, *{"zebra", "bgpd", *daemons})
    _uplink(node, "down")
    _devices_anew(node, mode)
    _start(node, *(daemons or ("zebra", "bgpd")))


def _host_uses_leaf2(mode):
    "An active-backup host sends by leaf2 alone, one with LACP by both."
    if mode == "active-backup":
        running().gears["hm"].cmd_raises(
            "ip link set %s type bond active_slave hm-eth1" % HOST_BOND
        )


def _flags(leaf_name="leaf2"):
    es = evpn_zebra_es(running().gears[leaf_name], ESI)
    return "operUp" in es.get("flags", [])


def _peers_at(name):
    es = evpn_zebra_es(running().gears[name], ESI)
    return [v.get("vtep") for v in es.get("vteps", [])]


def _entry_mode(name, es_mode):
    entry = {
        "name": ES_IF,
        "esi": ESI,
        "interface": ES_IF,
        "mode": es_mode,
        "df-election": {"preference": PREFERENCE[name]},
    }
    data = {"frr-services:ethernet-segment": [entry]}
    edit_ok(running().gears[name], "replace", segment_path(ES_IF), data)


def _says(node):
    shown = json.loads(node.vtysh_cmd("show evpn json"))
    return shown.get("startupHold"), shown.get("firstRoutes")


def _knows_h3(node):
    h3 = running().gears["h3"]
    address = json.loads(h3.cmd_raises("ip -j link show h3-eth0"))[0]["address"]
    fdb = json.loads(node.cmd_raises("bridge -j fdb show dev vxlan100"))
    return any(r["mac"] == address and r.get("dst") for r in fdb)


def _stays(node, want, seconds):
    "It is so for as long, by the kernel and by zebra."
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        now = link(node), reasons(node)
        assert now == want, now
        topotest.sleep(0.5, "the port has to stay as it is")


#
# a node that is new
#


@pytest.mark.parametrize(
    "daemons", [["zebra", "bgpd"], ["mgmtd", "zebra", "bgpd"]], ids="+".join
)
def test_a_node_that_boots(mode, leaf, daemons, record_property):
    """The port is held until the first routes are in, and when it goes up the
    kernel knows a host behind leaf3. With a new mgmtd the first configuration of
    each daemon is empty, and the segments and the neighbors come behind it."""
    _boots(leaf, mode, *daemons)
    is_now(leaf, HELD, 60)
    assert not _flags(), "a port that is held is announced"
    assert _says(leaf) == (True, "awaited")
    _stays(leaf, HELD, 5)
    speaker = running().gears["h3"].popen(["ping", "-i", "0.2", "10.1.0.51"])
    seen = {}

    def _open():
        up = link(leaf)[0]
        if up and not seen:
            seen["knows"] = _knows_h3(leaf)
        return up

    try:
        begin = time.monotonic()
        _uplink(leaf, "up")
        topotest.run_and_expect(_open, True, count=600, wait=0.1)
        record_property("the port opens behind the link, s", time.monotonic() - begin)
    finally:
        speaker.terminate()
    assert seen == {"knows": True}, "the port is open before the routes are there"
    is_now(leaf, OPEN, AT_ONCE_S)
    assert _says(leaf) == (False, "in")
    converged(running())


def test_what_the_host_loses_at_a_boot(mode, leaf, record_property):
    """The host sends while leaf2 comes back. Its frames go by leaf1 until leaf2
    can pass them on."""
    hm = running().gears["hm"]
    _boots(leaf, mode)
    is_now(leaf, HELD, 60)

    def _returns():
        _uplink(leaf, "up")
        is_now(leaf, OPEN, 60)
        if mode == "active-backup":
            topotest.expect_within(
                lambda: "hm-eth1"
                in hm.cmd_raises("cat /proc/net/bonding/%s" % HOST_BOND)
                and hm.cmd_raises(
                    "ip link set %s type bond active_slave hm-eth1 2>/dev/null && echo ok || true"
                    % HOST_BOND
                ).strip(),
                "ok",
                10,
                "the host uses its link to leaf2",
            )

    got = traffic(25, _returns, ["leaf1"])
    record_property("the node returns", str(got))
    for what in ("broadcast", "unicast"):
        assert got[what]["lost"] < 100, (what, got)
        assert got[what]["twice"] == 0, (what, got)


def test_no_word_until_the_limit(mode, leaf):
    "No session comes up: the port opens when the time is over, and not before."
    _delay(leaf, SHORT)
    _boots(leaf, mode)
    is_now(leaf, HELD, 60)
    begin = time.monotonic()
    is_now(leaf, OPEN, SHORT + 10)
    assert time.monotonic() - begin > SHORT - 8
    # and what comes later changes nothing
    got = told(leaf, lambda: (_uplink(leaf, "up"), converged(running())))
    assert got == {"down": 0, "up": 0}


@pytest.mark.parametrize(
    "delay, defer", [(LONG, 25), (SHORT, 60)], ids=["the-table", "the-delay"]
)
def test_an_evpn_neighbor_is_gone(mode, leaf, delay, defer, record_property):
    """leaf2 restarts gracefully by its configuration, and one of its neighbors never
    comes. Its table holds all routes back until that wait is over: the port opens
    then, or when the delay is over."""
    restart = {"mode": "restarter", "select-defer-time": defer}
    gone = {"address": "192.0.2.9", "remote-as": 65000}
    _delay(leaf, delay)
    edit_ok(leaf, "merge", BGP, {"frr-bgp:bgp": {"graceful-restart": restart}})
    edit_ok(leaf, "merge", BGP, {"frr-bgp:bgp": {"neighbor": [gone]}})
    try:
        _boots(leaf, mode)
        begin = time.monotonic()
        _uplink(leaf, "up")
        is_now(leaf, HELD, 60)
        topotest.expect_within(
            lambda: evpn_bgp_es(leaf, ESI).get("election", {}).get("tableWaits"),
            True,
            10,
            "bgpd says that its table waits",
        )
        # a neighbor without a session has 10 s where no table waits
        _stays(leaf, HELD, 12 - (time.monotonic() - begin))
        is_now(leaf, OPEN, 60)
        opened = time.monotonic() - begin
        record_property("the port opens, s", opened)
        if delay == LONG:
            assert defer - 5 < opened < defer + 10
            assert _says(leaf) == (False, "in")
            assert _knows_flood(leaf)
        else:
            assert opened < delay + 10
            assert _says(leaf) == (False, "awaited")
    finally:
        edit_ok(leaf, "remove", BGP + "/graceful-restart")
        edit_ok(leaf, "remove", NEIGHBOR % gone["address"])


def test_bgpd_never_starts(mode, leaf):
    _delay(leaf, SHORT)
    _boots(leaf, mode, "zebra")
    try:
        is_now(leaf, HELD, 60)
        assert _says(leaf) == (True, "unknown")
        is_now(leaf, OPEN, SHORT + 10)
    finally:
        _start(leaf, "bgpd")


def test_a_node_without_a_neighbor(mode, leaf):
    "There is nobody to hear anything from, so the port does not wait."
    neighbors = [vtep(name) for name in LEAVES if name != leaf.name]
    for address in neighbors:
        edit_ok(leaf, "delete", NEIGHBOR % address)
    try:
        _boots(leaf, mode)
        is_now(leaf, OPEN, 60)
        assert _says(leaf) == (False, "no-neighbor")
    finally:
        for address in neighbors:
            entry = {"address": address, "remote-as": 65000}
            edit_ok(leaf, "merge", NEIGHBOR % address, {"frr-bgp:neighbor": [entry]})


def test_the_last_range_goes(mode, leaf):
    """The node has a range of neighbors alone, and none comes: the port waits. Then
    the range goes too, and there is nobody to wait for."""
    neighbors = [vtep(name) for name in LEAVES if name != leaf.name]
    for address in neighbors:
        edit_ok(leaf, "delete", NEIGHBOR % address)
    group = {"name": "far", "remote-as": 65000}
    of_group = {"prefix": "192.0.2.0/24", "group": "far"}
    try:
        edit_ok(leaf, "merge", BGP, {"frr-bgp:bgp": {"group": [group]}})
        edit_ok(
            leaf,
            "merge",
            BGP,
            {"frr-bgp:bgp": {"dynamic-neighbors": {"range": [of_group]}}},
        )
        _boots(leaf, mode)
        is_now(leaf, HELD, 60)
        _stays(leaf, HELD, 5)
        assert _says(leaf) == (True, "awaited")
        edit_ok(leaf, "delete", BGP + "/dynamic-neighbors")
        is_now(leaf, OPEN, AT_ONCE_S)
        assert _says(leaf) == (False, "no-neighbor")
    finally:
        for path in ("/dynamic-neighbors", "/group[name='far']"):
            edit_ok(leaf, "remove", BGP + path)
        for address in neighbors:
            entry = {"address": address, "remote-as": 65000}
            edit_ok(leaf, "merge", NEIGHBOR % address, {"frr-bgp:neighbor": [entry]})


def test_without_a_delay(mode, leaf):
    "0: no port is ever held for the start."
    _delay(leaf, 0)
    _kill(leaf, "zebra", "bgpd")
    _uplink(leaf, "down")
    _devices_anew(leaf, mode)
    got = told(
        leaf, lambda: (_start(leaf, "zebra", "bgpd"), _stays_open_from_the_start(leaf))
    )
    assert got == {"down": 0, "up": 0}


def test_a_delay_that_comes_behind_the_segments(mode, leaf):
    """zebra alone starts on a node that is new. mgmtd has the segments for it at
    once, and the delay of 0 is a line of the stored file that comes later: the
    default does not hold the port meanwhile."""
    _delay(leaf, 0)
    _kill(leaf, "zebra")
    _uplink(leaf, "down")
    _devices_anew(leaf, mode)
    got = told(leaf, lambda: (_start(leaf, "zebra"), _stays_open_from_the_start(leaf)))
    assert got == {"down": 0, "up": 0}


def _stays_open_from_the_start(node):
    is_now(node, OPEN, 60)
    topotest.expect_within(
        lambda: _says(node)[0], False, 60, "zebra has read its configuration"
    )
    _stays(node, OPEN, 5)


def test_the_delay_is_changed_meanwhile(mode, leaf):
    "It counts from the same moment, and 0 ends the hold at once."
    _boots(leaf, mode)
    is_now(leaf, HELD, 60)
    _delay(leaf, LONG * 2)
    _stays(leaf, HELD, 2)
    _delay(leaf, 0)
    is_now(leaf, OPEN, AT_ONCE_S)


#
# a daemon that is new
#


@pytest.mark.parametrize(
    "daemons",
    [["zebra"], ["bgpd"], ["zebra", "bgpd"], ["mgmtd", "zebra", "bgpd"]],
    ids="+".join,
)
def test_a_daemon_that_is_new(mode, leaf, daemons, record_property):
    """The kernel goes on forwarding: the port stays as it is, also while no
    neighbor is there to hear anything from."""

    def _anew():
        _kill(leaf, *daemons)
        _start(leaf, *daemons)
        is_now(leaf, OPEN, 60)

    _host_uses_leaf2(mode)
    got = told(leaf, lambda: record_property("lost", str(traffic(25, _anew))))
    assert got == {"down": 0, "up": 0}

    _uplink(leaf, "down")
    got = told(leaf, lambda: (_anew(), _stays(leaf, OPEN, 5)))
    assert got == {"down": 0, "up": 0}


def test_an_end_in_order(mode, leaf, record_property):
    "All daemons end and start again: what the host loses is written down only."

    def _anew():
        leaf.vtysh_cmd("write memory")
        leaf.stop()
        leaf.start()
        is_now(leaf, OPEN, 60)

    _host_uses_leaf2(mode)
    record_property("lost", str(traffic(40, _anew)))
    converged(running())


@pytest.mark.parametrize("daemon", ["zebra", "bgpd"])
def test_a_daemon_dies_in_the_hold(mode, leaf, daemon):
    "The port stays down until the routes are in."
    _boots(leaf, mode)
    is_now(leaf, HELD, 60)

    def _anew():
        _kill(leaf, daemon)
        _start(leaf, daemon)
        is_now(leaf, HELD, 60)
        _stays(leaf, HELD, 3)

    got = told(leaf, _anew)
    assert got["up"] == 0, got
    _uplink(leaf, "up")
    is_now(leaf, OPEN, 60)
    assert _says(leaf) == (False, "in")


def test_the_neighbors_go(leaf):
    "A node that serves goes on when bgpd loses its last session."
    _uplink(leaf, "down")
    topotest.expect_within(
        lambda: _says(leaf), (False, "awaited"), 60, "bgpd has no neighbor any more"
    )
    _stays(leaf, OPEN, 3)


#
# the uplinks
#


def test_the_uplinks_return(leaf, record_property):
    "The port follows the routes and not the link."
    _uplink_counts(leaf, True)
    leaf.cmd_raises("ip link add uplink0 type veth peer name far0")
    try:
        _uplink(leaf, "down")
        is_now(leaf, CUT_OFF, AT_ONCE_S)
        # one that leads nowhere
        _second_uplink(leaf)
        is_now(leaf, HELD, AT_ONCE_S)
        _stays(leaf, HELD, 5)
        begin = time.monotonic()
        _uplink(leaf, "up")
        is_now(leaf, OPEN, 60)
        record_property("the port opens behind the uplink, s", time.monotonic() - begin)
        assert _knows_flood(leaf)
    finally:
        _no_second_uplink(leaf)


def test_the_word_goes_behind_the_routes(leaf, record_property):
    """The uplink is back before the sessions are over: the answer for an address
    brings the neighbor back, and takes up the routes that go there. zebra hears of
    the routes first, and then that they are in."""
    path = os.path.join(leaf.gearlogdir, "zebra.log")

    def _sessions():
        shown = json.loads(leaf.vtysh_cmd("show bgp neighbors json"))
        return {
            address: shown[address]["connectionsEstablished"]
            for address in shown
            if address.count(".") == 3
        }

    _uplink_counts(leaf, True)
    sessions = _sessions()
    _uplink(leaf, "down")
    is_now(leaf, CUT_OFF, AT_ONCE_S)
    topotest.expect_within(
        lambda: _says(leaf)[1], "awaited", 5, "no neighbor can be reached"
    )
    with open(path, encoding="utf-8") as log:
        log.seek(0, os.SEEK_END)
        _uplink(leaf, "up")
        is_now(leaf, OPEN, 60)
        lines = log.readlines()
    assert _sessions() == sessions, "a session is another one, so this shows nothing"
    heard = [
        "in" if "Rx first routes: in" in line else "route"
        for line in lines
        if "Rx first routes: in" in line or "Recv VTEP ADD" in line
    ]
    record_property("what zebra hears", " ".join(heard))
    assert "route" in heard, "no route was taken up again"
    assert heard.index("route") < heard.index("in"), heard


def _knows_flood(node):
    fdb = json.loads(node.cmd_raises("bridge -j fdb show dev vxlan100"))
    return any(r["mac"] == "00:00:00:00:00:00" and r.get("dst") for r in fdb)


def test_the_time_begins_with_the_return(leaf):
    _delay(leaf, SHORT)
    _uplink_counts(leaf, True)
    leaf.cmd_raises("ip link add uplink0 type veth peer name far0")
    try:
        _uplink(leaf, "down")
        is_now(leaf, CUT_OFF, AT_ONCE_S)
        _stays(leaf, CUT_OFF, 5)
        _second_uplink(leaf)
        is_now(leaf, HELD, AT_ONCE_S)
        begin = time.monotonic()
        is_now(leaf, OPEN, SHORT + 10)
        assert time.monotonic() - begin > SHORT - 3
    finally:
        _no_second_uplink(leaf)


def test_what_the_host_loses_with_the_uplinks(mode, leaf, record_property):
    "The uplinks go and come back while the host sends."
    _uplink_counts(leaf, True)
    _host_uses_leaf2(mode)

    def _flap():
        _uplink(leaf, "down")
        is_now(leaf, CUT_OFF, AT_ONCE_S)
        topotest.sleep(12, "the sessions are over")
        _uplink(leaf, "up")
        is_now(leaf, OPEN, 60)

    got = traffic(35, _flap)
    record_property("the uplinks go and return", str(got))
    for what in ("broadcast", "unicast"):
        assert got[what]["lost"] < 1500, (what, got)
        assert got[what]["twice"] == 0, (what, got)


#
# beside other reasons, and the other modes
#


def test_a_shutdown_meanwhile(mode, leaf):
    "The operator's word stands behind the hold."
    _boots(leaf, mode)
    is_now(leaf, HELD, 60)
    name = member(leaf)
    config(leaf, "configure terminal\ninterface %s\n shutdown\n" % name)
    try:
        is_now(leaf, ((False, 1), ["shutdown", START]), AT_ONCE_S)
        _uplink(leaf, "up")
        is_now(leaf, ((False, 0), []), 60)
    finally:
        config(leaf, "configure terminal\ninterface %s\n no shutdown\n" % name)
    is_now(leaf, OPEN, AT_ONCE_S)


@pytest.mark.parametrize("es_mode", ["single-active", "port-active"])
def test_a_segment_with_one_open_node(mode, leaf, es_mode):
    """leaf2 would be elected as soon as it is announced: it is not before it has
    the routes, and leaf1 serves until then."""
    PREFERENCE.update(leaf1=30000)
    try:
        for name in ES_LEAVES:
            _entry_mode(name, es_mode)
        _boots(leaf, mode)
        topotest.expect_within(
            lambda: (link(leaf)[0], START in reasons(leaf)), (False, True), 60, "held"
        )
        topotest.expect_within(
            functools.partial(_peers_at, "leaf1"), [], 60, "leaf2 is not announced"
        )
        _uplink(leaf, "up")
        topotest.expect_within(
            functools.partial(_peers_at, "leaf1"),
            [vtep("leaf2")],
            60,
            "leaf2 is announced",
        )
        is_now(leaf, OPEN, 60)
        topotest.expect_within(_flags, True, 60, "the segment is up")
    finally:
        PREFERENCE.update(leaf1=50000)
        for name in ES_LEAVES:
            _entry_mode(name, "all-active")


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
