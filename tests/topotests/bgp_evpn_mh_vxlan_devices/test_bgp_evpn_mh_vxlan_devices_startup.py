#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A leaf that is new gives its hosts the ports of its segments once it has the
first routes of the others: "evpn mh startup-delay" is the longest wait for them.
LACP tells the host to use its other links meanwhile, and the links stay up.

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
from lib.evpn import evpn_bgp_es, evpn_zebra_es  # noqa: E402
from lib.evpn_segment import segment_path  # noqa: E402
from lib.mgmt_edit import config, config_loads_ok, edit_ok  # noqa: E402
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
from mh_df_common import role  # noqa: E402
from mh_host_common import (  # noqa: E402
    HOST_BOND,
    Turns,
    bond,
    flows_to_host,
    once_opened,
    told,
    traffic,
)
from mh_leaf_common import (  # noqa: E402
    ADMIN_DOWN,
    LONG,
    MODES,
    NO_UPLINK,
    ON,
    OTHER_SERVES,
    PREFERENCE,
    SHORT,
    START,
    bond_mode,
    entry_mode,
    host_and_hold,
    host_uses_leaf2,
    kill,
    knows_h3,
    leaf2_serves,
    no_second_uplink,
    off,
    out_of_sync,
    port_is,
    port_stays,
    says,
    second_uplink,
    set_delay,
    set_uplink,
    signs,
    start_again,
    stays,
    uplink_counts,
)
from mh_port_down_common import (  # noqa: E402
    AT_ONCE_S,
    DOWN,
    OPEN,
    is_now,
    link,
    member,
    reasons,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

# of one flow, while its leaf or the link to it is away
FLOW_LOST_MS = 500
# LACP agrees within 3 s of the link, and the first frame behind it is up to a second late
DARK_MS = 4000
# in s, for a neighbor without a session where another one passes routes on, or without a route
NO_SESSION = 10
# neighbors that nobody has: in the network of the uplink, so that there is a route, and in none
GONE = "10.0.0.9"
NO_ROUTE = "192.0.2.9"
BGP = "/frr-vrf:vrf[name='default']/frr-bgp:bgp"
NEIGHBOR = BGP + "/neighbor[address='%s']"
# a second port of leaf2 and its segment, and another segment for the first port
ES_IF_2 = "hostbond2"
ESI_2 = "03:44:38:39:ff:ff:01:00:00:02"
ESI_3 = "03:44:38:39:ff:ff:01:00:00:03"


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, "external")
    for name in LEAVES:
        config_loads_ok(get_topogen().gears[name])


def teardown_module(_mod):
    stop()


@pytest.fixture(scope="module", params=MODES)
def mode(request):
    host_and_hold(request.param)
    return request.param


@pytest.fixture
def leaf(mode):  # pylint: disable=unused-argument
    "leaf2 as it serves, with a long delay and without uplinks that count."
    node = running().gears["leaf2"]
    set_uplink(node, "up")
    set_delay(node, LONG)
    port_is(node, ON, 60)
    converged(running())
    yield node
    set_uplink(node, "up")
    uplink_counts(node, False)


def needs_a_hold(mode):
    if mode == "active-backup":
        pytest.skip("nobody can tell this host to keep off, so its port is not held")


#
# what the tests do
#


def _devices_anew(node, mode):
    clear(node)
    node.cmd_raises("ip link del %s" % ES_IF)
    node.cmd_raises("ip link add %s type bond miimon 100" % ES_IF)
    bond(node, ES_IF, [member(node)], bond_mode(mode))
    build(node, "external")


def _is_cut_off(node, mode, *daemons):
    "The devices are those of a node that boots, no daemon has seen them."
    kill(node, *{"zebra", "bgpd", *daemons})
    set_uplink(node, "down")
    _devices_anew(node, mode)


def _boots(node, mode, *daemons):
    "The node is new, and hears nobody until its link is up."
    _is_cut_off(node, mode, *daemons)
    start_again(node, *(daemons or ("zebra", "bgpd")))


def _flags(leaf_name="leaf2"):
    es = evpn_zebra_es(running().gears[leaf_name], ESI)
    return "operUp" in es.get("flags", [])


def _peers_at(name):
    es = evpn_zebra_es(running().gears[name], ESI)
    return [v.get("vtep") for v in es.get("vteps", [])]


#
# a node that is new
#


@pytest.mark.parametrize(
    "daemons", [["zebra", "bgpd"], ["mgmtd", "zebra", "bgpd"]], ids="+".join
)
def test_a_node_that_boots(mode, leaf, daemons, record_property):
    """The host is kept off until the first routes are in, and when it is let in the
    kernel knows a host behind leaf3. With a new mgmtd the first configuration of
    each daemon is empty, and the segments and the neighbors come behind it."""
    _boots(leaf, mode, *daemons)
    port_is(leaf, off(mode, START), 60)
    if mode == "active-backup":
        port_stays(leaf, ON, 5)
        set_uplink(leaf, "up")
        converged(running())
        return
    assert not _flags(), "a port that is held is announced"
    assert says(leaf) == (True, "awaited")
    port_stays(leaf, off(mode, START), 5)
    speaker = running().gears["h3"].popen(["ping", "-i", "0.2", "10.1.0.51"])
    seen = {}

    def _open():
        up = link(leaf)[0] and not out_of_sync(leaf)
        if up and not seen:
            seen["knows"] = knows_h3(leaf)
        return up

    try:
        begin = time.monotonic()
        set_uplink(leaf, "up")
        topotest.run_and_expect(_open, True, count=600, wait=0.1)
        record_property("the port opens behind the link, s", time.monotonic() - begin)
    finally:
        speaker.terminate()
    assert seen == {"knows": True}, "the port is open before the routes are there"
    port_is(leaf, ON, AT_ONCE_S)
    assert says(leaf) == (False, "in")
    converged(running())


def test_what_the_host_loses_at_a_boot(mode, leaf, record_property):
    """The host sends while leaf2 comes back. Its frames go by leaf1 until leaf2
    can pass them on."""
    hm = running().gears["hm"]
    _boots(leaf, mode)
    port_is(leaf, off(mode, START), 60)

    def _returns():
        set_uplink(leaf, "up")
        port_is(leaf, ON, 60)
        topotest.expect_within(
            lambda: says(leaf), (False, "in"), 60, "the first routes are in"
        )
        if mode != "802.3ad":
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


@pytest.mark.parametrize("what", ["boot", "link"])
def test_what_the_host_gets(mode, leaf, what, record_property):
    """h3 behind leaf3 sends to the host while leaf2 boots, or its link to the host is
    away and returns. A flow that went by leaf2 goes by leaf1 until the host takes frames
    from leaf2 again: with LACP that is later than the link is up. The host can send by
    leaf2 before that, and leaf1 gives none of these frames back to it."""
    if mode != "802.3ad":
        pytest.skip("a host with active-backup takes frames from one link alone")

    def _anew():
        if what == "boot":
            _boots(leaf, mode)
            set_uplink(leaf, "up")
        else:
            leaf.cmd_raises("ip link set %s down" % member(leaf))
            topotest.sleep(3, "the flows go by leaf1")
            leaf.cmd_raises("ip link set %s up" % member(leaf))
        port_is(leaf, ON, 60)

    got, own = flows_to_host(30 if what == "boot" else 15, _anew)
    record_property("flows", str(got))
    record_property("back", str(own))
    moved = {n: flow for n, flow in got.items() if flow["by"] == ["leaf2"]}
    assert moved, "no flow went by leaf2, so the case says nothing: %s" % got
    late = {n: flow for n, flow in got.items() if flow["lost"] > FLOW_LOST_MS}
    assert not late, "the flows that lost more than %d ms" % FLOW_LOST_MS
    assert not own, "%d frames of the host came back to it" % len(own)


@pytest.mark.parametrize("ends", ["time", "bypass", "mode"])
def test_a_host_without_lacp(mode, leaf, ends):
    """The bond of leaf2 speaks LACP and nobody answers. The segment is announced 10 s
    after the link came up, and at once with bypass or in another mode."""
    if mode != "802.3ad":
        pytest.skip("the bond of leaf2 speaks no LACP")
    hm = running().gears["hm"]
    bypass = "configure terminal\ninterface %s\n %sevpn mh bypass\n"

    def _up():
        es = evpn_zebra_es(leaf, ESI)
        return "operUp" in es.get("flags", []), es.get("waitsForLacp", False)

    leaf.cmd_raises("ip link set %s down" % member(leaf))
    hm.cmd_raises("ip link set hm-eth1 nomaster")
    hm.cmd_raises("ip link set hm-eth1 up")
    try:
        topotest.expect_within(_up, (False, False), 10, "the port has no link")
        leaf.cmd_raises("ip link set %s up" % member(leaf))
        begin = time.monotonic()
        topotest.expect_within(_up, (False, True), 3, "the port waits for LACP")
        if ends == "time":
            while time.monotonic() < begin + 8:
                assert _up() == (False, True)
                topotest.sleep(0.5, "nobody answers")
            limit = 13
        else:
            limit = time.monotonic() - begin + 2
            if ends == "bypass":
                config(leaf, bypass % (ES_IF, ""))
            else:
                entry_mode(leaf.name, "single-active")
        left = begin + limit - time.monotonic()
        topotest.expect_within(_up, (True, False), left, "it counts as up")
        # it stays so, whatever the host does
        topotest.sleep(1, "nothing is looked at behind that")
        assert _up() == (True, False)
    finally:
        config(leaf, bypass % (ES_IF, "no "))
        entry_mode(leaf.name, "all-active")
        hm.cmd_raises("ip link set hm-eth1 down")
        hm.cmd_raises("ip link set hm-eth1 master %s" % HOST_BOND)
        hm.cmd_raises("ip link set hm-eth1 up")


def test_lacp_takes_longer_than_the_election(mode, leaf, record_property):
    """The host answers with LACP 5 s after the link of leaf2 is back, and leaf2 is the
    forwarder. It stands for its EVIs from then on and not with the link, and opens at
    once, as each port of an all-active segment that comes back. So a broadcast gets to
    the host by both while the route is under way to leaf1, and at no other time."""
    if mode != "802.3ad":
        pytest.skip("the bond of leaf2 speaks no LACP")
    hm = running().gears["hm"]

    def _late():
        leaf.cmd_raises("ip link set %s up" % member(leaf))
        topotest.expect_within(
            lambda: evpn_zebra_es(leaf, ESI).get("waitsForLacp", False),
            True,
            3,
            "the port waits for LACP",
        )
        topotest.sleep(5, "longer than an election waits")
        assert "operUp" not in evpn_zebra_es(leaf, ESI).get("flags", [])
        hm.cmd_raises("ip link set hm-eth1 down")
        hm.cmd_raises("ip link set hm-eth1 master %s" % HOST_BOND)
        hm.cmd_raises("ip link set hm-eth1 up")
        leaf2_serves()

    PREFERENCE.update(leaf1=30000)
    try:
        entry_mode("leaf1", "all-active")
        leaf2_serves()
        leaf.cmd_raises("ip link set %s down" % member(leaf))
        hm.cmd_raises("ip link set hm-eth1 nomaster")
        hm.cmd_raises("ip link set hm-eth1 up")
        with Turns() as turns:
            to, back = traffic(22, _late, ["leaf1"], back=True)
    finally:
        PREFERENCE.update(leaf1=50000)
        entry_mode("leaf1", "all-active")
        hm.cmd_raises("ip link set hm-eth1 down")
        hm.cmd_raises("ip link set hm-eth1 master %s" % HOST_BOND)
        hm.cmd_raises("ip link set hm-eth1 up")
        leaf.cmd_raises("ip link set %s up" % member(leaf))
    record_property("from the host, to it", "%s, %s" % (to, back))
    topotest.logger.info("NUMBERS from the host, to it: %s, %s", to, back)
    assert once_opened(back["broadcast"], turns), back
    assert to["broadcast"]["twice"] == 0, to


@pytest.mark.parametrize("ac_df", [True, False], ids=["ac-df", "no-ac-df"])
def test_how_long_an_election_is_dark(mode, leaf, ac_df, record_property):
    """The link of leaf2 returns, and leaf2 is the forwarder. With AC-DF both go by the time
    that LACP agrees: leaf2 opens at once, and leaf1 closes when it hears of that, so a
    broadcast can get to the host by both meanwhile. Without it the ES route alone elects:
    leaf1 closes with the link, and the port of leaf2 opens when LACP agrees."""
    if mode != "802.3ad":
        pytest.skip("a host with active-backup takes frames from one link alone")
    PREFERENCE.update(leaf1=30000)
    try:
        for name in ES_LEAVES:
            entry_mode(name, "all-active", **{"ac-influenced": ac_df})
        leaf2_serves()
        leaf.cmd_raises("ip link set %s down" % member(leaf))

        def _returns():
            leaf.cmd_raises("ip link set %s up" % member(leaf))
            leaf2_serves()

        with Turns() as turns:
            to, back = traffic(15, _returns, ["leaf1"], back=True)
    finally:
        PREFERENCE.update(leaf1=50000)
        for name in ES_LEAVES:
            entry_mode(name, "all-active")
        leaf.cmd_raises("ip link set %s up" % member(leaf))
    record_property("from the host, to it", "%s, %s" % (to, back))
    topotest.logger.info("NUMBERS from the host, to it: %s, %s", to, back)
    # every second frame is a broadcast
    assert 2 * back["broadcast"]["lost"] < DARK_MS, back
    if ac_df:
        assert once_opened(back["broadcast"], turns), back
    else:
        assert back["broadcast"]["twice"] == 0, back


# what leaf2 takes in ms. The cable is out for 3000 of those of the link. A bgpd that is new has
# 2500 for its sessions and the first routes of the others, and waits 3000 behind them
@pytest.mark.parametrize("what, limit", [("link", 4500), ("boot", 5500)])
def test_a_host_with_one_leaf(mode, leaf, what, limit, record_property):
    """The host has no link to leaf1. It takes frames from its only link before LACP has
    agreed, and nobody else can send to it, so leaf2 waits for nothing: it is announced
    with the link. At a boot the time counts from where the daemons run and the uplink is
    there. How long they take to start is measured and not judged."""
    if mode != "802.3ad":
        pytest.skip("the bond of leaf2 speaks no LACP")
    other = running().gears["leaf1"]
    began = {"ms": 0}

    def _anew():
        if what == "boot":
            begin = time.monotonic()
            _boots(leaf, mode)
            set_uplink(leaf, "up")
            began["ms"] = round((time.monotonic() - begin) * 1000)
        else:
            leaf.cmd_raises("ip link set %s down" % member(leaf))
            topotest.sleep(3, "the host is cut off")
            leaf.cmd_raises("ip link set %s up" % member(leaf))
        port_is(leaf, ON, 60)

    other.cmd_raises("ip link set %s down" % member(other))
    try:
        topotest.expect_within(
            functools.partial(_peers_at, "leaf2"), [], 60, "leaf1 is not announced"
        )
        to, back = traffic(25 if what == "boot" else 15, _anew, [leaf.name], back=True)
    finally:
        other.cmd_raises("ip link set %s up" % member(other))
    record_property("from the host, to it", "%s, %s" % (to, back))
    record_property("the daemons run after, ms", began["ms"])
    topotest.logger.info(
        "NUMBERS the daemons run after %d ms, to the host: %s", began["ms"], back
    )
    limit += began["ms"]
    # every second frame is a broadcast
    assert 2 * back["broadcast"]["lost"] < limit, back
    assert 2 * back["unicast"]["lost"] < limit, back


def test_no_word_until_the_limit(mode, leaf):
    "No session comes up: the port opens when the time is over, and not before."
    needs_a_hold(mode)
    set_delay(leaf, SHORT)
    _boots(leaf, mode)
    port_is(leaf, off(mode, START), 60)
    begin = time.monotonic()
    port_is(leaf, ON, SHORT + 10)
    assert time.monotonic() - begin > SHORT - 8
    # and what comes later changes nothing
    got = told(leaf, lambda: (set_uplink(leaf, "up"), converged(running())))
    assert got == {"down": 0, "up": 0}


@pytest.mark.parametrize(
    "delay, defer, reflects",
    [(SHORT * 2, SHORT, True), (SHORT, 60, True), (SHORT * 2, 60, False)],
    ids=["behind-the-table", "in-front-of-the-table", "no-table"],
)
def test_an_evpn_neighbor_is_gone(
    mode, leaf, delay, defer, reflects, record_property
):  # pylint: disable=too-many-arguments,too-many-positional-arguments
    """One of the neighbors never comes. It can be the one that serves, so the port opens
    when the delay is over and not before. That is so whether leaf2 restarts gracefully
    by its configuration as a route reflector, which has a table that holds all routes
    back for a time of its own, or reflects nothing and no table waits."""
    needs_a_hold(mode)
    restart = {"mode": "restarter", "select-defer-time": defer}
    gone = {
        "address": GONE,
        "remote-as": 65000,
        "address-family": {"l2vpn-evpn": {"route-reflector-client": reflects}},
    }
    set_delay(leaf, delay)
    edit_ok(leaf, "merge", BGP, {"frr-bgp:bgp": {"graceful-restart": restart}})
    edit_ok(leaf, "merge", BGP, {"frr-bgp:bgp": {"neighbor": [gone]}})
    try:
        _boots(leaf, mode)
        begin = time.monotonic()
        set_uplink(leaf, "up")
        port_is(leaf, off(mode, START), 60)
        topotest.expect_within(
            lambda: evpn_bgp_es(leaf, ESI).get("election", {}).get("tableWaits"),
            reflects,
            10,
            "bgpd says whether its table waits",
        )
        # the hold began with zebra, some seconds in front of the link
        port_stays(leaf, off(mode, START), delay - 8 - (time.monotonic() - begin))
        election = evpn_bgp_es(leaf, ESI)["election"]
        awaited = [peer["peer"] for peer in election.get("awaitedNeighbors", [])]
        assert awaited == [gone["address"]], election
        port_is(leaf, ON, 60)
        opened = time.monotonic() - begin
        record_property("the port opens, s", opened)
        assert opened < delay + 10
        # bgpd counts the same time from its first session, so it can be as far as zebra
        assert not says(leaf)[0]
        if defer < delay:
            assert _knows_flood(leaf)
    finally:
        edit_ok(leaf, "remove", BGP + "/graceful-restart")
        edit_ok(leaf, "remove", NEIGHBOR % gone["address"])


def _hears(leaf, peer):
    "bgpd has a session with this neighbor."
    out = json.loads(leaf.vtysh_cmd("show bgp l2vpn evpn summary json"))
    return out.get("peers", {}).get(peer, {}).get("state") == "Established"


def test_the_one_that_serves_comes_late(mode, leaf):
    """leaf3 is heard at once and leaf1, which serves, 20 seconds later. The port waits
    for it, or the host has its broadcasts of both."""
    needs_a_hold(mode)
    rules = ("INPUT -p tcp -s %s -j DROP", "OUTPUT -p tcp -d %s -j DROP")
    rules = [rule % vtep("leaf1") for rule in rules]
    _boots(leaf, mode)
    port_is(leaf, off(mode, START), 60)
    for rule in rules:
        leaf.cmd_raises("iptables -I " + rule)
    try:
        set_uplink(leaf, "up")
        topotest.expect_within(
            lambda: _hears(leaf, vtep("leaf3")), True, 30, "the session of leaf3"
        )
        port_stays(leaf, off(mode, START), 20)
        assert not _hears(leaf, vtep("leaf1"))
        assert says(leaf) == (True, "awaited")
    finally:
        for rule in rules:
            leaf.cmd_raises("iptables -D " + rule)
    port_is(leaf, ON, 60)
    assert says(leaf) == (False, "in")
    converged(running())


@pytest.mark.parametrize("reflects", (True, False), ids=("reflector", "no-route"))
def test_a_missing_neighbor_that_can_not_serve(mode, leaf, reflects):
    """Another neighbor never comes. It has 10 seconds, whatever the delay: leaf3 is a
    route reflector and names who serves, or the underlay has no route to it."""
    needs_a_hold(mode)
    leaf3 = running().gears["leaf3"]
    clients = [NEIGHBOR % vtep(n) + "/address-family/l2vpn-evpn" for n in ES_LEAVES]
    clients = clients if reflects else []
    gone = {"address": GONE if reflects else NO_ROUTE, "remote-as": 65000}
    for path in clients:
        data = {"frr-bgp:l2vpn-evpn": {"route-reflector-client": True}}
        edit_ok(leaf3, "merge", path, data)
    edit_ok(leaf, "merge", BGP, {"frr-bgp:bgp": {"neighbor": [gone]}})
    try:
        _boots(leaf, mode)
        port_is(leaf, off(mode, START), 60)
        set_uplink(leaf, "up")
        topotest.expect_within(
            lambda: _hears(leaf, vtep("leaf3")), True, 30, "the session of leaf3"
        )
        port_stays(leaf, off(mode, START), NO_SESSION - 3)
        port_is(leaf, ON, 10)
        assert says(leaf) == (False, "in")
    finally:
        edit_ok(leaf, "remove", NEIGHBOR % gone["address"])
        for path in clients:
            edit_ok(leaf3, "remove", path + "/route-reflector-client")


def test_bgpd_never_starts(mode, leaf):
    needs_a_hold(mode)
    set_delay(leaf, SHORT)
    _boots(leaf, mode, "zebra")
    try:
        port_is(leaf, off(mode, START), 60)
        assert says(leaf) == (True, "unknown")
        port_is(leaf, ON, SHORT + 10)
    finally:
        start_again(leaf, "bgpd")


def test_a_node_without_a_neighbor(mode, leaf):
    "There is nobody to hear anything from, so the port does not wait."
    neighbors = [vtep(name) for name in LEAVES if name != leaf.name]
    for address in neighbors:
        edit_ok(leaf, "delete", NEIGHBOR % address)
    try:
        _boots(leaf, mode)
        port_is(leaf, ON, 60)
        topotest.expect_within(
            lambda: says(leaf), (False, "no-neighbor"), 30, "there is nobody to hear"
        )
    finally:
        for address in neighbors:
            entry = {"address": address, "remote-as": 65000}
            edit_ok(leaf, "merge", NEIGHBOR % address, {"frr-bgp:neighbor": [entry]})


CONF = "/etc/frr/frr.conf"
ASIDE = CONF + ".aside"
ALL = ("mgmtd", "zebra", "bgpd")
# longer than zebra waits for a load that does not begin
LATE_S = 8


@pytest.mark.parametrize("file_is", ["there", "missing"])
def test_the_load_comes_late(mode, leaf, file_is):
    """The daemons run, and the configuration is loaded only later. No domain runs
    until then, and that is no word on the neighbors. mgmtd holds the first
    configuration back while the file waits to be loaded. Without a file it gives
    an empty one, and what is loaded then is the real one."""
    needs_a_hold(mode)
    kill(leaf, *ALL)
    set_uplink(leaf, "down")
    _devices_anew(leaf, mode)
    before = link(leaf)
    if file_is == "missing":
        leaf.cmd_raises("mv %s %s" % (CONF, ASIDE))
    router = get_topogen().net[leaf.name]
    failed = router.startRouterDaemons(list(ALL), replay_config=False)
    assert not failed, failed
    end = time.monotonic() + LATE_S
    try:
        while time.monotonic() < end:
            # without a delay in the configuration zebra shows no word
            said = says(leaf)[1]
            assert said in (None, "unknown", "awaited"), said
            assert link(leaf) == before
            topotest.sleep(0.2, "the empty configuration is not the real one")
    finally:
        if file_is == "missing":
            leaf.cmd_raises("mv %s %s" % (ASIDE, CONF))
        leaf.cmd_raises("vtysh -b")
    port_is(leaf, off(mode, START), 60)
    # a word that no neighbor is there would have opened the port for good
    port_stays(leaf, off(mode, START), 5)
    assert says(leaf) == (True, "awaited")
    set_uplink(leaf, "up")
    port_is(leaf, ON, 60)
    assert says(leaf) == (False, "in")


def _transport(node, state):
    vxlan = {"vxlan": {"admin-state": state}}
    services = {"domain": [{"name": "dc", "transport": vxlan}]}
    path = "/frr-services:services"
    edit_ok(node, "merge", path, {"frr-services:services": services})


@pytest.mark.parametrize("without", ["the transport", "any BGP"])
def test_a_node_without_a_domain(mode, leaf, without):
    """No domain runs over an instance: nobody has first routes for this node, so its
    port does not wait. The neighbors stay configured where the transport alone is
    disabled, and they cannot be reached."""
    leaf.vtysh_cmd("write memory")
    leaf.cmd_raises("cp %s %s" % (CONF, ASIDE))
    try:
        if without == "any BGP":
            edit_ok(leaf, "delete", BGP)
        else:
            _transport(leaf, "disable")
        _boots(leaf, mode)
        port_is(leaf, ON, 60)
        topotest.expect_within(
            lambda: says(leaf), (False, "no-neighbor"), 30, "there is nobody to hear"
        )
    finally:
        set_uplink(leaf, "up")
        leaf.cmd_raises("mv %s %s" % (ASIDE, CONF))
        leaf.cmd_raises("vtysh -b")


def _segment_routes(node):
    "The nodes whose ES route node has in its EVPN table."
    shown = node.vtysh_cmd("show bgp l2vpn evpn route type es json")
    return [n for n in ES_LEAVES if "[4]:[%s]:[32]:[%s]" % (ESI, vtep(n)) in shown]


def _segment_at(node):
    "What bgpd has of the segment: the other nodes on it and what each sent."
    vteps = evpn_bgp_es(node, ESI).get("vteps", [])
    return sorted(vteps, key=lambda entry: entry["vtep_ip"])


def _hears_of_h3(node):
    "h3 speaks, the bridge of leaf3 can have aged it out. Does node know it?"
    h3 = running().gears["h3"]
    h3.cmd_raises("ping -c 1 -W 1 -I h3-eth0 10.1.0.51 || true")
    return knows_h3(node)


def test_a_segment_is_announced_while_no_domain_runs(leaf):
    """The transport of the node is disabled, and then its neighbors announce the segment
    anew: their bgpd restarts. They send nothing more. Enabled again the node has all
    that it had of the segment, and the host of another node."""
    topotest.expect_within(
        lambda: _hears_of_h3(leaf), True, 60, "the host of another node is known before"
    )
    others = [name for name in ES_LEAVES if name != leaf.name]
    before = _segment_at(leaf)
    assert len(before) == len(others), before
    _transport(leaf, "disable")
    try:
        for name in others:
            node = running().gears[name]
            kill(node, "bgpd")
            topotest.expect_within(
                lambda name=name: name in _segment_routes(leaf),
                False,
                60,
                "the routes of %s are gone" % name,
            )
            start_again(node, "bgpd")
        topotest.expect_within(
            lambda: [n for n in _segment_routes(leaf) if n in others],
            others,
            60,
            "the ES routes are there without a domain",
        )
        assert not _segment_at(leaf)
    finally:
        _transport(leaf, "enable")
    topotest.expect_within(
        lambda: _segment_at(leaf), before, 60, "the segment is as before"
    )
    topotest.expect_within(
        lambda: _hears_of_h3(leaf), True, 60, "the host of another node is known"
    )


def test_the_last_range_goes(mode, leaf):
    """The node has a range of neighbors alone, and none comes: the port waits. Then
    the range goes too, and there is nobody to wait for."""
    needs_a_hold(mode)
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
        port_is(leaf, off(mode, START), 60)
        port_stays(leaf, off(mode, START), 5)
        assert says(leaf) == (True, "awaited")
        edit_ok(leaf, "delete", BGP + "/dynamic-neighbors")
        port_is(leaf, ON, AT_ONCE_S)
        topotest.expect_within(
            lambda: says(leaf), (False, "no-neighbor"), 30, "there is nobody to hear"
        )
    finally:
        for path in ("/dynamic-neighbors", "/group[name='far']"):
            edit_ok(leaf, "remove", BGP + path)
        for address in neighbors:
            entry = {"address": address, "remote-as": 65000}
            edit_ok(leaf, "merge", NEIGHBOR % address, {"frr-bgp:neighbor": [entry]})


def test_without_a_delay(mode, leaf):
    "0: no port is ever held for the start."
    set_delay(leaf, 0)
    kill(leaf, "zebra", "bgpd")
    set_uplink(leaf, "down")
    _devices_anew(leaf, mode)
    got = told(
        leaf,
        lambda: (start_again(leaf, "zebra", "bgpd"), _stays_open_from_the_start(leaf)),
    )
    assert got == {"down": 0, "up": 0}


def test_a_delay_that_comes_behind_the_segments(mode, leaf):
    """zebra alone starts on a node that is new. mgmtd has the segments for it at
    once, and the delay of 0 is a line of the stored file that comes later: the
    default does not hold the port meanwhile."""
    set_delay(leaf, 0)
    kill(leaf, "zebra")
    set_uplink(leaf, "down")
    _devices_anew(leaf, mode)
    got = told(
        leaf, lambda: (start_again(leaf, "zebra"), _stays_open_from_the_start(leaf))
    )
    assert got == {"down": 0, "up": 0}


def _stays_open_from_the_start(node):
    port_is(node, ON, 60)
    topotest.expect_within(
        lambda: says(node)[0], False, 60, "zebra has read its configuration"
    )
    port_stays(node, ON, 5)


def test_the_delay_is_changed_meanwhile(mode, leaf):
    "It counts from the same moment, and 0 ends the hold at once."
    needs_a_hold(mode)
    _boots(leaf, mode)
    port_is(leaf, off(mode, START), 60)
    set_delay(leaf, LONG * 2)
    port_stays(leaf, off(mode, START), 2)
    set_delay(leaf, 0)
    port_is(leaf, ON, AT_ONCE_S)


def _segment(node, name, esi, es_mode="all-active", **settings):
    entry = {
        "name": name,
        "esi": esi,
        "interface": name,
        "mode": es_mode,
        "df-election": {"preference": PREFERENCE[node.name]},
        **settings,
    }
    data = {"frr-services:ethernet-segment": [entry]}
    edit_ok(node, "replace", segment_path(name), data)


def _second_port_anew(node, its_mode="802.3ad"):
    "With nothing at it that a zebra has written."
    node.cmd_raises("ip link del %s; ip link del hostlink2; true" % ES_IF_2)
    node.cmd_raises("ip link add hostlink2 type dummy")
    node.cmd_raises("ip link add %s type bond miimon 100 mode %s" % (ES_IF_2, its_mode))
    node.cmd_raises("ip link set hostlink2 master %s" % ES_IF_2)
    node.cmd_raises("ip link set %s up" % ES_IF_2)


@pytest.fixture
def second_port(leaf):
    "One more bond with a segment of its own. No host is behind it, and leaf2 alone has it."
    _second_port_anew(leaf)
    _segment(leaf, ES_IF_2, ESI_2)
    yield ES_IF_2
    edit_ok(leaf, "remove", segment_path(ES_IF_2))
    leaf.cmd_raises("ip link del %s; ip link del hostlink2" % ES_IF_2)


def test_the_segment_is_another_one_meanwhile(mode, leaf, second_port):
    """The port gets another ESI while it is held, later than a restart would wait. What this zebra
    has written there says nothing of an earlier one: the node is as new as before, and
    the other ports stay held too."""
    needs_a_hold(mode)

    def _held_for():
        shown = [evpn_zebra_es(leaf, esi) for esi in (ESI_3, ESI_2)]
        return says(leaf)[0], [es.get("linkHeldFor") for es in shown]

    _is_cut_off(leaf, mode)
    _second_port_anew(leaf)
    start_again(leaf, "zebra", "bgpd")
    port_is(leaf, off(mode, START), 60)
    topotest.sleep(NO_SESSION + 2, "a restart would wait no longer")
    port_is(leaf, off(mode, START), 1)
    try:
        _segment(leaf, ES_IF, ESI_3)
        want = (True, [START, START])
        topotest.expect_within(_held_for, want, AT_ONCE_S, "%s is held" % second_port)
        end = time.monotonic() + 5
        while time.monotonic() < end:
            assert _held_for() == want
            topotest.sleep(0.2)
        port_is(leaf, off(mode, START), 1, esi=ESI_3)
    finally:
        entry_mode("leaf2", "all-active")


@pytest.mark.parametrize("why", ["no LACP", "the setting"])
def test_another_segment_where_the_first_one_was_not_held(mode, leaf, second_port, why):
    """Nothing holds the second port: it has no LACP and all nodes serve its segment, or
    the setting of that says so. It serves, and gets the mark for it. The next segment at the port
    is held by its links, one node serves it, or by LACP. The node is still new, and that it let the
    port serve says nothing of routes."""
    if mode != "802.3ad":
        pytest.skip("one mode is enough, and it is the one where this port is not held")
    no_lacp = why == "no LACP"

    def _second(esi):
        es = evpn_zebra_es(leaf, esi)
        shown = json.loads(leaf.cmd_raises("ip -j link show %s" % ES_IF_2))[0]
        served = [n for n in shown.get("altnames", []) if n.startswith("frr-served-")]
        up = link(leaf, "hostlink2")[0]
        return es.get("linkHeldFor"), len(served), up

    if not no_lacp:
        _segment(leaf, ES_IF_2, ESI_2, **{"link-hold": "none"})
    _is_cut_off(leaf, mode)
    _second_port_anew(leaf, "active-backup" if no_lacp else mode)
    start_again(leaf, "zebra", "bgpd")
    port_is(leaf, off(mode, START), 60)
    topotest.expect_within(
        functools.partial(_second, ESI_2),
        (None, 1, True),
        AT_ONCE_S,
        "%s serves" % second_port,
    )
    _segment(leaf, ES_IF_2, ESI_3, "port-active" if no_lacp else "all-active")
    held = (START, 1, not no_lacp)
    topotest.expect_within(
        functools.partial(_second, ESI_3), held, AT_ONCE_S, "%s is held" % second_port
    )
    end = time.monotonic() + 5
    while time.monotonic() < end:
        assert _second(ESI_3) == held
        topotest.sleep(0.2)
    # it is in no bridge: nobody is elected where one node serves, and that keeps its link down
    set_uplink(leaf, "up")
    port_is(leaf, ON, 60)
    topotest.expect_within(
        functools.partial(_second, ESI_3),
        (None, 1, not no_lacp),
        AT_ONCE_S,
        "%s is not held any more" % second_port,
    )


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
        kill(leaf, *daemons)
        start_again(leaf, *daemons)
        port_is(leaf, ON, 60)

    host_uses_leaf2(mode)
    got = told(leaf, lambda: record_property("lost", str(traffic(25, _anew))))
    assert got == {"down": 0, "up": 0}

    set_uplink(leaf, "down")
    got = told(leaf, lambda: (_anew(), port_stays(leaf, ON, 5)))
    assert got == {"down": 0, "up": 0}


def test_an_end_in_order(mode, leaf, record_property):
    "All daemons end and start again: what the host loses is written down only."

    def _anew():
        leaf.vtysh_cmd("write memory")
        leaf.stop()
        leaf.start()
        port_is(leaf, ON, 60)

    host_uses_leaf2(mode)
    record_property("lost", str(traffic(40, _anew)))
    converged(running())


@pytest.mark.parametrize("daemon", ["zebra", "bgpd"])
def test_a_daemon_dies_in_the_hold(mode, leaf, daemon):
    "The host stays off until the routes are in, also while the daemon is away."
    needs_a_hold(mode)
    _boots(leaf, mode)
    port_is(leaf, off(mode, START), 60)

    def _anew():
        kill(leaf, daemon)
        start_again(leaf, daemon)
        port_is(leaf, off(mode, START), 60)
        port_stays(leaf, off(mode, START), 3)

    if mode == "802.3ad":
        assert all(signs(leaf, _anew)), "the host was let in"
    else:
        got = told(leaf, _anew)
        assert got == {"down": 0, "up": 0}, "the host was let in"
    set_uplink(leaf, "up")
    port_is(leaf, ON, 60)
    assert says(leaf) == (False, "in")


def test_the_neighbors_go(leaf):
    "A node that serves goes on when bgpd loses its last session."
    set_uplink(leaf, "down")
    topotest.expect_within(
        lambda: says(leaf), (False, "awaited"), 60, "bgpd has no neighbor any more"
    )
    port_stays(leaf, ON, 3)


#
# the uplinks
#


def test_the_uplinks_return(mode, leaf, record_property):
    "The port follows the routes and not the link."
    needs_a_hold(mode)
    uplink_counts(leaf, True)
    leaf.cmd_raises("ip link add uplink0 type veth peer name far0")
    try:
        set_uplink(leaf, "down")
        port_is(leaf, off(mode, NO_UPLINK), AT_ONCE_S)
        # one that leads nowhere
        second_uplink(leaf)
        port_is(leaf, off(mode, START), AT_ONCE_S)
        port_stays(leaf, off(mode, START), 5)
        begin = time.monotonic()
        set_uplink(leaf, "up")
        port_is(leaf, ON, 60)
        record_property("the port opens behind the uplink, s", time.monotonic() - begin)
        assert _knows_flood(leaf)
    finally:
        no_second_uplink(leaf)


def test_the_word_goes_behind_the_routes(mode, leaf, record_property):
    """The uplink is back before the sessions are over: the answer for an address
    brings the neighbor back, and takes up the routes that go there. zebra hears of
    the routes first, and then that they are in."""
    needs_a_hold(mode)
    path = os.path.join(leaf.gearlogdir, "zebra.log")

    def _sessions():
        shown = json.loads(leaf.vtysh_cmd("show bgp neighbors json"))
        return {
            address: shown[address]["connectionsEstablished"]
            for address in shown
            if address.count(".") == 3
        }

    def _keepalives():
        shown = json.loads(leaf.vtysh_cmd("show bgp neighbors json"))
        return {
            address: shown[address]["messageStats"]["keepalivesRecv"]
            for address in shown
            if address.count(".") == 3
        }

    uplink_counts(leaf, True)
    # behind an outage a session can still run out of its hold time: TCP tries less often then
    before = _keepalives()
    topotest.expect_within(
        lambda: all(n >= before[peer] + 2 for peer, n in _keepalives().items()),
        True,
        20,
        "the neighbors are heard as always",
    )
    sessions = _sessions()
    set_uplink(leaf, "down")
    port_is(leaf, off(mode, NO_UPLINK), AT_ONCE_S)
    topotest.expect_within(
        lambda: says(leaf)[1], "awaited", 5, "no neighbor can be reached"
    )
    with open(path, encoding="utf-8") as log:
        log.seek(0, os.SEEK_END)
        set_uplink(leaf, "up")
        port_is(leaf, ON, 60)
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


def test_the_time_begins_with_the_return(mode, leaf):
    needs_a_hold(mode)
    set_delay(leaf, SHORT)
    uplink_counts(leaf, True)
    leaf.cmd_raises("ip link add uplink0 type veth peer name far0")
    try:
        set_uplink(leaf, "down")
        port_is(leaf, off(mode, NO_UPLINK), AT_ONCE_S)
        port_stays(leaf, off(mode, NO_UPLINK), 5)
        second_uplink(leaf)
        port_is(leaf, off(mode, START), AT_ONCE_S)
        begin = time.monotonic()
        port_is(leaf, ON, SHORT + 10)
        assert time.monotonic() - begin > SHORT - 3
    finally:
        no_second_uplink(leaf)


def test_what_the_host_loses_with_the_uplinks(mode, leaf, record_property):
    "The uplinks go and come back while the host sends."
    uplink_counts(leaf, True)
    host_uses_leaf2(mode)

    def _flap():
        set_uplink(leaf, "down")
        port_is(leaf, off(mode, NO_UPLINK), AT_ONCE_S)
        topotest.sleep(12, "the sessions are over")
        set_uplink(leaf, "up")
        port_is(leaf, ON, 60)

    got = traffic(35, _flap)
    record_property("the uplinks go and return", str(got))
    if mode == "active-backup":
        # nobody can tell this host, and it sends here for as long as they are away
        return
    for what in ("broadcast", "unicast"):
        assert got[what]["lost"] < 1500, (what, got)
        assert got[what]["twice"] == 0, (what, got)


#
# beside other reasons, and the other modes
#


def test_a_shutdown_meanwhile(mode, leaf):
    "The operator's word stands behind the hold."
    needs_a_hold(mode)
    _boots(leaf, mode)
    port_is(leaf, off(mode, START), 60)
    name = member(leaf)
    config(leaf, "configure terminal\ninterface %s\n shutdown\n" % name)
    try:
        shut = DOWN + (START, True)
        if mode == ADMIN_DOWN:
            shut = ((False, 1), ["shutdown", START], START, False)
        port_is(leaf, shut, AT_ONCE_S)
        set_uplink(leaf, "up")
        port_is(leaf, DOWN + (None, False), 60)
    finally:
        config(leaf, "configure terminal\ninterface %s\n no shutdown\n" % name)
    port_is(leaf, ON, AT_ONCE_S)


@pytest.mark.parametrize("es_mode", ["single-active", "port-active"])
def test_a_segment_with_one_open_node(mode, leaf, es_mode):
    """leaf2 would be elected as soon as it is announced: it is not before it has
    the routes, and leaf1 serves until then."""
    PREFERENCE.update(leaf1=30000)
    try:
        for name in ES_LEAVES:
            entry_mode(name, es_mode)
        _boots(leaf, mode)
        if mode != "802.3ad" and es_mode == "port-active":
            # the links tell a host that LACP can not reach
            topotest.expect_within(
                lambda: (link(leaf)[0], START in reasons(leaf)),
                (False, True),
                60,
                "the link is held",
            )
        else:
            port_is(leaf, off(mode, START), 60)
        topotest.expect_within(
            functools.partial(_peers_at, "leaf1"), [], 60, "leaf2 is not announced"
        )
        set_uplink(leaf, "up")
        topotest.expect_within(
            functools.partial(_peers_at, "leaf1"),
            [vtep("leaf2")],
            60,
            "leaf2 is announced",
        )
        port_is(leaf, ON, 60)
        topotest.expect_within(_flags, True, 60, "the segment is up")
    finally:
        PREFERENCE.update(leaf1=50000)
        for name in ES_LEAVES:
            entry_mode(name, "all-active")


@pytest.mark.parametrize("server", ["leaf2", "leaf1"])
@pytest.mark.parametrize("what", ["boot", "uplink"])
def test_the_link_of_a_port_active_segment(mode, leaf, what, server, record_property):
    """A host without LACP sees a link of leaf2 when leaf2 serves, and never before: it
    would send into a port that is closed. One with LACP reads it in the frames. leaf2
    boots, or it loses its only uplink for a while."""
    PREFERENCE.update(leaf1=30000 if server == "leaf2" else 50000)
    never = mode != "802.3ad" and server == "leaf1"
    lacp = mode == "802.3ad"
    want = ((False, 1), [OTHER_SERVES]) if never else OPEN

    def _anew():
        if what == "boot":
            start_again(leaf, "zebra", "bgpd")
        else:
            set_uplink(leaf, "down")
        reason = START if what == "boot" else NO_UPLINK
        topotest.expect_within(
            lambda: (link(leaf)[0], evpn_zebra_es(leaf, ESI).get("linkHeldFor")),
            (lacp, reason),
            60,
            "the host is kept off",
        )
        assert out_of_sync(leaf) == lacp
        if what == "uplink":
            topotest.expect_within(
                functools.partial(_peers_at, "leaf1"), [], 60, "leaf2 is not announced"
            )
        set_uplink(leaf, "up")
        is_now(leaf, want, 60)
        topotest.expect_within(
            lambda: role(evpn_zebra_es(leaf, ESI)),
            "df" if server == "leaf2" else "nonDF",
            60,
            "leaf2 has its role",
        )
        is_now(leaf, want, AT_ONCE_S)
        stays(leaf, want, 3)

    try:
        for name in ES_LEAVES:
            entry_mode(name, "port-active")
        if what == "boot":
            _is_cut_off(leaf, mode)
        else:
            uplink_counts(leaf, True)
            is_now(leaf, want, 60)
        got = told(leaf, _anew)
    finally:
        PREFERENCE.update(leaf1=50000)
        for name in ES_LEAVES:
            entry_mode(name, "all-active")
    record_property("told", str(got))
    if lacp:
        assert got == {"down": 0, "up": 0}, "LACP can say all of it"
        return
    # a link that the sign holds down already goes down no second time
    down = 0 if never and what == "uplink" else 1
    assert got == {"down": down, "up": 0 if never else 1}


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
