#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Where the end of a graceful restart's wait stands among the routes that
bgpd has queued for zebra.

bgpd keeps what it wants to tell zebra in a queue when zebra's socket is
full. A relay between the two (zapi_relay.py) makes it full while zebra
runs on, and loses the connection. The tests read from zebra's log in which
order things came: the end of a table's wait comes once, and behind the
routes of that wait,

- when the connection was lost with the routes in the queue, or on their way;
- when the queue is full of the routes of another instance;
- when a table that had nobody to wait for ended and then opened a wait;
- when zebra's answer about their next hop came after the wait;
- when zebra's replay of its EVPN state, with which bgpd learns its VNIs, came
  after the wait;
- when zebra went away in the wait and comes back behind it.

A question that zebra does not answer holds the word for the neighbors for the
time of the wait and no longer.

An instance that is deleted while its routes are queued says nothing more.

r1 and r2 have a second pair of instances, BLUE, with two sessions: over one
of them r2 has the family IPv4 unicast, over the other only IPv6 unicast.
Each restart has rows that r2 took away meanwhile. They leave the kernel.
"""

import datetime
import os
import sys

import pytest
from lib import topotest
from lib.mgmt_edit import edit_ok, VRF_LIST

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)
from gr_complete_lib import (
    AFI,
    DEFAULT_BGP,
    LO,
    RED_BGP,
    RED_KEPT,
    RELAY,
    Heard,
    Log,
    Relay,
    Size,
    VNIS,
    Watch,
    backends,
    batch,
    deferred,
    expect,
    fdb_macs,
    gaps_told,
    host_lines,
    ip_json,
    mac_of,
    macs_selected,
    neighbor,
    net_of,
    queued,
    r1_holds,
    r1_mode,
    r2_end_of_rib,
    r2_first_ones,
    received,
    selected,
    session_up,
    session_without_r_bit,
    settled,
    show,
    start,
    start_bgpd,
    topology,
    zapi_commands,
    zebra_complete,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

# zebra's socket holds about 2700 messages before bgpd's queue fills
SIZE = Size(macs=1500, nets=1000)
# the hosts that fill the queue, beside those of SIZE
MORE = range(SIZE.macs, SIZE.macs + 2000)
BLUE = "/frr-vrf:vrf[name='BLUE']"
BLUE_BGP = BLUE + "/frr-bgp:bgp"
# r2's address in BLUE: the session with IPv4 unicast, the one without
WITH_IPV4 = "192.168.2.2"
WITHOUT_IPV4 = "192.168.3.2"
# how long zebra keeps what is not sent again, from the stop of bgpd on, in the
# default instance and in RED
STALE_TIME = 120
# bgpd's log: zebra is told that RED's table of an AFI is complete
RED_COMPLETE = "VRF RED afi: %d safi: 1 Command ZEBRA_CLIENT_ROUTE_UPDATE_COMPLETE"
# select-defer-time where zebra gives no answer
DEFER_TIME = 20
BLUE_NETS = ["10.50.%d.0/24" % number for number in range(10)]
# what a restart leaves for the tests after it
SEEN = {}


def at_r1(address):
    "r1's address in the subnet of address."
    return address[:-1] + "1"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = topology(request.module.__name__, SIZE)
    for name in ("r1", "r2"):
        router = tgen.gears[name]
        router.cmd_raises("ip link add BLUE type vrf table 20")
        router.cmd_raises("ip link set BLUE up")
        router.cmd_raises("ip link set %s-eth1 master BLUE" % name)
        for address in (WITH_IPV4, WITHOUT_IPV4):
            mine = address if name == "r2" else at_r1(address)
            router.cmd_raises("ip addr add %s/24 dev %s-eth1" % (mine, name))
    yield tgen
    tgen.stop_topology()


@pytest.fixture(scope="module")
def relay(tgen):
    "The relay at r1, with bgpd's connection to zebra through it from now on."
    r1 = tgen.gears["r1"]
    relay = Relay(r1)
    options = r1.net.daemons_options
    options["bgpd"] = "%s -z %s" % (options.get("bgpd", ""), RELAY)
    yield relay
    relay.close()


def blue(router):
    "The vrf entry BLUE of router with its instance."
    families = {"ipv4-unicast": {"admin-state": "enable"}}
    neighbors = []
    for address in (WITH_IPV4, WITHOUT_IPV4):
        other = at_r1(address) if router.name == "r2" else address
        neighbors.append({"address": other, "remote-as": 65000})
    bgp = {
        "autonomous-system": 65000,
        "router-id": WITH_IPV4 if router.name == "r2" else at_r1(WITH_IPV4),
        "neighbor-defaults": {
            "timers": {"connect-retry": 1},
            "address-family": families,
        },
        "neighbor": neighbors,
    }
    entry = {"name": "BLUE", "type": "underlay", "frr-bgp:bgp": bgp}
    if router.name == "r1":
        families["ipv6-unicast"] = {"admin-state": "enable"}
        return {VRF_LIST: [entry]}
    neighbors[1]["address-family"] = {
        "ipv4-unicast": {"admin-state": "disable"},
        "ipv6-unicast": {"admin-state": "enable"},
    }
    bgp["graceful-restart"] = {"restart-time": 2}
    networks = [{"prefix": net} for net in BLUE_NETS]
    bgp["address-family"] = {"ipv4-unicast": {"network": networks}}
    entry["frr-static:static-routes"] = {
        "route": [{"prefix": net, "blackhole": {}} for net in BLUE_NETS]
    }
    return {VRF_LIST: [entry]}


def blue_session(r1, address, up=True):
    "A check: r1's session to r2's address in BLUE is Established, or not."

    def check():
        state = neighbor(r1, address, "BLUE").get("bgpState")
        return None if (state == "Established") == up else "%s: %s" % (address, state)

    return check


def r2_blue_neighbor(r2, address, on):
    "r2's session to r1 over its address in BLUE is enabled, or not."
    leaf = BLUE_BGP + "/neighbor[address='%s']/admin-state" % at_r1(address)
    if on:
        edit_ok(r2, "remove", leaf)
    else:
        state = {"address": at_r1(address), "admin-state": "disable"}
        edit_ok(r2, "merge", BLUE_BGP, {"frr-bgp:bgp": {"neighbor": [state]}})


def r2_blue_net(r2, on):
    "r2 has the first of its networks in BLUE, or not."
    path = BLUE_BGP + "/address-family/ipv4-unicast"
    if not on:
        edit_ok(r2, "remove", path + "/network[prefix='%s']" % BLUE_NETS[0])
        return
    networks = {"ipv4-unicast": {"network": [{"prefix": BLUE_NETS[0]}]}}
    edit_ok(r2, "merge", BLUE_BGP, {"frr-bgp:bgp": {"address-family": networks}})


def blue_holds(r1, nets):
    "A check: r1's kernel has these routes of r2 in BLUE and no other."

    def check():
        rows = ip_json(r1, "ip -j route show vrf BLUE")
        got = {row["dst"] for row in rows if row.get("protocol") == "bgp"}
        return None if got == set(nets) else "BLUE: %s, not %s" % (got, nets)

    return check


def no_gaps(watch, tool, mine):
    "No row mine(row) holds for was deleted while watch looked."
    gaps = {row: gap for row, gap in watch.gaps().items() if mine(row)}
    lost = tool in watch.lost
    assert not gaps, gaps_told(gaps, lost)
    assert not lost, "the monitor missed changes, a gap may be one"


def kept_rows():
    "What zebra hears of r2's rows in vrf default during a restart."
    macs = [("mac", vni, mac_of(vni, n)) for vni in VNIS for n in range(1, SIZE.macs)]
    nets = [("route", "default", net_of(n)) for n in range(1, SIZE.nets)]
    return {"l2vpn": macs, "ipv4": nets}


KEPT = {"vxlan%d %s" % row[1:] for row in kept_rows()["l2vpn"]}
KEPT |= {net_of(n) for n in range(1, SIZE.nets)}


def fill_the_queue(r1, r2, relay):
    """r2 has more hosts while r1's bgpd can send nothing: its queue for zebra
    is not empty."""
    relay.do("stall")
    SEEN["filled"] = True
    for vni in VNIS:
        batch(r2, "bridge", host_lines("add", vni, MORE))

    def check():
        return None if queued(r1) else "nothing queued for zebra"

    expect(check, "the queue", count=30)


def as_at_first(tgen, relay):
    """Whatever the test before left: r2 has the hosts and routes of SIZE and
    BLUE_NETS, and r1's kernel."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    relay.do("pass")
    if SEEN.pop("filled", False):
        for vni in VNIS:
            batch(r2, "bridge", host_lines("del", vni, MORE))
    r2_first_ones(r2, SIZE, True)
    r2_blue_net(r2, True)
    # a test can have deleted it
    edit_ok(r1, "merge", BLUE, blue(r1))
    for vrf in ("default", "BLUE"):
        r2_end_of_rib(r2, True, vrf)
    settled(r1_holds(r1, SIZE, gone=True), "before the restart", count=120)
    expect(blue_holds(r1, BLUE_NETS), "BLUE before the restart", count=60)


def restart_default(tgen):
    """r1's bgpd restarts and waits in vrf default with all that r2 has. r2 holds
    its End-of-RIB back, one host of each bridge domain, one route
    and one network of RED are gone meanwhile."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    r2_end_of_rib(r2, False)
    r1.net.killRouterDaemons(["bgpd"])
    expect(session_up(tgen, False), "the session stays with bgpd stopped")
    r2_first_ones(r2, SIZE, False)
    start_bgpd(r1)
    expect(session_without_r_bit(r1), "r1 is to wait for r2", count=90)
    evpn = len(VNIS) * SIZE.macs + 1
    expect(received(r1, evpn, SIZE.nets - 1), "r2's routes at r1", count=60)
    expect(deferred(r1, net_of(1)), "r1 does not defer", count=5)


def test_start(tgen, relay):
    "Both routers have BLUE, r1 is a restarter in all its instances."
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    start(tgen, SIZE)
    r1.net.killRouterDaemons(["bgpd"])
    start_bgpd(r1)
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
    for address in (WITH_IPV4, WITHOUT_IPV4):
        expect(blue_session(r1, address), "BLUE's session", count=60)
    expect(r1_holds(r1, SIZE, gone=True), "r2's routes", count=120)
    expect(blue_holds(r1, BLUE_NETS), "r2's routes in BLUE", count=60)
    gr = {"graceful-restart": {"rib-stale-time": STALE_TIME}}
    # each instance has a stale time of its own
    for instance in (DEFAULT_BGP, RED_BGP):
        edit_ok(r1, "merge", instance, {"frr-bgp:bgp": gr})


def connection_lost(tgen, relay, how):
    """The wait of vrf default ends, then the connection to zebra is lost with
    what bgpd sent since: a part in its queue, zebra's socket full (stall), or
    all of it sent, with the ends of vrf default and of RED (lose). Asserts that
    zebra hears no end before what bgpd sends again."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    SEEN.pop(how, None)
    as_at_first(tgen, relay)
    with Watch(tgen) as watch:
        restart_default(tgen)
        relay.do(how)
        log = Log(r1, "bgpd")
        r2_end_of_rib(r2, True)
        expect(selected(r1, net_of(1)), "the unicast routes", count=30)
        expect(selected(r1, net_of(SIZE.nets - 1)), "the unicast routes", count=30)
        expect(macs_selected(r1, SIZE), "the MACs", count=30)
        if how == "stall":
            assert queued(r1), "nothing queued for zebra"
        else:
            # RED's end comes behind that of vrf default
            for afi in (AFI["ipv4"], AFI["ipv6"]):
                expect(log.has(RED_COMPLETE % afi), "RED's end is sent", count=30)
            sent = "%d routes still queued"
            expect(lambda: sent % queued(r1) if queued(r1) else None, "all sent")
        heard = Heard(r1)
        relay.do("drop")
        rows = kept_rows()

        def all_again():
            missing = set(rows["l2vpn"] + rows["ipv4"]) - set(heard.events())
            return None if not missing else "%d rows not sent again" % len(missing)

        expect(all_again, "the new connection", count=60)
        # an end that is early came before them, one that is due later
        got = heard.events()
    SEEN[how] = {"watch": watch, "heard": heard}
    for family, rows in rows.items():
        end = ("complete", "default", {"ipv4": 1, "l2vpn": 3}[family])
        if end in got:
            late = set(rows) - set(got[: got.index(end)])
            assert not late, "%s: complete before %d rows" % (family, len(late))


def rows_kept(how):
    "No row that r2 still has was deleted from the kernel in the restart how."
    assert how in SEEN, "the restart did not come to its end"
    for tool in ("bridge", "ip"):
        no_gaps(SEEN[how]["watch"], tool, lambda row: row in KEPT)


def test_connection_lost_with_a_queue(tgen, relay):
    "bgpd has a part of its routes in the queue when the connection is lost."
    connection_lost(tgen, relay, "stall")


def test_connection_lost_with_a_queue_rows_kept(tgen, relay):
    "No row that r2 still has was deleted from the kernel."
    rows_kept("stall")


def test_connection_lost_with_a_queue_ends_the_wait(tgen, relay):
    """zebra hears the end in the new connection, and what r2 took away leaves
    the kernel."""
    assert "stall" in SEEN, "the restart did not come to its end"
    heard = SEEN["stall"]["heard"]
    expect(heard.ended("default", "ipv4", "l2vpn"), "the new connection", count=20)
    expect(heard.ended("RED", "ipv4", "ipv6"), "RED in the new connection", count=20)
    for family, rows in kept_rows().items():
        heard.end_is_behind("default", family, rows)
    expect(r1_holds(tgen.gears["r1"], SIZE), "what r2 took away", count=20)


def test_connection_lost_after_all_was_sent(tgen, relay):
    "bgpd has sent all, and zebra has not got it, when the connection is lost."
    connection_lost(tgen, relay, "lose")


def test_connection_lost_after_all_was_sent_rows_kept(tgen, relay):
    "No row that r2 still has was deleted from the kernel."
    rows_kept("lose")


def test_connection_lost_after_all_was_sent_stale_time(tgen, relay):
    """bgpd had sent the end when the connection was lost. What r2 took away
    leaves the kernel by zebra's stale time at the latest."""
    assert "lose" in SEEN, "the restart did not come to its end"
    holds = r1_holds(tgen.gears["r1"], SIZE)
    expect(holds, "what r2 took away", count=STALE_TIME + 20)


ANSWER = "Rcvd NH update %s/32" % LO["r2"]
END_OF_RIB = "rcvd End-of-RIB for L2VPN EVPN from %s"


def ends_unanswered(tgen, relay):
    """r1's bgpd restarts and has r2's routes and its End-of-RIB, and the relay
    holds back the question about r2's VTEP address. Returns r1's Log and Heard."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    r1.net.killRouterDaemons(["bgpd"])
    expect(session_up(tgen, False), "the session stays with bgpd stopped")
    r2_first_ones(r2, SIZE, False)
    # r2 comes after the load of the configuration
    r2.cmd_raises("ip link set r2-eth0 down")
    log, heard = Log(r1, "bgpd"), Heard(r1)
    try:
        start_bgpd(r1)
        relay.do("stall")
    finally:
        r2.cmd_raises("ip link set r2-eth0 up")
    expect(log.has(END_OF_RIB % "192.168.1.2"), "r2's End-of-RIB", count=90)
    evpn = len(VNIS) * SIZE.macs + 1
    expect(received(r1, evpn, SIZE.nets - 1), "r2's routes at r1", count=60)
    assert log.has(ANSWER)() is not None, "zebra has answered before"
    return log, heard


def test_next_hop_answered_after_the_wait(tgen, relay):
    """r2's routes and its End-of-RIB are there before bgpd's question about
    r2's VTEP address reaches zebra: none of the EVPN routes is valid when the
    wait ends. zebra hears the end behind them."""
    r1 = tgen.gears["r1"]
    SEEN.pop("asked", None)
    as_at_first(tgen, relay)
    with Watch(tgen) as watch:
        log, heard = ends_unanswered(tgen, relay)
        relay.do("pass")
        expect(log.has(ANSWER), "zebra's answer", count=30)
        expect(heard.ended("default", "ipv4", "l2vpn"), "the wait", count=60)
        expect(selected(r1, RED_KEPT, "RED"), "RED's import", count=60)
        expect(r1_holds(r1, SIZE), "at the end of the restart", count=60)
    SEEN["asked"] = {"watch": watch}
    heard.end_is_behind("default", "l2vpn", kept_rows()["l2vpn"])


@pytest.mark.parametrize("row", ["hosts", "router MAC", "next hop", RED_KEPT])
def test_next_hop_answered_after_the_wait_rows_kept(tgen, relay, row):
    "r2's hosts and RED's rows were not deleted from the kernel."
    assert "asked" in SEEN, "the restart did not come to its end"
    rows = KEPT if row == "hosts" else {row}
    tool = "bridge" if row in ("hosts", "router MAC") else "ip"
    no_gaps(SEEN["asked"]["watch"], tool, lambda got: got in rows)


# what zebra's replay of its EVPN state consists of, and the echo behind its end
REPLAY = [
    "ZEBRA_VNI_ADD",
    "ZEBRA_L3VNI_ADD",
    "ZEBRA_MACIP_ADD",
    "ZEBRA_IP_PREFIX_ROUTE_ADD",
    "ZEBRA_EVPN_IRB_HOLD",
    "ZEBRA_EVPN_REPLAY_DONE",
    "ZEBRA_EVPN_REPLAY_SYNC",
]
# r1's own host in each bridge domain
OWN = {vni: "00:cc:00:00:%02x:%02x" % (vni >> 8, vni & 255) for vni in VNIS}


def own_hosts(tgen, on):
    "r1 has a host of its own in each bridge domain, or not. r2 knows them."
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    for vni, mac in OWN.items():
        if not on:
            r1.cmd("ip link del own%d" % vni)
            continue
        r1.cmd_raises("ip link add own%d type dummy" % vni)
        r1.cmd_raises("ip link set own%d master br%d" % (vni, vni))
        r1.cmd_raises("ip link set own%d up" % vni)
        r1.cmd_raises("bridge fdb add %s dev own%d master static" % (mac, vni))

    def check():
        for vni, mac in OWN.items():
            if (mac in fdb_macs(r2, "vxlan%d" % vni, "r1")) != on:
                return "r1's host in VNI %d at r2: %s" % (vni, not on)
        return None

    expect(check, "r1's own hosts", count=30)


def behind_own_hosts(log):
    "Asserts that r2 (log) heard r1's End-of-RIB once, behind r1's own hosts."
    lines = log.text().splitlines()
    ends = [n for n, line in enumerate(lines) if END_OF_RIB % "192.168.1.1" in line]
    for vni, mac in OWN.items():
        first = [n for n, line in enumerate(lines) if mac in line and " rcvd " in line]
        assert first, "r2 has not got r1's host in VNI %d" % vni
        assert first[0] < ends[0], "End-of-RIB before the host: %s, %s" % (
            lines[ends[0]],
            lines[first[0]],
        )
    assert len(ends) == 1, "%d End-of-RIBs" % len(ends)


def test_replay_behind_the_wait(tgen, relay):
    """r2's routes, its End-of-RIB and the answer about its VTEP address are
    there before zebra's replay of its EVPN state: r1's bgpd has no VNI when the wait
    ends. The replay comes in one piece then, and the walk that puts r2's
    hosts into the VNIs begins behind its end. zebra hears the end behind the
    hosts, and r2 hears it behind r1's own."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    SEEN.pop("replay", None)
    as_at_first(tgen, relay)
    r2.vtysh_cmd("debug bgp updates in")
    try:
        own_hosts(tgen, True)
        with Watch(tgen) as watch:
            r1.net.killRouterDaemons(["bgpd"])
            expect(session_up(tgen, False), "the session stays with bgpd stopped")
            r2_first_ones(r2, SIZE, False)
            # r2 comes after the load of the configuration
            r2.cmd_raises("ip link set r2-eth0 down")
            log, heard, hears = Log(r1, "bgpd"), Heard(r1), Log(r2, "bgpd")
            relay.do(" ".join(["hold"] + [str(n) for n in zapi_commands(*REPLAY)]))
            try:
                start_bgpd(r1)
            finally:
                r2.cmd_raises("ip link set r2-eth0 up")
            expect(log.has(END_OF_RIB % "192.168.1.2"), "r2's End-of-RIB", count=90)
            evpn = len(VNIS) * SIZE.macs + 1
            expect(received(r1, evpn, SIZE.nets - 1), "r2's routes at r1", count=60)
            expect(log.has(ANSWER), "zebra's answer", count=30)
            assert macs_selected(r1, SIZE)() is not None, "r1 has its VNIs before"
            # the word would go now
            topotest.sleep(3, "nothing but the replay is open")
            want = {"evpnReplay": True}
            assert open_work(r1) == want, "the show: %s" % open_work(r1)
            relay.do("pass")
            expect(heard.ended("default", "ipv4", "l2vpn"), "the wait", count=60)
            expect(selected(r1, RED_KEPT, "RED"), "RED's import", count=60)
            expect(r1_holds(r1, SIZE), "at the end of the restart", count=60)
            end = hears.has(END_OF_RIB % "192.168.1.1")
            expect(end, "r1's End-of-RIB at r2", count=60)
        SEEN["replay"] = {"watch": watch}
    finally:
        relay.do("pass")
        r2.vtysh_cmd("no debug bgp updates in")
        own_hosts(tgen, False)
    heard.end_is_behind("default", "l2vpn", kept_rows()["l2vpn"])
    behind_own_hosts(hears)


@pytest.mark.parametrize("row", ["hosts", "router MAC", "next hop", RED_KEPT])
def test_replay_behind_the_wait_rows_kept(tgen, relay, row):
    "r2's hosts and RED's rows were not deleted from the kernel."
    assert "replay" in SEEN, "the restart did not come to its end"
    rows = KEPT if row == "hosts" else {row}
    tool = "bridge" if row in ("hosts", "router MAC") else "ip"
    no_gaps(SEEN["replay"]["watch"], tool, lambda got: got in rows)


def open_work(r1):
    "What the show names of zebra's work for r1's table of EVPN."
    tables = show(r1, "show bgp vrfs json")["vrfs"]["default"]["gracefulRestartTables"]
    row = [table for table in tables if table["addressFamily"] == "l2VpnEvpn"]
    return row[0].get("openWork") if row else None


def defer_time(r1, seconds=None):
    "r1 waits this long at most for the neighbors of vrf default, or the default time."
    leaf = DEFAULT_BGP + "/graceful-restart/select-defer-time"
    if seconds is None:
        edit_ok(r1, "remove", leaf)
        return
    gr = {"graceful-restart": {"select-defer-time": seconds}}
    edit_ok(r1, "merge", DEFAULT_BGP, {"frr-bgp:bgp": gr})


def logged_at(log, line):
    "When the daemon of log wrote its first line with line in it."
    return datetime.datetime.strptime(log.time_of(line), "%Y/%m/%d %H:%M:%S")


def test_next_hop_without_an_answer(tgen, relay):
    """zebra does not answer the question about r2's VTEP address. r1 holds its
    End-of-RIB back for the answer as long as a wait lasts, then r2 gets it."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    SEEN.pop("unanswered", None)
    as_at_first(tgen, relay)
    defer_time(r1, DEFER_TIME)
    try:
        with Watch(tgen) as watch:
            hears = Log(r2, "bgpd")
            log, heard = ends_unanswered(tgen, relay)
            want = {"nextHop": LO["r2"]}
            assert open_work(r1) == want, "the show: %s" % open_work(r1)
            # the time from r2's End-of-RIB on, its first seconds are over
            topotest.expect_within(
                hears.has(END_OF_RIB % "192.168.1.1"),
                None,
                DEFER_TIME + 15,
                "r1's End-of-RIB at r2",
            )
            assert log.has(ANSWER)() is not None, "zebra has answered"
            relay.do("pass")
            expect(log.has(ANSWER), "zebra's answer", count=30)
            expect(heard.ended("default", "ipv4", "l2vpn"), "the wait", count=60)
            expect(r1_holds(r1, SIZE), "at the end of the restart", count=60)
    finally:
        defer_time(r1)
    SEEN["unanswered"] = {"watch": watch}
    ended = logged_at(log, END_OF_RIB % "192.168.1.2")
    held = (logged_at(hears, END_OF_RIB % "192.168.1.1") - ended).total_seconds()
    assert held > DEFER_TIME - 2, "End-of-RIB went %.1f s after r2's" % held


def test_next_hop_without_an_answer_rows_kept(tgen, relay):
    "No row that r2 still has was deleted from the kernel."
    rows_kept("unanswered")


def test_zebra_comes_back_behind_the_wait(tgen, relay):
    """zebra goes in the wait of vrf default and comes back when it is over. It
    starts gracefully and takes the kernel's rows in. It gets bgpd's questions, its
    routes and the end of the wait in one connection: the end comes behind the
    routes, and only what r2 took away leaves the kernel."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    SEEN.pop("zebra", None)
    as_at_first(tgen, relay)
    restart_default(tgen)
    r1.net.killRouterDaemons(["zebra"])
    r2_end_of_rib(r2, True)
    expect(selected(r1, net_of(1)), "the unicast routes", count=30)
    with Watch(tgen) as watch:
        options = r1.net.daemons_options
        before = options.get("zebra", "")
        options["zebra"] = "%s -K %d" % (before, STALE_TIME)
        # a load of the configuration would reach bgpd too: only zebra is new
        try:
            error = r1.net.startRouterDaemons(["zebra"], replay_config=False)
        finally:
            options["zebra"] = before
        assert not error, "starting zebra: %s" % error
        expect(backends(r1), "zebra is no backend again", count=90)
        start = r1.vtysh_cmd("show evpn json", isjson=True)["leftoverRows"]
        assert start["startEndsInSeconds"] <= STALE_TIME, start
        # the debugs of the configuration, for the tests behind this one
        r1.vtysh_cmd("debug zebra events")
        complete = zebra_complete(r1, "default", ("ipv4", "l2vpn"))
        expect(complete, "the end of the wait", count=60)
        expect(selected(r1, RED_KEPT, "RED"), "RED's import", count=60)
        # what an earlier zebra wrote and no route names goes with the end of zebra's start
        expect(r1_holds(r1, SIZE), "at the end of zebra's start", count=STALE_TIME + 60)
    SEEN["zebra"] = {"watch": watch}


@pytest.mark.parametrize("row", ["hosts", "router MAC", "next hop", RED_KEPT])
def test_zebra_comes_back_behind_the_wait_rows_kept(tgen, relay, row):
    "From the start of the new zebra on none of r2's rows was deleted."
    assert "zebra" in SEEN, "the restart did not come to its end"
    rows = KEPT if row == "hosts" else {row}
    for tool in ("bridge", "ip"):
        no_gaps(SEEN["zebra"]["watch"], tool, lambda got: got in rows)


def blue_waits(tgen):
    """r1's bgpd restarts, the wait of vrf default ends, BLUE waits for r2 with
    all of its routes. One of them is gone meanwhile."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    for vrf in ("default", "BLUE"):
        r2_end_of_rib(r2, False, vrf)
    r1.net.killRouterDaemons(["bgpd"])
    expect(session_up(tgen, False), "the session stays with bgpd stopped")
    r2_blue_net(r2, False)
    heard = Heard(r1)
    start_bgpd(r1)
    expect(session_without_r_bit(r1), "r1 is to wait for r2", count=90)
    r2_end_of_rib(r2, True)
    expect(blue_session(r1, WITH_IPV4), "BLUE's session", count=90)
    expect(deferred(r1, BLUE_NETS[-1], "BLUE"), "BLUE does not wait", count=30)
    expect(heard.ended("default", "ipv4", "l2vpn"), "vrf default's wait", count=60)
    expect(heard.ended("RED", "ipv4"), "RED's wait", count=60)
    return heard


@pytest.mark.parametrize("deleted", [False, True], ids=["stays", "deleted"])
def test_behind_the_routes_of_another_instance(tgen, relay, deleted):
    """BLUE's wait ends while the queue is full of vrf default's hosts: zebra
    hears it behind BLUE's routes. Or BLUE is deleted before they leave:
    zebra hears of no end, and BLUE's routes leave the kernel."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    as_at_first(tgen, relay)
    heard = blue_waits(tgen)
    fill_the_queue(r1, r2, relay)
    r2_end_of_rib(r2, True, "BLUE")
    expect(selected(r1, BLUE_NETS[-1], "BLUE"), "BLUE's routes", count=30)
    assert queued(r1), "nothing queued for zebra"
    if deleted:
        edit_ok(r1, "remove", BLUE_BGP)
    relay.do("pass")
    last = ("mac", VNIS[-1], mac_of(VNIS[-1], MORE[-1]))

    def all_hosts():
        return None if last in heard.events() else "%s %d %s missing" % last

    expect(all_hosts, "the queue goes on", count=60)
    if deleted:
        said = [event for event in heard.events() if event[:2] == ("complete", "BLUE")]
        assert ("complete", "BLUE", 1) not in said, "a deleted instance: %s" % said
        expect(blue_holds(r1, []), "without BLUE", count=30)
    else:
        expect(heard.ended("BLUE", "ipv4"), "BLUE's wait", count=20)
        rows = [("route", "BLUE", net) for net in BLUE_NETS[1:]]
        heard.end_is_behind("BLUE", "ipv4", rows)
        expect(blue_holds(r1, BLUE_NETS[1:]), "BLUE's routes", count=30)


def test_wait_opens_after_the_table_ended(tgen, relay):
    """BLUE's IPv4 table ends with nobody to wait for, a neighbor gets the family
    after that and the table waits for it. All of it with the queue full.
    zebra hears the end of the wait behind the routes of the wait. The routes of
    the bgpd before are gone by then: the new one had no BLUE at its load."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    as_at_first(tgen, relay)
    for vrf in ("default", "BLUE"):
        r2_end_of_rib(r2, False, vrf)
    r1.net.killRouterDaemons(["bgpd"])
    expect(session_up(tgen, False), "the session stays with bgpd stopped")
    r2_blue_net(r2, False)
    for address in (WITH_IPV4, WITHOUT_IPV4):
        r2_blue_neighbor(r2, address, False)
    # the new bgpd gets BLUE after its load, which opens every table's wait
    edit_ok(r1, "remove", BLUE_BGP)
    heard = Heard(r1)
    start_bgpd(r1)
    expect(session_without_r_bit(r1), "r1 is to wait for r2", count=90)
    r2_end_of_rib(r2, True)
    expect(heard.ended("default", "ipv4", "l2vpn"), "its wait", count=60)
    expect(blue_holds(r1, []), "BLUE's old routes end", count=30)
    log = Log(r1, "bgpd")
    entry = blue(r1)
    # no neighbor has the family IPv4 unicast yet
    first = entry[VRF_LIST][0]["frr-bgp:bgp"]["neighbor"][0]
    first["address-family"] = {"ipv4-unicast": {"admin-state": "disable"}}
    edit_ok(r1, "merge", BLUE, entry)
    # it names the route that has the next hop
    answer = "Rcvd NH update %s0/24" % WITH_IPV4[:-1]
    expect(log.has(answer), "zebra's answer about BLUE's next hop", count=30)
    fill_the_queue(r1, r2, relay)
    r2_blue_neighbor(r2, WITHOUT_IPV4, True)
    expect(blue_session(r1, WITHOUT_IPV4), "the peer without IPv4", count=60)
    ended = "VRF BLUE: Starting deferred path selection for IPv4 Unicast"
    opened = "VRF BLUE: Started path-select deferral timer for IPv4 Unicast"
    expect(log.has(ended), "BLUE's IPv4 table ends", count=20)
    assert log.has(opened)() is not None, "BLUE's IPv4 table waited before"
    first["address-family"] = {"ipv4-unicast": {"admin-state": "enable"}}
    edit_ok(r1, "merge", BLUE_BGP, {"frr-bgp:bgp": {"neighbor": [first]}})
    r2_blue_neighbor(r2, WITH_IPV4, True)
    expect(blue_session(r1, WITH_IPV4), "the peer with IPv4", count=60)
    expect(log.has(opened), "BLUE's IPv4 table waits", count=20)
    expect(deferred(r1, BLUE_NETS[-1], "BLUE"), "BLUE defers", count=20)
    r2_end_of_rib(r2, True, "BLUE")
    expect(selected(r1, BLUE_NETS[-1], "BLUE"), "BLUE's routes", count=30)
    assert queued(r1), "nothing queued for zebra"
    relay.do("pass")
    expect(heard.ended("BLUE", "ipv4"), "BLUE's wait", count=60)
    expect(blue_holds(r1, BLUE_NETS[1:]), "BLUE's routes", count=60)
    rows = [("route", "BLUE", net) for net in BLUE_NETS[1:]]
    heard.end_is_behind("BLUE", "ipv4", rows)


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
