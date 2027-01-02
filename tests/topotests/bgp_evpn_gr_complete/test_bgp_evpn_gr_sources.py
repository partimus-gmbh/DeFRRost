#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
bgpd restarts and one VRF, whose routes others take over, waits longest.

SRC is a VRF of r1 with a customer: a VRF of r2 of its own, CE, on the second
link. SRC exports its routes to the VPN. DST and RED have no neighbor and
import them by their route target, r2 gets them as VPN routes of vrf default and
as EVPN type 5 routes of RED. When r1's bgpd restarts, CE's session comes
back when every other table of r1 has ended its wait. (A route of CE that r1
has already goes to the VPN and to DST before SRC selects it.)

Nobody may be told that a table is complete before it has the routes of the
VRFs that feed it: neither zebra, which removes DST's routes then, nor
r2, which removes those of the VPN and of the fabric. The order is read from
the logs of r1's zebra and r2's bgpd. All of it with and without bgpd -K.

SRC imports from DST too in the last restart: neither waits for ever.

A bgpd that is not to send End-of-RIB sleeps when it has nothing to do.
"""

import datetime
import os
import re
import sys

import pytest
from lib import topotest
from lib.mgmt_edit import edit_ok, VRF_LIST

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)
from gr_complete_lib import (
    cpu_seconds,
    DEFAULT_BGP,
    expect,
    Heard,
    Log,
    neighbor,
    r1_mode,
    R2,
    r2_end_of_rib,
    RED_BGP,
    selected,
    session_up,
    session_without_r_bit,
    show,
    Size,
    start,
    start_bgpd,
    topology,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

SIZE = Size(macs=3, nets=0)
ADDR = {"r1": "192.168.2.1", "r2": "192.168.2.2"}
VRF_OF = {"r1": "SRC", "r2": "CE"}
R2_PEER = "192.168.1.1"
SRC_NET = "10.60.1.0/24"
DST_NET = "10.70.1.0/24"
# the customer's route as r2 gets it, by family
NET_AT_R2 = {"IPv4 VPN": " " + SRC_NET, "L2VPN EVPN": "[5]:[0]:[24]:[10.60.1.0]"}
TARGET = {"SRC": 1, "DST": 2}
# the selection deferral of r1's instances with a neighbor
DEFER = 40
DST_BGP = "/frr-vrf:vrf[name='DST']/frr-bgp:bgp"
SRC_BGP = "/frr-vrf:vrf[name='SRC']/frr-bgp:bgp"
OPTIONS = pytest.mark.parametrize("options", ["", "-K"], ids=["plain", "restart-flag"])
# what the restarts leave for the tests after them: {options: (zebra's log, r2's lines)}
SEEN = {}
# r1's instances while SRC waits: {options: {vrf: its show}}
WAITS = {}


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = topology(request.module.__name__, SIZE)
    for name, vrf in VRF_OF.items():
        router = tgen.gears[name]
        router.cmd_raises("ip link add %s type vrf table 20" % vrf)
        router.cmd_raises("ip link set %s up" % vrf)
        router.cmd_raises("ip link set %s-eth1 master %s" % (name, vrf))
        router.cmd_raises("ip addr add %s/24 dev %s-eth1" % (ADDR[name], name))
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link add DST type vrf table 30")
    r1.cmd_raises("ip link set DST up")
    yield tgen
    tgen.stop_topology()


def target(vrf):
    "The route target of vrf, as a list for the model."
    return {"as2": [{"global-admin": 65000, "local-admin": TARGET[vrf]}]}


def leaking(vrf):
    "vrf exports its routes to the VPN with its target."
    return {
        "export-label": 100 + TARGET[vrf],
        "export-route-distinguisher": {
            "as2": {"administrator": 65000, "assigned-number": TARGET[vrf]}
        },
        "export-route-target": target(vrf),
        "export-to-vpn": True,
    }


def imports(r1, bgp, vrf):
    "r1's instance at the path bgp imports the routes of vrf by their target."
    leaves = {"import-route-target": target(vrf), "import-from-vpn": True}
    family = {"ipv4-unicast": {"vpn-leaking": leaves}}
    edit_ok(r1, "merge", bgp, {"frr-bgp:bgp": {"address-family": family}})


def instance(router_id, net, peer=None):
    "An instance that originates net, with the neighbor peer."
    bgp = {
        "autonomous-system": 65000,
        "router-id": router_id,
        "network-requires-rib-route": False,
        "address-family": {"ipv4-unicast": {"network": [{"prefix": net}]}},
    }
    if peer:
        bgp["neighbor-defaults"] = {
            "timers": {"connect-retry": 1},
            "address-family": {"ipv4-unicast": {"admin-state": "enable"}},
        }
        bgp["neighbor"] = [{"address": peer, "remote-as": 65000}]
    return bgp


def configure(r1, r2):
    "The VRFs, the VPN session and the type 5 route of RED."
    log = Log(r2, "bgpd")
    ce = instance(ADDR["r2"], SRC_NET, ADDR["r1"])
    ce["graceful-restart"] = {"restart-time": 2}
    # shut down first: enabling it starts the window with the short restart time
    ce["admin-state"] = "disable"
    entry = {"name": "CE", "type": "underlay", "frr-bgp:bgp": ce}
    edit_ok(r2, "merge", "/frr-vrf:vrf[name='CE']", {VRF_LIST: [entry]})
    edit_ok(r2, "remove", "/frr-vrf:vrf[name='CE']/frr-bgp:bgp/admin-state")
    expect(log.has("VRF CE: Startup timer expired"), "r2's startup window in CE")
    src = instance(ADDR["r1"], "10.60.2.0/24", ADDR["r2"])
    src["address-family"]["ipv4-unicast"]["vpn-leaking"] = leaking("SRC")
    dst = instance("10.0.0.1", DST_NET)
    dst["address-family"]["ipv4-unicast"]["vpn-leaking"] = leaking("DST")
    for name, bgp in (("SRC", src), ("DST", dst)):
        entry = {"name": name, "type": "tenant", "frr-bgp:bgp": bgp}
        edit_ok(r1, "merge", "/frr-vrf:vrf[name='%s']" % name, {VRF_LIST: [entry]})
    imports(r1, DST_BGP, "SRC")
    imports(r1, RED_BGP, "SRC")
    vpn = {"address-family": {"ipv4-vpn": {"admin-state": "enable"}}}
    for router in (r1, r2):
        edit_ok(
            router,
            "merge",
            DEFAULT_BGP,
            {"frr-bgp:bgp": {"neighbor-defaults": vpn}},
        )
    type5 = {"ip-prefix-routes": {"ipv4": {"advertise": "enable"}}}
    domain = {"name": "dc", "evpn": dict(type5, l3vni=4001)}
    l3vpn = RED_BGP.replace("frr-bgp:bgp", "frr-services:l3vpn")
    edit_ok(r1, "merge", l3vpn, {"frr-services:l3vpn": {"domain": [domain]}})
    r2.vtysh_cmd("debug bgp updates in")


def end_of_rib(family):
    "What r2's bgpd logs of r1's End-of-RIB of family."
    return "End-of-RIB for %s from %s in vrf default" % (family, R2_PEER)


def route_line(net):
    "A pattern for the line r2's bgpd logs of a route of net from r1's vrf default."
    return re.compile(r" %s\S* rcvd RD .*%s" % (re.escape(R2_PEER), re.escape(net)))


def has_route(log, net):
    "A check: r2's log has a route of net from r1's vrf default."

    def check():
        return None if route_line(net).search(log.text()) else "no route %s" % net

    return check


def customer_up(r1):
    "A check: SRC's session to CE is Established."

    def check():
        state = neighbor(r1, ADDR["r2"], "SRC").get("bgpState")
        return None if state == "Established" else "SRC: %s" % state

    return check


def customer(r2, there):
    "CE has its session to r1, or shuts it."
    peer = {"address": ADDR["r1"], "admin-state": "enable" if there else "disable"}
    ce = "/frr-vrf:vrf[name='CE']/frr-bgp:bgp"
    edit_ok(r2, "merge", ce, {"frr-bgp:bgp": {"neighbor": [peer]}})


def restart(tgen, options):
    """r1's bgpd restarts with options. CE's session comes when RED, the last of
    the other tables, has ended its wait. Returns what zebra heard and r2's log
    from the restart on."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    # vrf default's comes behind bgpd's load, whose end opens the waits
    r2_end_of_rib(r2, False)
    old = r1.net.daemons_options.get("bgpd", "")
    r1.net.killRouterDaemons(["bgpd"])
    expect(session_up(tgen, False), "the session stays with bgpd stopped")
    customer(r2, False)
    heard, log = Heard(r1), Log(r2, "bgpd")
    r1.net.daemons_options["bgpd"] = (old + " " + options).strip()
    try:
        start_bgpd(r1)
    finally:
        r1.net.daemons_options["bgpd"] = old
    expect(session_without_r_bit(r1), "r1 is to wait for r2", count=90)
    r2_end_of_rib(r2, True)
    # RED's own wait ends with that of EVPN, but zebra hears it behind SRC's
    expect(heard.ended("default", "l2vpn"), "the wait of EVPN", count=60)
    topotest.sleep(5, "RED selects, and r1 sends its neighbors what it has")
    assert heard.ended("SRC", "ipv4")() is not None, "SRC's wait is over before"
    WAITS[options] = show(r1, "show bgp vrfs json")["vrfs"]
    customer(r2, True)
    expect(customer_up(r1), "SRC's session", count=30)
    expect(selected(r1, SRC_NET, "SRC"), "the route of the customer", count=30)
    expect(selected(r1, SRC_NET, "DST"), "its copy", count=30)
    # with bgpd -K r1 advertises when the last timer of its restart is over
    for family, net in NET_AT_R2.items():
        expect(log.has("rcvd " + end_of_rib(family)), "r2's log", count=DEFER + 20)
        expect(has_route(log, net), "r2's log", count=30)
    return heard, log.text().splitlines()


def seen(options):
    "zebra's and r2's log of the restart with options."
    assert options in SEEN, "the restart did not come to its end"
    return SEEN[options]


def logged_at(line):
    "The time of a line of a daemon's log."
    return datetime.datetime.strptime(" ".join(line.split()[:2]), "%Y/%m/%d %H:%M:%S")


def end_of_rib_is_behind(lines, family):
    """Asserts that r2 got r1's End-of-RIB of family once, behind the customer's
    route."""
    ends = [n for n, line in enumerate(lines) if end_of_rib(family) in line]
    route = route_line(NET_AT_R2[family])
    first = [n for n, line in enumerate(lines) if route.search(line)][0]
    assert first < ends[0], "%s: End-of-RIB before the route: %s, %s" % (
        family,
        lines[ends[0]],
        lines[first],
    )
    assert len(ends) == 1, "%s: %d End-of-RIBs" % (family, len(ends))


def test_start(tgen):
    "r1 is a restarter in every instance and has the customer's route twice."
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    start(tgen, SIZE)
    configure(r1, r2)
    gr = {"graceful-restart": {"select-defer-time": DEFER}}
    for bgp in (DEFAULT_BGP, SRC_BGP):
        edit_ok(r1, "merge", bgp, {"frr-bgp:bgp": gr})
    r1_mode(r1, "instances")
    expect(session_without_r_bit(r1), "the session as a restarter", count=60)
    expect(selected(r1, SRC_NET, "DST"), "the leaked route", count=60)


def nothing_left(r1):
    "A check that every word of a restart is given and no table of r1 waits."

    def check():
        vrfs = show(r1, "show bgp vrfs json")["vrfs"]
        for vrf in ("SRC", "DST", "RED", "default"):
            for table in vrfs[vrf]["gracefulRestartTables"]:
                said = (table.get("zebraWord", "none"), table["neighborWord"])
                if said != ("none", "none") or "waitsFor" in table:
                    return "%s: %s" % (vrf, table)
        return None

    return check


@pytest.mark.parametrize("sends", [True, False], ids=["end-of-rib", "none"])
def test_bgpd_sleeps(tgen, sends):
    """r1 sends End-of-RIB or is not to: with nothing to do bgpd uses no
    processor time, in a session that is new. The VRFs without a neighbor became
    restarters by a commit: until bgpd has run for 120 s a neighbor of theirs
    could still come and begin a wait, and End-of-RIB waits for that."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    expect(nothing_left(r1), "what r1 waits for", count=130)
    log = Log(r2, "bgpd")
    leaf = {"graceful-restart": {"send-end-of-rib": sends}}
    edit_ok(r1, "merge", DEFAULT_BGP, {"frr-bgp:bgp": leaf})
    try:
        before = neighbor(r1, R2)["connectionsEstablished"]
        r1.vtysh_cmd("clear bgp %s" % R2)

        def again():
            now = neighbor(r1, R2).get("connectionsEstablished", 0)
            return None if now > before else "%d sessions" % now

        expect(again, "the new session", count=60)
        topotest.sleep(5, "bgpd has sent its routes")
        used = cpu_seconds(r1, "bgpd", 5)
        assert used < 1, "%.1f s of processor time in 5 s" % used
        end = "rcvd End-of-RIB for L2VPN EVPN from %s" % R2_PEER
        assert (end in log.text()) == sends, "r2's log of End-of-RIB: %s" % log.path
    finally:
        edit_ok(r1, "remove", DEFAULT_BGP + "/graceful-restart/send-end-of-rib")


@OPTIONS
def test_every_wait_ends(tgen, options):
    "r1's bgpd restarts: zebra hears the end of the wait of every table."
    SEEN[options] = restart(tgen, options)
    heard, _ = SEEN[options]
    for vrf in ("SRC", "DST", "RED", "default"):
        expect(heard.ended(vrf, "ipv4"), "the wait of %s" % vrf, count=30)
    expect(heard.ended("default", "l2vpn"), "the wait of EVPN", count=30)


@OPTIONS
def test_zebra_hears_the_end_behind_a_leaked_route(options):
    "DST is complete behind the route it imports by its route target."
    heard, _ = seen(options)
    heard.end_is_behind("DST", "ipv4", [("route", "DST", SRC_NET)])


@OPTIONS
def test_vpn_neighbor_hears_the_end_behind_the_route(options):
    "r2 gets End-of-RIB of the VPN behind the route of the VRF that waits."
    _, lines = seen(options)
    end_of_rib_is_behind(lines, "IPv4 VPN")


@OPTIONS
def test_fabric_hears_the_end_behind_a_type5_route(options):
    "r2 gets End-of-RIB of L2VPN EVPN behind the type 5 route RED makes of it."
    _, lines = seen(options)
    end_of_rib_is_behind(lines, "L2VPN EVPN")


@OPTIONS
def test_neighbors_hear_the_end_at_once(options):
    """r2 gets both with the end of DST, which waits for SRC as they do, and not
    when a timer of r1 is over. With bgpd -K the updates wait too, and r2 is no
    neighbor of SRC, whose end lets them go."""
    heard, lines = seen(options)
    end = re.compile(r"vrf DST\(\d+\) route update complete for AFI 1,")
    ended = [line for line in heard.text().splitlines() if end.search(line)]
    assert ended, "zebra heard of no end of DST"
    for family in NET_AT_R2:
        got = [line for line in lines if end_of_rib(family) in line]
        late = (logged_at(got[-1]) - logged_at(ended[0])).total_seconds()
        assert late <= 2, "%s: End-of-RIB %d s behind the end" % (family, late)


@OPTIONS
def test_two_vrfs_that_import_from_each_other(tgen, options):
    "SRC imports DST's routes too: zebra hears the end of both waits."
    r1 = tgen.gears["r1"]
    imports(r1, SRC_BGP, "DST")
    expect(selected(r1, DST_NET, "SRC"), "DST's route in SRC", count=30)
    heard, _ = restart(tgen, options)
    for vrf in ("SRC", "DST"):
        expect(heard.ended(vrf, "ipv4"), "the wait of %s" % vrf, count=30)


@OPTIONS
def test_show_names_what_a_table_waits_for(options):
    """In SRC's wait nobody has heard of the end of a table that gets its routes,
    and the show names it. Of the table of EVPN only r2 has not."""
    assert options in WAITS, "the restart did not come to SRC's wait"

    def row(vrf, family):
        tables = WAITS[options][vrf]["gracefulRestartTables"]
        return [table for table in tables if table["addressFamily"] == family][0]

    src = {"vrf": "SRC", "addressFamily": "ipv4Unicast"}
    for vrf in ("SRC", "DST", "RED"):
        want = {"zebraWord": "owed", "neighborWord": "owed", "waitsFor": src}
        got = row(vrf, "ipv4Unicast")
        assert {key: got.get(key) for key in want} == want, "%s: %s" % (vrf, got)
    evpn = row("default", "l2VpnEvpn")
    assert (evpn["zebraWord"], evpn["neighborWord"]) == ("none", "owed"), evpn
    assert evpn["waitsFor"]["vrf"] == "RED", evpn
    vpn = row("default", "ipv4Vpn")
    assert vpn["neighborWord"] == "owed" and "zebraWord" not in vpn, vpn
    assert vpn["waitsFor"]["vrf"] in ("SRC", "DST"), vpn


def test_show_has_nothing_left(tgen):
    "Behind the last restart every word is given and no table waits."
    expect(nothing_left(tgen.gears["r1"]), "the show", count=10)


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
