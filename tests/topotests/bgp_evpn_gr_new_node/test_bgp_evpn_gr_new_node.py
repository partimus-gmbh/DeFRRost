#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
r1 boots: its zebra is new as well as its bgpd, and the kernel has no route of
before. Its neighbors must not send traffic by the routes of before the boot.

    r1 --+-- s1 (10.0.0.0/24, VRF default)     r1 --- s2 (10.100.13.0/24) --- r3
    r2 --+                                     r2 --- s3 (10.100.23.0/24) --- r3
    r4 --+

r3 tells 10.100.3.0/24 to the tenant red of r1 and of r2, and both tell it to r4
by EVPN. r4 uses one path, that of r1. The way back from r3 is by r2 alone. r1
restarts gracefully, and red has one more neighbor there that never comes. Of
another AS it is directly connected, and while red waits for it no route of red is
selected. Of the same AS nobody knows how far away it is.

The default instances of r3 and r4 start shut down with a short restart time: the
test enables them, which starts their startup window again with that time. Nobody
waits for a neighbor that says it restarts.
"""

import json
import os
import re
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(os.path.join(CWD, "../bgp_evpn_gr_complete"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import edit_ok
from lib.topogen import Topogen, get_topogen
from gr_complete_lib import RELAY, Relay, zapi_commands

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

DEFAULT_BGP = "/frr-vrf:vrf[name='default']/frr-bgp:bgp"
RED_BGP = "/frr-vrf:vrf[name='red']/frr-bgp:bgp"
GONE = "10.100.13.9"
FAR = "10.100.3.0/24"
# a ping each 20 ms
INTERVAL = 0.02
# in s: what the tables of r1 wait at most, and what r4 may lose behind the new session
DEFER = 25
LOST = 3


def build_topo(tgen):
    for name in ("r1", "r2", "r3", "r4"):
        tgen.add_router(name)
    for number, ends in enumerate((("r1", "r2", "r4"), ("r1", "r3"), ("r2", "r3")), 1):
        switch = tgen.add_switch("s%d" % number)
        for name in ends:
            switch.add_link(tgen.gears[name])


def _lan(node, vrf=None):
    node.cmd_raises("ip link add lan-red type dummy")
    if vrf:
        node.cmd_raises("ip link set lan-red master %s" % vrf)
    node.cmd_raises("ip link set lan-red up")


def _tenant(node):
    number = int(node.name[1])
    for line in (
        "sysctl -w net.ipv4.ip_forward=1",
        "sysctl -w net.ipv4.conf.all.rp_filter=0",
        "sysctl -w net.ipv4.conf.default.rp_filter=0",
        "ip link add red type vrf table 1001",
        "ip link set red up",
        "ip link add br600 address 00:00:5e:00:53:2%d type bridge stp_state 0" % number,
        "ip link set br600 master red addrgenmode none",
        "ip link add vxlan600 type vxlan id 600 dstport 4789 local 10.0.0.%d nolearning"
        % number,
        "ip link set vxlan600 master br600 addrgenmode none",
        "ip link set vxlan600 up",
        "ip link set br600 up",
    ):
        node.cmd_raises(line)
    _lan(node, "red")


def setup_module(mod):
    if not topotest.platform_has_vrf() or not topotest.platform_has_evpn():
        pytest.skip("platform does not support VRF or EVPN")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for name in ("r1", "r2", "r4"):
        _tenant(tgen.gears[name])
    for name in ("r1", "r2"):
        tgen.gears[name].cmd_raises("ip link set %s-eth1 master red" % name)
    r3 = tgen.gears["r3"]
    for conf in ("all", "r3-eth0", "r3-eth1"):
        r3.cmd_raises("sysctl -w net.ipv4.conf.%s.rp_filter=0" % conf)
    _lan(r3)
    for name in ("r1", "r2", "r3", "r4"):
        tgen.gears[name].load_frr_config(os.path.join(CWD, name, "frr.conf"))
    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


def _start_ended(name):
    path = os.path.join(get_topogen().gears[name].gearlogdir, "bgpd.log")
    with open(path, errors="replace") as f:
        return "VRF default: Startup timer expired" in f.read()


def _by():
    "The next hop that the kernel of r4 has for the network behind r3"
    out = get_topogen().gears["r4"].cmd_raises("ip -j route show vrf red %s" % FAR)
    routes = json.loads(out or "[]")
    return routes[0].get("gateway") if routes else None


def _kernel_has(node):
    out = node.cmd_raises("ip -j route show table all proto bgp")
    return [route["dst"] for route in json.loads(out or "[]")]


def _ready():
    "r4 sends by r1, and both leaves have the route of r3 themselves"
    tgen = get_topogen()
    for name in ("r1", "r2"):
        topotest.run_and_expect(
            lambda: FAR in _kernel_has(tgen.gears[name]), True, count=90, wait=1
        )
    _, got = topotest.run_and_expect(_by, "10.0.0.1", count=90, wait=1)
    assert got == "10.0.0.1", "r4 does not send by r1: %s" % got


def _established(node, address):
    out = node.vtysh_cmd("show bgp neighbors %s json" % address, isjson=True)
    return out.get(address, {}).get("bgpState") == "Established"


def _boots(node):
    """The machine is new: it goes without a word to anybody, and neither its
    daemons nor its kernel have anything of before."""
    links = ["%s-eth%d" % (node.name, number) for number in (0, 1)]
    for link in links:
        node.cmd_raises("ip link set %s down" % link)
    node.net.killRouterDaemons(["zebra", "bgpd"])
    # the routes go with the next hops they use, a flush of the routes leaves those
    # (11 is the protocol zebra, ip nexthop does not know the name)
    node.cmd_raises("ip nexthop flush proto 11")
    for table in ("1001", "main"):
        node.cmd_raises("ip route flush table %s proto bgp" % table)
    node.cmd_raises("ip neigh flush dev br600 nud all; bridge fdb flush dev vxlan600")
    assert not _kernel_has(node), "the node is not new"
    error = node.net.startRouterDaemons(["zebra", "bgpd"])
    assert not error, "starting zebra and bgpd: %s" % error
    for link in links:
        node.cmd_raises("ip link set %s up" % link)


def _says_preserved(node, address, family="l2VpnEvpn"):
    "Whether the last OPEN from address said that forwarding was preserved"
    out = node.vtysh_cmd("show bgp neighbors %s json" % address, isjson=True)
    families = out[address]["neighborCapabilities"]["addressFamiliesByPeer"]
    return families[family].get("preserved", False)


def _nothing_kept(node):
    "The tables of the tenant and of EVPN that waited for nobody, by the show"
    vrfs = node.vtysh_cmd("show bgp vrfs json", isjson=True)["vrfs"]
    return {
        (vrf, table["addressFamily"])
        for vrf, family in (("default", "l2VpnEvpn"), ("red", "ipv4Unicast"))
        for table in vrfs[vrf].get("gracefulRestartTables", [])
        if table["addressFamily"] == family and table.get("nothingKept")
    }


NOTHING = {("default", "l2VpnEvpn"), ("red", "ipv4Unicast")}


def _gaps(path, since, until):
    "The times without an answer between the two, those of more than 0.2 s"
    with open(path) as f:
        times = [float(t) for t in re.findall(r"^\[(\d+\.\d+)\]", f.read(), re.M)]
    times = [since] + [t for t in times if since < t < until] + [until]
    return [
        (round(a - since, 1), round(b - a, 1))
        for a, b in zip(times, times[1:])
        if b - a > 0.2
    ]


def test_start():
    "r3 and r4 have ended their start: they do not say that they restart"
    for name in ("r3", "r4"):
        edit_ok(get_topogen().gears[name], "remove", DEFAULT_BGP + "/admin-state")
        _, got = topotest.run_and_expect(
            lambda: _start_ended(name), True, count=60, wait=1
        )
        assert got, "%s: the end of its start" % name


@pytest.mark.parametrize("gone", ("internal", "external"))
@pytest.mark.parametrize("preserve", (False, True), ids=("off", "on"))
def test_a_node_boots(preserve, gone, record_property):
    """What r4 sends arrives as soon as r1 is back, whether or not the configuration
    of r1 says that it keeps the state of forwarding: it kept nothing."""
    tgen = get_topogen()
    r1, r4 = tgen.gears["r1"], tgen.gears["r4"]
    # of the instance: a start loads the settings of all instances again
    data = {"graceful-restart": {"preserve-forwarding-state": preserve}}
    edit_ok(r1, "merge", DEFAULT_BGP, {"frr-bgp:bgp": data})
    edit_ok(r1, "remove", RED_BGP + "/neighbor[address='%s']" % GONE)
    entry = {"address": GONE, "remote-as": gone}
    edit_ok(r1, "merge", RED_BGP, {"frr-bgp:bgp": {"neighbor": [entry]}})
    _ready()

    pings = os.path.join(r4.gearlogdir, "ping-%s-%s.txt" % (preserve, gone))
    command = (
        "ip vrf exec red ping -D -n -i %s -W 1 -I 10.100.4.1 10.100.3.1" % INTERVAL
    )
    ping = r4.popen(["bash", "-c", "exec %s > %s" % (command, pings)])
    try:
        topotest.sleep(1, "pings before the boot")
        _boots(r1)
        linked = time.time()
        topotest.run_and_expect(
            lambda: _established(r1, "10.0.0.4"), True, count=300, wait=0.2
        )
        back = time.time()
        seen = []
        while time.time() - back < DEFER + 15:
            now = _by()
            if not seen or seen[-1][1] != now:
                seen.append((round(time.time() - back, 1), now))
            topotest.sleep(0.2, "the next look at r4")
        end = time.time()
    finally:
        ping.terminate()
        ping.wait(timeout=10)
    record_property("the session is back behind the link, s", round(back - linked, 1))
    record_property("r4 sends by", str(seen))
    gaps = _gaps(pings, back, end)
    record_property("no answer: from the session on, for, s", str(gaps))
    lost = sum(gap for _, gap in gaps)
    assert lost < LOST, "no answer for %.1f s: %s, r4 sends by %s" % (lost, gaps, seen)
    assert (
        _nothing_kept(r1) == NOTHING
    ), "the show does not say why nobody was waited for"


@pytest.mark.parametrize(
    "daemons, options",
    ((["bgpd"], None), (["zebra", "bgpd"], " -K 60")),
    ids=("bgpd", "zebra-with-the-routes-of-the-kernel"),
)
def test_a_restart_that_keeps_the_routes(daemons, options, record_property):
    """bgpd alone is new, or zebra as well and goes on with what the kernel has: r1
    says that it went on forwarding, and its tables wait for the neighbor that is
    gone. r4 stays, and nothing is lost."""
    tgen = get_topogen()
    r1, r4 = tgen.gears["r1"], tgen.gears["r4"]
    _ready()
    pings = os.path.join(r4.gearlogdir, "ping-kept-%s.txt" % len(daemons))
    command = (
        "ip vrf exec red ping -D -n -i %s -W 1 -I 10.100.4.1 10.100.3.1" % INTERVAL
    )
    ping = r4.popen(["bash", "-c", "exec %s > %s" % (command, pings)])
    before = r1.net.daemons_options.get("zebra", "")
    try:
        topotest.sleep(1, "pings before the restart")
        begin = time.time()
        r1.net.killRouterDaemons(daemons)
        r1.net.daemons_options["zebra"] = before + (options or "")
        error = r1.net.startRouterDaemons(daemons)
        assert not error, "starting %s: %s" % (daemons, error)
        topotest.run_and_expect(
            lambda: _established(r1, "10.0.0.4"), True, count=300, wait=0.2
        )
        assert _says_preserved(r4, "10.0.0.1"), "r1 says that nothing was kept"
        assert not _nothing_kept(r1), "the show says that nothing was kept"
        topotest.sleep(DEFER + 5, "the wait of the tables and what comes behind it")
        end = time.time()
    finally:
        r1.net.daemons_options["zebra"] = before
        ping.terminate()
        ping.wait(timeout=10)
    gaps = _gaps(pings, begin, end)
    record_property("no answer: from the restart on, for, s", str(gaps))
    assert sum(gap for _, gap in gaps) < LOST, "no answer: %s" % gaps


def test_a_boot_with_the_option_of_a_restart(record_property):
    """zebra is always started with -K here, and the machine boots: the kernel has no
    route of before, and red says so. Of the EVPN state nobody knows it."""
    r1 = get_topogen().gears["r1"]
    _ready()
    before = r1.net.daemons_options.get("zebra", "")
    r1.net.daemons_options["zebra"] = before + " -K 60"
    try:
        _boots(r1)
        topotest.run_and_expect(
            lambda: _established(r1, "10.0.0.4"), True, count=300, wait=0.2
        )
    finally:
        r1.net.daemons_options["zebra"] = before
    said = _nothing_kept(r1)
    record_property("nothing kept", str(sorted(said)))
    assert said == {("red", "ipv4Unicast")}, said


@pytest.fixture
def relay():
    "bgpd of r1 has its connection to zebra through it from its next start on."
    r1 = get_topogen().gears["r1"]
    options = r1.net.daemons_options
    before = options.get("bgpd", "")
    between = Relay(r1)
    options["bgpd"] = "%s -z %s" % (before, RELAY)
    yield between
    options["bgpd"] = before
    between.do("pass")
    r1.net.killRouterDaemons(["bgpd"])
    between.close()
    error = r1.net.startRouterDaemons(["bgpd"])
    assert not error, "starting bgpd: %s" % error
    _ready()


@pytest.mark.parametrize(
    "held",
    (("ZEBRA_GR_KEPT", "ZEBRA_VRF_INVENTORY_DONE"), ("ZEBRA_GR_KEPT",)),
    ids=("no-end", "no-word"),
)
def test_a_boot_without_the_word_of_zebra(relay, held, record_property):
    """The machine boots, and bgpd does not hear that zebra kept nothing: zebra does not
    come to it, or is an older one that does not know the word. The sessions start all
    the same, and bgpd goes by its configuration: r1 says that it went on forwarding, and
    its tables wait."""
    tgen = get_topogen()
    r1, r4 = tgen.gears["r1"], tgen.gears["r4"]
    data = {"graceful-restart": {"preserve-forwarding-state": True}}
    edit_ok(r1, "merge", DEFAULT_BGP, {"frr-bgp:bgp": data})
    _ready()
    relay.do("hold " + " ".join(map(str, zapi_commands(*held))))
    _boots(r1)
    begin = time.time()
    topotest.run_and_expect(
        lambda: _established(r1, "10.0.0.4"), True, count=300, wait=0.2
    )
    record_property("the session is there, s", round(time.time() - begin, 1))
    assert _established(r1, "10.0.0.4"), "the session waits for the word for good"
    assert _says_preserved(r4, "10.0.0.1"), "r1 says that nothing was kept"
    assert not _nothing_kept(r1), "the show says that nothing was kept"
    if len(held) == 1:
        return
    # it comes late: what still waits does not wait any longer
    relay.do("pass")
    _, said = topotest.run_and_expect(
        lambda: _nothing_kept(r1), NOTHING, count=50, wait=0.2
    )
    assert said == NOTHING, "the late word does not count: %s" % said


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
