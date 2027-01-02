#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
bgpd of r1 restarts gracefully, and the kernel keeps the routes of the tenant
red all the time: zebra sweeps them only when bgpd has selected them again.

    r1 --+-- s1 (10.0.0.0/24, VRF default)        r1 --+-- s2 (10.100.13.0/24)
    r2 --+                                        r3 --+   red at r1

red has a route from EVPN (r2) and in some of the cases a neighbor of its own
(r3). r1 imports the EVPN route while its L2VPN EVPN table waits for r2's
End-of-RIB and selects it a second after that. The load of r1's configuration
ends in the same second. For a tenant without a neighbor that end ends the
wait, for one with a neighbor it begins the wait for that neighbor.

r2 and r3 have ended their own start before: nobody waits for a neighbor that
says it restarts.
"""

import os
import re
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import config, edit_ok
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

DEFAULT_BGP = "/frr-vrf:vrf[name='default']/frr-bgp:bgp"
RED_BGP = "/frr-vrf:vrf[name='red']/frr-bgp:bgp"
# what r1 reaches in red, and from where
REMOTE = {"r2": ("10.100.2.1", "10.100.1.1"), "r3": ("10.100.3.1", "10.100.13.1")}
R1, R3 = "10.100.13.1", "10.100.13.3"
# a ping each 20 ms, and how many may be lost to the load of the runner
INTERVAL = 0.02
LOST = 10
LOADED = "All peers in VRF red are ADMIN down"


def build_topo(tgen):
    for name in ("r1", "r2", "r3"):
        tgen.add_router(name)
    for number, ends in enumerate((("r1", "r2"), ("r1", "r3")), 1):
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
    for name in ("r1", "r2"):
        _tenant(tgen.gears[name])
    tgen.gears["r1"].cmd_raises("ip link set r1-eth1 master red")
    _lan(tgen.gears["r3"])
    for name in ("r1", "r2", "r3"):
        tgen.gears[name].load_frr_config(os.path.join(CWD, name, "frr.conf"))
    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


def _expect(func, what, desc, count=60):
    _, got = topotest.run_and_expect(func, what, count=count, wait=1)
    assert got == what, "%s: %s" % (desc, got)


class Log:
    "What bgpd of a router logs from now on."

    def __init__(self, router):
        self.path = os.path.join(router.gearlogdir, "bgpd.log")
        self.start = os.path.getsize(self.path)

    def has(self, line):
        with open(self.path, errors="replace") as f:
            f.seek(self.start)
            return line in f.read()

    def _text(self):
        with open(self.path, errors="replace") as f:
            f.seek(self.start)
            return f.read()

    def finds(self, pattern):
        return re.search(pattern, self._text()) is not None

    def order(self, wanted):
        "The names of wanted by the place of their first line."
        text = self._text()
        found = {name: re.search(line, text) for name, line in wanted.items()}
        return sorted((n for n in found if found[n]), key=lambda n: found[n].start())


def _selected(r1, remote):
    "Whether bgpd of r1 has selected remote's network in red"
    prefix = REMOTE[remote][0].rsplit(".", 1)[0] + ".0/24"
    out = r1.vtysh_cmd("show bgp vrf red ipv4 unicast json", isjson=True)
    paths = out.get("routes", {}).get(prefix, [])
    return any(path.get("bestpath") for path in paths)


def _ping(remote, count):
    address, source = REMOTE[remote]
    return "ip vrf exec red ping -n -i %s -c %d -W 1 -I %s %s" % (
        INTERVAL,
        count,
        source,
        address,
    )


def _to_file(node, command, path):
    "A command that runs on, what it says goes to path"
    return node.popen(["bash", "-c", "exec %s > %s" % (command, path)])


def _reached(r1, remote):
    return ", 5 received" in r1.cmd(_ping(remote, 5))


def _gave_up(router, address):
    """Whether router has tried to reach bgpd of r1 again and waits now: then r1
    is the one that connects, about a second after its start"""
    out = router.vtysh_cmd("show bgp neighbors %s json" % address, isjson=True)
    return out.get(address, {}).get("bgpState") == "Active"


def _r3_admin(tgen, state):
    path = DEFAULT_BGP + "/neighbor[address='%s']/admin-state" % R1
    edit_ok(tgen.gears["r3"], "replace", path, {"frr-bgp:admin-state": state})


def test_start():
    "r2 and r3 have ended their start: they do not tell that they restart"
    tgen = get_topogen()
    for name in ("r2", "r3"):
        router = tgen.gears[name]
        log = Log(router)
        edit_ok(router, "remove", DEFAULT_BGP + "/admin-state")
        ended = "VRF default: Startup timer expired"
        _expect(lambda: log.has(ended), True, "%s: the end of its start" % name)
    _expect(lambda: _reached(tgen.gears["r1"], "r2"), True, "r1 reaches r2")


@pytest.mark.parametrize(
    "neighbor", ("none", "up", "late"), ids=("no-neighbor", "neighbor", "late-neighbor")
)
def test_bgpd_restarts(neighbor):
    """bgpd of r1 goes and comes back: no route of red leaves the kernel, and
    what red sends arrives. The late neighbor comes up when the EVPN route is
    selected already"""
    tgen = get_topogen()
    r1 = tgen.gears["r1"]
    remotes = ["r2"] if neighbor == "none" else ["r2", "r3"]
    if neighbor == "up":
        entry = {"address": R3, "remote-as": "internal"}
        edit_ok(r1, "merge", RED_BGP, {"frr-bgp:bgp": {"neighbor": [entry]}})
    for remote in remotes:
        what = "r1 reaches %s" % remote
        _expect(lambda: _reached(r1, remote), True, what, count=90)
        _expect(lambda: _selected(r1, remote), True, "%s by BGP" % what)

    r1.net.killRouterDaemons(["bgpd"])
    _expect(lambda: _gave_up(tgen.gears["r2"], "10.0.0.1"), True, "r2 waits")
    if neighbor == "late":
        _r3_admin(tgen, "disable")
    log = Log(r1)
    routes = os.path.join(r1.gearlogdir, "routes-%s.txt" % neighbor)
    watch = _to_file(r1, "ip -ts -4 monitor route", routes)
    pings = {}
    for remote in remotes:
        path = os.path.join(r1.gearlogdir, "ping-%s-%s.txt" % (neighbor, remote))
        count = int((30 if neighbor == "late" else 15) / INTERVAL)
        pings[remote] = (_to_file(r1, _ping(remote, count), path), path, count)

    error = r1.net.startRouterDaemons(["bgpd"])
    assert not error, "starting bgpd: %s" % error
    _expect(lambda: log.has(LOADED), True, "the end of the load")
    if neighbor != "late":
        for remote in remotes:
            _expect(lambda: _selected(r1, remote), True, "%s selected" % remote)
    else:
        # the time in which a table that does not wait for r3 is swept
        with pytest.raises(AssertionError):
            topotest.expect_within(lambda: _selected(r1, "r3"), True, 5)
        # red waits for r3, and zebra does not wait for red
        assert log.has(
            "Tx first routes: in"
        ), "the wait of red holds the word for zebra"
        _r3_admin(tgen, "enable")
        for remote in remotes:
            _expect(lambda: _selected(r1, remote), True, "%s selected" % remote)

    lost = {}
    for remote, (process, path, count) in pings.items():
        process.wait(timeout=60)
        with open(path) as f:
            found = re.search(r"(\d+) received", f.read())
        lost[remote] = count - int(found.group(1)) if found else count
    watch.terminate()
    watch.wait(timeout=10)
    with open(routes) as f:
        gone = [line for line in f if "Deleted" in line and "proto bgp" in line]
    assert not gone, "routes left the kernel, pings lost %s: %s" % (lost, gone)
    assert max(lost.values()) <= LOST, "pings lost: %s" % lost


def _times(log, wanted, limit, looks):
    """When each of the lines came, in s from now on. One that did not is missing. looks
    has the names of what was seen without its line: nobody waits for that line."""
    begin, came = time.monotonic(), {}
    while time.monotonic() - begin < limit:
        for name, line in wanted.items():
            if name not in came and log.finds(line):
                came[name] = round(time.monotonic() - begin, 1)
        if set(came) | set(looks()) == set(wanted):
            break
        time.sleep(0.1)
    return came


# in s: what r1 waits for the End-of-RIBs of a restart, and for one that has no session,
# which is its startup delay
DEFER = 25
NO_SESSION = 15


def _red_is_there(r1):
    "Whether bgpd of r1 has selected the route of red from r2, and zebra has it of bgpd."
    if not _selected(r1, "r2"):
        return False
    out = r1.vtysh_cmd("show ip route vrf red 10.100.2.0/24 json", isjson=True)
    entries = out.get("10.100.2.0/24", [])
    return any(e.get("protocol") == "bgp" and e.get("installed") for e in entries)


def _node_is_new(r1, record_property):
    """zebra and bgpd of r1 start anew. When bgpd hears r2, when it tells zebra that
    the first routes of EVPN are in, and when the route of red goes there. Where nothing
    waits that can be before bgpd has read that it logs it: then the route is there in
    front of the word, without a line."""
    # the startup delay is zebra's own text: the next one has it from the file
    r1.vtysh_cmd("write memory")
    r1.net.killRouterDaemons(["zebra", "bgpd"])
    log = Log(r1)
    error = r1.net.startRouterDaemons(["zebra", "bgpd"])
    assert not error, "starting zebra and bgpd: %s" % error
    wanted = {
        "end of rib": r"rcvd End-of-RIB for L2VPN EVPN from 10\.0\.0\.2",
        "word": r"Tx first routes: in",
        "route": r"announcing\s+route \(red:[^)]*\)10\.100\.2\.0/24",
    }
    # the word is looked for behind the route, so a route that is found is in front of it
    early = {}
    begin = time.monotonic()

    def _looks():
        if not early and not log.finds(wanted["word"]) and _red_is_there(r1):
            if not log.finds(wanted["word"]):
                early["route"] = round(time.monotonic() - begin, 1)
        return early

    came = _times(log, wanted, DEFER + 20, _looks)
    order = log.order(wanted)
    if "route" not in came and "word" in came:
        came.update(early)
        order[order.index("word") : order.index("word")] = list(early)
    record_property("s", str(came))
    record_property("order", " ".join(order))
    assert set(came) == set(wanted), came
    return came, order


@pytest.fixture
def r1_waits():
    "r1 has r2 as its only neighbor, and a short wait for the End-of-RIBs."
    r1 = get_topogen().gears["r1"]
    of_red = RED_BGP + "/neighbor[address='%s']" % R3
    far = DEFAULT_BGP + "/neighbor[address='10.0.0.9']"

    def _set(mode):
        # each start loads the mode of all instances again, not that of one
        data = {"graceful-restart": {"mode": mode, "select-defer-time": DEFER}}
        for path in (DEFAULT_BGP, RED_BGP):
            edit_ok(r1, "merge", path, {"frr-bgp:bgp": data})

    edit_ok(r1, "remove", of_red)
    delay = "evpn mh startup-delay %d" % NO_SESSION
    config(r1, "configure terminal\n%s\n" % delay)
    _set("restarter")
    r1.waits_with = _set
    yield r1
    config(r1, "configure terminal\nno %s\n" % delay)
    r1.vtysh_cmd("write memory")
    for path in (of_red, far):
        edit_ok(r1, "remove", path)
    for path in (DEFAULT_BGP, RED_BGP):
        for leaf in ("mode", "select-defer-time"):
            edit_ok(r1, "remove", "%s/graceful-restart/%s" % (path, leaf))


def _far_neighbor(r1):
    "An EVPN neighbor that is configured and never comes."
    entry = {
        "address": "10.0.0.9",
        "remote-as": "internal",
        "address-family": {"l2vpn-evpn": {"admin-state": "enable"}},
    }
    edit_ok(r1, "merge", DEFAULT_BGP, {"frr-bgp:bgp": {"neighbor": [entry]}})


def test_the_word_goes_behind_a_tenant(r1_waits, record_property):
    """The table of red is selected a second behind the one of EVPN, and zebra is told
    behind that that the first routes are in."""
    came, order = _node_is_new(r1_waits, record_property)
    assert order.index("route") < order.index("word"), (order, came)
    assert came["word"] < NO_SESSION, came


def _far_client(r1):
    """An EVPN neighbor that is configured and never comes, a client of the route
    reflector r1. The tables of a route reflector wait also when its zebra is new."""
    entry = {
        "address": "10.0.0.9",
        "remote-as": "internal",
        "address-family": {
            "l2vpn-evpn": {"admin-state": "enable", "route-reflector-client": True}
        },
    }
    edit_ok(r1, "merge", DEFAULT_BGP, {"frr-bgp:bgp": {"neighbor": [entry]}})


def test_an_evpn_neighbor_is_gone(r1_waits, record_property):
    """No route of EVPN is selected before the wait for all neighbors is over, so the
    first routes are not in before."""
    _far_client(r1_waits)
    came, order = _node_is_new(r1_waits, record_property)
    assert order.index("route") < order.index("word"), (order, came)
    assert DEFER - 5 < came["word"], came


def test_an_evpn_neighbor_is_gone_for_a_new_node(r1_waits, record_property):
    """zebra is new and kept nothing, so no table waits: the one neighbor has the time
    of one without a session."""
    _far_neighbor(r1_waits)
    came, order = _node_is_new(r1_waits, record_property)
    assert order.index("route") < order.index("word"), (order, came)
    assert NO_SESSION - 3 < came["word"] < NO_SESSION + 5, came


def test_an_evpn_neighbor_is_gone_for_a_helper(r1_waits, record_property):
    "Without a restart of its own no table waits: the one neighbor has the startup delay."
    r1_waits.waits_with("helper")
    _far_neighbor(r1_waits)
    came, order = _node_is_new(r1_waits, record_property)
    assert order.index("route") < order.index("word"), (order, came)
    assert NO_SESSION - 3 < came["word"] < NO_SESSION + 5, came


def test_a_neighbor_of_the_tenant_is_gone(r1_waits, record_property):
    """red waits for its own neighbor, which can be a host behind a port that waits for
    the word: the word does not wait for red. The neighbor is a client of the route
    reflector r1, so red waits also when zebra is new."""
    _r3_admin(get_topogen(), "disable")
    entry = {
        "address": R3,
        "remote-as": "internal",
        "address-family": {"ipv4-unicast": {"route-reflector-client": True}},
    }
    edit_ok(r1_waits, "merge", RED_BGP, {"frr-bgp:bgp": {"neighbor": [entry]}})
    try:
        came, order = _node_is_new(r1_waits, record_property)
    finally:
        _r3_admin(get_topogen(), "enable")
    assert order.index("word") < order.index("route"), (order, came)
    assert came["word"] < NO_SESSION, came


LATER = "10.100.4.0/24"


def _waits(r1):
    "Whether the selection of the route that r2 sends later waits in red: [] without it."
    command = "show bgp vrf red ipv4 unicast %s json" % LATER
    paths = r1.vtysh_cmd(command, isjson=True).get("paths", [])
    return [
        (bool(path.get("selectDefered")), "overall" in path.get("bestpath", {}))
        for path in paths
    ]


def _evpn_waits(r1):
    "Whether the table of EVPN waits for the End-of-RIB of a neighbor, or is to."
    shown = r1.vtysh_cmd("show bgp vrfs json", isjson=True)
    tables = shown["vrfs"]["default"]["gracefulRestartTables"]
    itself = {"vrf": "default", "addressFamily": "l2VpnEvpn"}
    (evpn,) = [one for one in tables if one["addressFamily"] == "l2VpnEvpn"]
    return evpn.get("waitsFor") == itself


def _load_that_brings_nothing(r1):
    "Its end is the end of the start of bgpd."
    lines = ("configure terminal", "XFRR_start_configuration")
    lines += ("XFRR_end_configuration", "end")
    said = "".join("%s\\n" % line for line in lines)
    r1.cmd_raises("printf '%s' | vtysh -d bgpd" % said)


@pytest.mark.parametrize("neighbor", ("comes", "goes"))
def test_the_load_ends_behind_a_route_of_evpn(r1_waits, neighbor):
    """The wait of red for its own neighbor opens at the end of the load. A route from
    EVPN that comes before, when EVPN itself waits for nobody any more, waits for that
    neighbor as well. When the neighbor goes before the load ends, no wait opens: the end
    of the load selects the route."""
    r1, r2 = r1_waits, get_topogen().gears["r2"]
    network = {"address-family": {"ipv4-unicast": {"network": [{"prefix": LATER}]}}}
    of_red = RED_BGP + "/neighbor[address='%s']" % R3
    _r3_admin(get_topogen(), "disable")
    entry = {"address": R3, "remote-as": "internal"}
    edit_ok(r1, "merge", RED_BGP, {"frr-bgp:bgp": {"neighbor": [entry]}})
    try:
        r1.net.killRouterDaemons(["bgpd"])
        log = Log(r1)
        error = r1.net.startRouterDaemons(["bgpd"], replay_config=False)
        assert not error, "starting bgpd: %s" % error
        end_of_rib = "rcvd End-of-RIB for L2VPN EVPN from 10.0.0.2"
        _expect(lambda: log.has(end_of_rib), True, "the End-of-RIB of r2")
        _expect(lambda: _evpn_waits(r1), False, "whether EVPN waits")
        # r1 has not read its file, which says so
        r1.vtysh_cmd("debug bgp graceful-restart")
        opened = "VRF red: Started path-select deferral timer for IPv4 Unicast"

        edit_ok(r2, "merge", RED_BGP, {"frr-bgp:bgp": network})
        _expect(lambda: bool(_waits(r1)), True, "the route came")
        with pytest.raises(AssertionError):
            topotest.expect_within(lambda: _waits(r1) == [(True, False)], False, 3)

        if neighbor == "goes":
            edit_ok(r1, "remove", of_red)
        _load_that_brings_nothing(r1)
        if neighbor == "comes":
            _expect(lambda: log.has(opened), True, "the wait of red opens")
            assert _waits(r1) == [(True, False)], "selected before the wait is over"
            _r3_admin(get_topogen(), "enable")
        _expect(lambda: _waits(r1), [(False, True)], "it is selected", count=15)
    finally:
        _r3_admin(get_topogen(), "enable")
        path = "/address-family/ipv4-unicast/network[prefix='%s']" % LATER
        edit_ok(r2, "remove", RED_BGP + path)


def _kernel_has(router, prefix):
    return "proto bgp" in router.cmd("ip route show vrf red %s" % prefix)


def test_range_neighbor_went():
    """The EVPN instance of r1 restarts gracefully and has no neighbor but one of
    a listen range, without graceful restart: while it is there the instance and
    the tenant red do without. It goes, then bgpd of r1 does: the route red has
    from r3 stays in the kernel"""
    tgen = get_topogen()
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    behind_r3 = "10.100.3.0/24"

    edit_ok(r1, "remove", "/frr-bgp:bgp/all-instances/graceful-restart")
    edit_ok(r1, "remove", DEFAULT_BGP + "/neighbor[address='10.0.0.2']")
    group = {
        "name": "PG",
        "remote-as": "internal",
        "graceful-restart": {"mode": "disable"},
        "address-family": {"l2vpn-evpn": {"admin-state": "enable"}},
    }
    of_range = {"range": [{"prefix": "10.0.0.0/24", "group": "PG"}]}
    bgp = {
        "graceful-restart": {"mode": "restarter", "preserve-forwarding-state": True},
        "group": [group],
        "dynamic-neighbors": of_range,
    }
    edit_ok(r1, "merge", DEFAULT_BGP, {"frr-bgp:bgp": bgp})
    entry = {"address": R3, "remote-as": "internal"}
    edit_ok(r1, "merge", RED_BGP, {"frr-bgp:bgp": {"neighbor": [entry]}})

    def _r2_is_there():
        out = r1.vtysh_cmd("show bgp neighbors 10.0.0.2 json", isjson=True)
        return out.get("10.0.0.2", {}).get("bgpState")

    _expect(_r2_is_there, "Established", "r2 as a neighbor of the range", count=90)
    _expect(lambda: _kernel_has(r1, behind_r3), True, "the route of r3", count=90)
    r2.net.killRouterDaemons(["bgpd"])
    _expect(_r2_is_there, None, "r2 went")

    r1.net.killRouterDaemons(["bgpd"])
    with pytest.raises(AssertionError):
        topotest.expect_within(lambda: _kernel_has(r1, behind_r3), False, 10)

    for router in (r1, r2):
        error = router.net.startRouterDaemons(["bgpd"])
        assert not error, "starting bgpd: %s" % error
    # The start loads frr.conf again. It gives r1 its neighbor r2 back, and it
    # shuts the instance of r2 down: without r2 the table of r1 waits for the
    # whole select-defer-time
    edit_ok(r2, "remove", DEFAULT_BGP + "/admin-state")
    _expect(lambda: _selected(r1, "r3"), True, "the route of r3 again", count=60)


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
