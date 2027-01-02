#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
How long bgpd says that a neighbor holds this node (lib/evpn_lease.h).

leaf has sessions with the route reflectors rr1 and rr2 for L2VPN EVPN, with a
hold time of 9 s and a KEEPALIVE each 3 s. A port of a single-active segment is
open only while bgpd says so, in the heartbeat that it sends to zebra over a
connection of its own. A dummy device is the port.

What zebra has heard last is in its show of the segment. WATCH asks for that fifty
times a second, and the tests look at what it wrote:

- One reflector is enough. When the last one cannot have a message of leaf any
  more, the sign ends before that one gives leaf up.
- Each moment without a neighbor is counted, also when it is over at once.
- A bgpd that ends says so, one that is killed loses the connection.
- A new connection begins with the heartbeat of now.
"""

import datetime
import json
import os
import signal
import sys
import time

import pytest
from lib import topotest
from lib.common_config import start_router_daemons
from lib.evpn_segment import beside_segments, segment_entry, segment_path, type3
from lib.in_memory import InMemory
from lib.mgmt_edit import edit_ok, edits_ok
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

ESI = type3("44:38:39:ff:ff:01", 1)
HOLD, KEEPALIVE = 9000, 3000
# bgpd asks for acknowledgments twice a second
RENEW = 500
REFLECTORS = {"rr1": "10.0.0.11", "rr2": "10.0.0.12"}
NEIGHBOR = "/frr-vrf:vrf[name='default']/frr-bgp:bgp/neighbor[address='%s']/timers"


def build_topo(tgen):
    "leaf with one link to each reflector"
    leaf = tgen.add_router("leaf")
    for i, name in enumerate(REFLECTORS):
        tgen.add_link(leaf, tgen.add_router(name), "leaf-eth%d" % i, name + "-eth0")


def run(node, *commands):
    for command in commands:
        node.cmd_raises(command)


def route(name):
    "The route of leaf to the loopback of a reflector."
    number = name[-1]
    return "%s/32 via 10.0.%s.2" % (REFLECTORS[name], number)


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    leaf = tgen.gears["leaf"]
    run(
        leaf,
        "ip link add br100 type bridge",
        "ip link add vxlan100 type vxlan id 100 dstport 4789 local 10.0.0.1 nolearning",
        "ip link set vxlan100 master br100 addrgenmode none",
        "ip link set br100 up",
        "ip link set vxlan100 up",
        "ip link add site type dummy",
        "ip link set site master br100 up",
        # beside the routes zebra sees: a test takes those away, the sessions stay
        "ip rule add to 10.0.0.0/24 lookup 77 pref 100",
    )
    for name in REFLECTORS:
        # what is dropped is this node's frames, not the answer to ARP
        for node, other, dev in (
            (leaf, tgen.gears[name], "leaf-eth%d" % (int(name[-1]) - 1)),
            (tgen.gears[name], leaf, name + "-eth0"),
        ):
            far = name + "-eth0" if node is leaf else "leaf-eth%d" % (int(name[-1]) - 1)
            mac = other.cmd_raises("cat /sys/class/net/%s/address" % far).strip()
            address = "10.0.%s.%d" % (name[-1], 2 if node is leaf else 1)
            run(node, "ip neigh replace %s lladdr %s dev %s" % (address, mac, dev))
    for node in tgen.gears.values():
        if hasattr(node, "load_frr_config"):
            node.load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    # behind the addresses of the links, which zebra sets
    for name in REFLECTORS:
        for node, words in (
            (leaf, route(name)),
            (leaf, route(name) + " table 77"),
            (tgen.gears[name], "10.0.0.1/32 via 10.0.%s.1" % name[-1]),
        ):
            command = "ip route replace " + words
            _, status = topotest.run_and_expect(
                lambda n=node, c=command: n.net.cmd_status(c, warn=False)[0],
                0,
                count=30,
                wait=1,
            )
            assert status == 0, "%s: %s fails" % (node.name, command)
    yield tgen
    tgen.stop_topology()


WATCH = """
import json, socket, sys, time
was = said = None
vty = socket.socket(socket.AF_UNIX)
vty.connect("/var/run/frr/zebra.vty")
with open(sys.argv[1], "w", buffering=1) as out:
    while True:
        asked = time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1000000
        vty.sendall(b"show evpn es %s json\\0" % sys.argv[2].encode())
        answer = b""
        # three octets of zero and the status are behind the text
        while len(answer) < 4 or answer[-4:-1] != bytes(3):
            more = vty.recv(65536)
            if not more:
                sys.exit("zebra is gone")
            answer += more
        at = time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1000000
        es = json.loads(answer[:-4] or b"{}")
        es = es[0] if isinstance(es, list) and es else es
        beat = es.get("heartbeat") if isinstance(es, dict) else None
        reading = {"at": at, "session": None, "connected": False, "breaks": 0, "until": 0}
        # zebra said what is left between the question and the answer: the sign ends
        # at "until" at the latest and at "least" at the earliest
        if beat:
            left = beat.get("heldForMsecs", 1 << 44)
            reading.update(session=beat["session"], connected=beat["connected"],
                           breaks=beat["breaks"], until=at + left if left else 0,
                           least=asked + left)
        state = [reading["until"] > 0] + [reading[k] for k in ("session", "connected", "breaks")]
        if state != was or at - said >= 200:
            out.write(json.dumps(reading) + "\\n")
            was, said = state, at
        time.sleep(0.02)
"""


class Watch:
    "What zebra has heard while the with block runs."

    def __init__(self, tgen, name):
        self.leaf = tgen.gears["leaf"]
        self.files = InMemory(os.path.join(tgen.logdir, "leaf"))
        self.name = "heard-%s.json" % name

    def __enter__(self):
        path = self.files.path(self.name)
        self.proc = self.leaf.popen([sys.executable, "-c", WATCH, path, ESI])
        topotest.expect_within(
            lambda: bool(self.readings()), True, 10, "the first reading", wait=0.1
        )
        return self

    def __exit__(self, *_):
        self.proc.terminate()
        self.proc.wait()
        self.files.keep()

    def readings(self, since=0):
        try:
            with open(self.files.path(self.name), encoding="ascii") as lines:
                read = [json.loads(line) for line in lines if line.endswith("\n")]
        except FileNotFoundError:
            return []
        return [r for r in read if r["at"] >= since]

    def now(self):
        return self.readings()[-1]

    def expect(self, what, ok, since, limit):
        "ok(reading) of a reading since then, at most limit ms behind it."

        def found():
            return any(ok(r) for r in self.readings(since))

        topotest.expect_within(found, True, limit / 1000 + 5, what, wait=0.2)
        first = next(r for r in self.readings(since) if ok(r))
        late = first["at"] - since
        assert late <= limit, "%s: %d ms behind it, not %d" % (what, late, limit)
        return first


def segment(mode="single-active"):
    entry = segment_entry("site", ESI)
    entry["frr-services:ethernet-segment"][0]["mode"] = mode
    return entry


def wanted(leaf, yes):
    "The segment is single-active, so bgpd sends the heartbeat, or it is all-active."
    mode = "single-active" if yes else "all-active"
    edit_ok(leaf, "replace", segment_path("site"), segment(mode))


def held(reading):
    return reading["connected"] and reading["until"] > reading["at"]


def not_held(reading):
    return not held(reading)


def show(leaf):
    return json.loads(leaf.vtysh_cmd("show bgp l2vpn evpn es-lease json"))


def proven(leaf, *names):
    "None when just these reflectors have a message of leaf, else what is there."
    lease = show(leaf)
    have = {a for a, n in lease["neighbors"].items() if n["hasMessage"]}
    if lease["held"] and have == {REFLECTORS[n] for n in names}:
        return None
    return lease


def wait_proven(leaf, *names):
    _, lease = topotest.run_and_expect(
        lambda: proven(leaf, *names), None, count=60, wait=0.5
    )
    assert lease is None, "leaf is not held by %s: %s" % (names, lease)


@pytest.fixture(name="leaf")
def fixture_leaf(tgen):
    "leaf, held by both reflectors"
    leaf = tgen.gears["leaf"]
    wanted(leaf, True)
    wait_proven(leaf, *REFLECTORS)
    return leaf


def drop(tgen, name, yes):
    "Drop what the reflector gets on its link. What it sends arrives."
    dev = name + "-eth0"
    if yes:
        run(
            tgen.gears[name],
            "tc qdisc add dev %s clsact" % dev,
            "tc filter add dev %s ingress pref 1 matchall action drop" % dev,
        )
    else:
        run(tgen.gears[name], "tc qdisc del dev %s clsact" % dev)


def established(leaf):
    peers = json.loads(leaf.vtysh_cmd("show bgp neighbors json"))
    return {
        name: peers[address]["connectionsEstablished"]
        for name, address in REFLECTORS.items()
        if peers[address]["bgpState"] == "Established"
    }


def given_up(tgen, name, since):
    """When the reflector gave leaf up since then, by its own log, else None. In ms of the
    clock of the sign: all nodes have one kernel."""
    ahead = time.time() * 1000 - time.clock_gettime(time.CLOCK_BOOTTIME) * 1000
    with open(os.path.join(tgen.logdir, name, "bgpd.log"), encoding="utf-8") as log:
        for line in log:
            if "%ADJCHANGE: neighbor 10.0.0.1" in line and " Down " in line:
                # 2026/12/31 04:04:12.873123 BGP: ...
                said = " ".join(line.split()[:2])
                when = datetime.datetime.strptime(said, "%Y/%m/%d %H:%M:%S.%f")
                at = when.timestamp() * 1000 - ahead
                if at >= since:
                    return at
    return None


def sessions_of_bgpd(leaf):
    "The session ids of bgpd's connections to zebra."
    out = json.loads(leaf.vtysh_cmd("show zebra client json", daemon="zebra"))
    return sorted(client["sessionId"] for client in out["bgp"])


def test_nothing_without_a_need(tgen):
    "No connection and no work while no segment is single-active, one within 3 s when one is."
    leaf = tgen.gears["leaf"]

    def both_up():
        return set(established(leaf)) == set(REFLECTORS)

    _, up = topotest.run_and_expect(both_up, True, count=60, wait=1)
    assert up, "the sessions are not up"
    lease = show(leaf)
    assert not lease["running"] and not lease["neighbors"], lease
    with Watch(tgen, "need") as watch:
        assert watch.now()["session"] is None, watch.now()
        assert sessions_of_bgpd(leaf) == [0, 1]
        since = watch.now()["at"]
        wanted(leaf, True)
        watch.expect("held", held, since, 3000)
        wait_proven(leaf, *REFLECTORS)
        assert sessions_of_bgpd(leaf) == [0, 1, 2]

        since = watch.now()["at"]
        wanted(leaf, False)
        watch.expect("not held", not_held, since, 1000)
        lease = show(leaf)
        assert not lease["running"] and not lease["held"], lease


def test_held_by_the_last_message(tgen, leaf):
    "The deadline is a hold time behind a message, and a new one comes in time."
    with Watch(tgen, "held") as watch:
        breaks = watch.now()["breaks"]
        since = watch.now()["at"]
        watch.expect("12 s are over", lambda r: r["at"] > since + 12000, since, 13000)
        for r in watch.readings(since):
            assert held(r) and r["breaks"] == breaks, r
            left = r["until"] - r["at"]
            assert HOLD - KEEPALIVE - 2 * RENEW - 500 < left <= HOLD, r


def test_one_reflector_is_enough(tgen, leaf):
    "Nothing of leaf reaches rr1 any more, which gives it up: rr2 holds it."
    with Watch(tgen, "one") as watch:
        breaks, since = watch.now()["breaks"], watch.now()["at"]
        drop(tgen, "rr1", True)
        try:
            wait_proven(leaf, "rr2")
        finally:
            drop(tgen, "rr1", False)
        wait_proven(leaf, *REFLECTORS)
        for r in watch.readings(since):
            assert held(r) and r["breaks"] == breaks, r


@pytest.mark.parametrize("pause", (0, 2), ids=("together", "one-by-one"))
@pytest.mark.parametrize(
    "order", (("rr1", "rr2"), ("rr2", "rr1")), ids=("rr2-last", "rr1-last")
)
def test_only_the_way_out_fails(tgen, leaf, order, pause):
    """Nothing of leaf arrives, all from the reflectors does: closed before the last of them
    gives leaf up. The other one may do so before that, and leaf itself may end a session.
    """
    with Watch(tgen, "out-%s-%d" % (order[1], pause)) as watch:
        breaks, since = watch.now()["breaks"], watch.now()["at"]
        try:
            drop(tgen, order[0], True)
            if pause:
                topotest.sleep(pause, "the other one still hears of leaf")
            drop(tgen, order[1], True)
            # their hold time began with the last message before the drop
            behind = watch.now()["at"]
            gone = watch.expect(
                "not held", not_held, since, behind - since + HOLD + 200
            )
            topotest.expect_within(
                lambda: None in [given_up(tgen, name, since) for name in REFLECTORS],
                False,
                HOLD / 1000,
                "both reflectors give leaf up",
            )
            ends = {name: given_up(tgen, name, since) for name in REFLECTORS}
            # the sign was over at its deadline, whenever it was looked at behind that
            over = [r for r in watch.readings(since) if held(r)][-1]["least"]
            over = min(over, gone["at"])
            topotest.logger.info(
                "the sign is over at %d, given up: %s", over, sorted(ends.items())
            )
            late = over - max(ends.values())
            assert late <= 0, "the sign ends %d ms too late: %s" % (late, ends)
            assert gone["at"] - since > HOLD - KEEPALIVE - 2 * RENEW - 500, gone
            watch.expect(
                "a break", lambda r: r["breaks"] == breaks + 1, gone["at"], 1500
            )
        finally:
            for name in REFLECTORS:
                drop(tgen, name, False)
        wait_proven(leaf, *REFLECTORS)


def signal_bgpd(node, sig):
    assert node.signal_locked_pidfile("/var/run/frr/bgpd.pid", sig), "no bgpd"


def test_a_silent_neighbor_holds(tgen, leaf):
    "Both reflectors stand for less than the hold time: their TCP has the messages."
    with Watch(tgen, "silent") as watch:
        breaks, since = watch.now()["breaks"], watch.now()["at"]
        for name in REFLECTORS:
            signal_bgpd(tgen.gears[name], signal.SIGSTOP)
        try:
            watch.expect("4 s are over", lambda r: r["at"] > since + 4000, since, 5000)
        finally:
            for name in REFLECTORS:
                signal_bgpd(tgen.gears[name], signal.SIGCONT)
        watch.expect("and 9 s", lambda r: r["at"] > since + 9000, since, 10000)
        for r in watch.readings(since):
            assert held(r) and r["breaks"] == breaks, r


def test_sessions_end(tgen, leaf):
    "One session ends: nothing. Both do: a break at once."
    with Watch(tgen, "end") as watch:
        breaks, since = watch.now()["breaks"], watch.now()["at"]
        tgen.gears["rr1"].vtysh_cmd("clear bgp *")
        wait_proven(leaf, "rr2")
        wait_proven(leaf, *REFLECTORS)
        for r in watch.readings(since):
            assert held(r) and r["breaks"] == breaks, r

        since = watch.now()["at"]
        tgen.gears["rr1"].vtysh_cmd("clear bgp *")
        tgen.gears["rr2"].vtysh_cmd("clear bgp *")
        behind = watch.now()["at"] - since
        watch.expect(
            "a break", lambda r: r["breaks"] == breaks + 1, since, behind + 500
        )
        wait_proven(leaf, *REFLECTORS)
        assert watch.now()["breaks"] == breaks + 1, watch.now()


@pytest.fixture(name="routes_return")
def fixture_routes_return(leaf):
    "The routes to the reflectors are there again behind a test, also behind a failure."
    yield
    for name in REFLECTORS:
        run(leaf, "ip route replace " + route(name))


@pytest.mark.parametrize("seconds", ["0.3", "4"])
def test_the_addresses_go(tgen, leaf, routes_return, seconds):
    "The IGP takes the reflectors' addresses and gives them back: a break, the sessions stay."
    with Watch(tgen, "address-" + seconds) as watch:
        breaks, since = watch.now()["breaks"], watch.now()["at"]
        ups = established(leaf)
        run(leaf, "ip route del " + route("rr1"))
        wait_proven(leaf, "rr2")
        run(leaf, "ip route add " + route("rr1"))
        wait_proven(leaf, *REFLECTORS)
        for r in watch.readings(since):
            assert held(r) and r["breaks"] == breaks, r

        since = watch.now()["at"]
        go = "; ".join("ip route del " + route(name) for name in REFLECTORS)
        come = "; ".join("ip route add " + route(name) for name in REFLECTORS)
        run(leaf, "%s; sleep %s; %s" % (go, seconds, come))
        watch.expect("a break", lambda r: r["breaks"] == breaks + 1, since, 1000)
        wait_proven(leaf, *REFLECTORS)
        assert established(leaf) == ups, "the sessions did not stay"
        assert watch.now()["breaks"] == breaks + 1, watch.now()


def test_bgpd_stands(tgen, leaf):
    "All of bgpd stands: the sign ends by itself, and going on is a break."
    with Watch(tgen, "stands") as watch:
        breaks, since = watch.now()["breaks"], watch.now()["at"]
        signal_bgpd(leaf, signal.SIGSTOP)
        try:
            gone = watch.expect("not held", not_held, since, HOLD + 200)
            assert gone["connected"] and gone["breaks"] == breaks, gone
        finally:
            signal_bgpd(leaf, signal.SIGCONT)
        on = watch.now()["at"]
        watch.expect("a break", lambda r: r["breaks"] > breaks, on, 1500)
        wait_proven(leaf, *REFLECTORS)


def services_return(leaf):
    "The services of leaf's configuration are there again."
    with open(os.path.join(CWD, "leaf", "frr.conf"), encoding="ascii") as conf:
        tree = json.loads(conf.read().split("yang-config json\n")[1])
    edit_ok(
        leaf,
        "merge",
        "/frr-services:services",
        {"frr-services:services": tree["frr-services:services"]},
    )


def test_evpn_goes_off(tgen, leaf):
    "EVPN goes off and on again: a break, and the sessions prove themselves anew."
    with Watch(tgen, "off") as watch:
        breaks, since = watch.now()["breaks"], watch.now()["at"]
        edits_ok(leaf, [beside_segments(leaf)])
        try:
            watch.expect("a break", lambda r: r["breaks"] > breaks, since, 3000)
            topotest.run_and_expect(
                lambda: show(leaf)["neighbors"], {}, count=20, wait=0.5
            )
            lease = show(leaf)
            assert not lease["neighbors"] and not lease["held"], lease
        finally:
            services_return(leaf)
        wait_proven(leaf, *REFLECTORS)


MANY = range(1001, 2001)


@pytest.fixture(name="many_domains")
def fixture_many_domains(tgen, leaf):
    """leaf has many bridge domains more, and rr1 their routes. All gone behind the test.
    While bgpd takes them the port of leaf stays open."""
    batch = os.path.join(tgen.logdir, "leaf", "many-domains")

    def links(name, lines):
        with open(batch + name, "w", encoding="ascii") as out:
            out.write("".join(line % {"n": n} for n in MANY for line in lines))
        run(leaf, "ip -batch %s%s" % (batch, name))

    links(
        "-add",
        [
            "link add br%(n)d type bridge\n",
            "link add vxlan%(n)d type vxlan id %(n)d dstport 4789 local 10.0.0.1 nolearning\n",
            "link set vxlan%(n)d master br%(n)d addrgenmode none\n",
            "link set br%(n)d up\n",
            "link set vxlan%(n)d up\n",
        ],
    )
    try:
        vpls = [
            {"name": "bd%d" % n, "domain": [{"name": "dc", "evpn": {"vni": n}}]}
            for n in MANY
        ]
        # one commit, in edits that each fit a line of the CLI
        parts = [vpls[i : i + 20] for i in range(0, len(vpls), 20)]
        path = "/frr-services:services"
        with Watch(tgen, "many") as watch:
            breaks, since = watch.now()["breaks"], watch.now()["at"]
            edits_ok(
                leaf,
                [
                    ("merge", path, {"frr-services:services": {"vpls": part}})
                    for part in parts
                ],
            )
            _, routes = topotest.run_and_expect(
                lambda: tunnels(tgen), len(MANY) + 1, count=180, wait=1
            )
            seen = watch.readings(since)
        least = min(r["until"] - r["at"] for r in seen)
        topotest.logger.info(
            "MEASURED %d bridge domains more in %.1f s: held for %d ms at least",
            len(MANY),
            (seen[-1]["at"] - since) / 1000,
            least,
        )
        assert routes == len(MANY) + 1, "rr1 has the routes of %d domains" % routes
        for r in seen:
            assert held(r) and r["breaks"] == breaks, r
        yield len(MANY) + 1
    finally:
        edits_ok(leaf, [beside_segments(leaf)])
        links("-del", ["link del vxlan%(n)d\n", "link del br%(n)d\n"])
        services_return(leaf)
        wait_proven(leaf, *REFLECTORS)


def tunnels(tgen):
    "The bridge domains whose tunnel endpoint rr1 has from leaf."
    command = "show bgp l2vpn evpn route type multicast json"
    return json.loads(tgen.gears["rr1"].vtysh_cmd(command)).get("numPrefix", 0)


def test_the_break_is_ahead_of_the_routes(tgen, leaf, many_domains):
    "EVPN goes off with many bridge domains: nobody misses a route while leaf is held."
    with Watch(tgen, "many") as watch:
        breaks, since = watch.now()["breaks"], watch.now()["at"]
        edits_ok(leaf, [beside_segments(leaf)])
        topotest.expect_within(
            lambda: tunnels(tgen) < many_domains, True, 30, "a route goes", wait=0.05
        )
        missed = watch.now()["at"]
        gone = watch.expect("not held", not_held, since, missed - since)
        assert gone["breaks"] == breaks + 1 and gone["until"] == 0, gone
        # and it stays so: no session counts without EVPN
        watch.expect("2 s are over", lambda r: r["at"] > missed + 2000, missed, 3000)
        late = [r for r in watch.readings(gone["at"]) if held(r)]
        assert not late, late[0]


def hold_time(leaf, address, seconds):
    edit_ok(
        leaf,
        "merge",
        NEIGHBOR % address,
        {"frr-bgp:timers": {"holdtime": seconds}},
    )


def test_hold_time_0(tgen, leaf):
    "A neighbor without a hold time holds this node until its session ends."
    try:
        with Watch(tgen, "zero") as watch:
            for address in REFLECTORS.values():
                hold_time(leaf, address, 0)
            leaf.vtysh_cmd("clear bgp *")

            def without_end():
                return show(leaf).get("heldWithoutEnd", False)

            _, forever = topotest.run_and_expect(without_end, True, count=60, wait=0.5)
            assert forever, show(leaf)
            wait_proven(leaf, *REFLECTORS)
            breaks, since = watch.now()["breaks"], watch.now()["at"]
            for name in REFLECTORS:
                tgen.gears[name].vtysh_cmd("clear bgp *")
            behind = watch.now()["at"] - since
            watch.expect(
                "a break", lambda r: r["breaks"] == breaks + 1, since, behind + 500
            )
    finally:
        for address in REFLECTORS.values():
            hold_time(leaf, address, HOLD // 1000)
        leaf.vtysh_cmd("clear bgp *")
        wait_proven(leaf, *REFLECTORS)


@pytest.mark.parametrize("sig", [signal.SIGINT, signal.SIGKILL])
def test_bgpd_ends(tgen, leaf, sig):
    "Told to end it says so first, killed it loses the connection. The next one has its own."
    with Watch(tgen, "bgpd-%d" % sig) as watch:
        before, since = watch.now(), watch.now()["at"]
        signal_bgpd(leaf, sig)
        behind = watch.now()["at"] - since
        gone = watch.expect("not held", not_held, since, behind + 500)
        if sig == signal.SIGINT:
            assert gone["until"] == 0 and gone["breaks"] == before["breaks"] + 1, gone
        else:
            assert not gone["connected"], gone
            assert gone["breaks"] == before["breaks"], gone
        watch.expect("no connection", lambda r: not r["connected"], since, 15000)

        start_router_daemons(tgen, "leaf", ["bgpd"])
        wanted(leaf, True)
        wait_proven(leaf, *REFLECTORS)
        assert watch.now()["session"] > before["session"], watch.now()


@pytest.mark.parametrize("which", ["ordinary", "label-manager"])
def test_a_session_ends(tgen, leaf, which):
    """zebra ends all sessions of bgpd with one of them. The next heartbeat is on a new
    connection, and no break: the neighbors held leaf all the time."""
    with Watch(tgen, "session-" + which) as watch:
        before = watch.now()
        leaf.vtysh_cmd("test bgp zebra session-end " + which, daemon="bgpd")
        after = watch.expect(
            "held on a new connection",
            lambda r: held(r) and r["session"] > before["session"],
            before["at"],
            5000,
        )
        assert after["breaks"] == before["breaks"], after
        topotest.expect_within(
            lambda: sessions_of_bgpd(leaf), [0, 1, 2], 20, "the sessions of bgpd"
        )


def test_zebra_starts_anew(tgen, leaf):
    "bgpd finds the new zebra within two heartbeats."
    assert leaf.signal_locked_pidfile("/var/run/frr/zebra.pid", signal.SIGKILL)
    start_router_daemons(tgen, "leaf", ["zebra"])
    wanted(leaf, True)
    with Watch(tgen, "zebra") as watch:
        watch.expect("held", held, watch.now()["at"], 10000)
        wait_proven(leaf, *REFLECTORS)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
