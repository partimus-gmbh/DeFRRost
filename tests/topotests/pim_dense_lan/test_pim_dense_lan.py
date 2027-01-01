#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# test_pim_dense_lan.py
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Dense mode with two routers behind one interface, for IPv4 and IPv6, and what
its messages look like on the wire.

    h1 ---- r1 ---- s1 ---- r2 ---- h2
                     |
                     +----- r3 ---- h3
                             |
                             +----- r4 ---- h4

h1 sends, h2 and h3 are members, h4 is none. RFC 3973 4.4.2: r1 waits with the
Prune of one router for the Join of another one. 4.4.1: who still wants the flow
sends that Join.
"""

import functools
import ipaddress
import json
import os
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.pim import McastTesterHelper
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.pimd, pytest.mark.pim6d, pytest.mark.ospfd]

app_helper = McastTesterHelper()

HOLD = 70
REFRESH = 60
# propagation delay and override interval, the wait for a Join
OVERRIDE = 3
PROPAGATION = 0.5
HELLO = 30

JOIN_PRUNE = 3
GRAFT = 6
GRAFT_ACK = 7
STATE_REFRESH = 9

FAMILIES = {
    "ipv4": {
        "ip": "ip",
        "source": "10.0.1.100",
        "net": "10.0.1.0/24",
        "group": "239.1.2.{}",
        "all-routers": "224.0.0.13",
    },
    "ipv6": {
        "ip": "ipv6",
        "source": "2001:db8:1::100",
        "net": "2001:db8:1::/64",
        "group": "ff05::2:{}",
        "all-routers": "ff02::d",
    },
}


def build_topo(tgen):
    "Routers and hosts as in the picture"
    for router in ("r1", "r2", "r3", "r4"):
        tgen.add_router(router)
    lan = tgen.add_switch("s1")
    for router, interface in (("r1", "eth1"), ("r2", "eth0"), ("r3", "eth0")):
        lan.add_link(tgen.gears[router], nodeif="{}-{}".format(router, interface))
    tgen.add_link(tgen.gears["r3"], tgen.gears["r4"], "r3-eth2", "r4-eth0")
    for net, interface in (
        (1, "r1-eth0"),
        (2, "r2-eth1"),
        (3, "r3-eth1"),
        (4, "r4-eth1"),
    ):
        host = "h{}".format(net)
        tgen.add_host(host, "10.0.{}.100/24".format(net), "via 10.0.{}.1".format(net))
        tgen.add_link(
            tgen.gears[host], tgen.gears[interface[:2]], host + "-eth0", interface
        )


def setup_module(mod):
    "Start the routers, and give the hosts their second address"
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    # the switch hands on to each router, also where no listener told it to
    tgen.gears["s1"].cmd("ip link set dev s1 type bridge mcast_snooping 0")
    for net in range(1, 5):
        tgen.gears["h{}".format(net)].cmd(
            "ip -6 addr add 2001:db8:{0}::100/64 dev h{0}-eth0 nodad".format(net)
        )
    for router in tgen.routers().values():
        router.load_frr_config()
    tgen.start_router()
    app_helper.init(tgen)


def teardown_module(_mod):
    "Stop the hosts and the routers"
    app_helper.cleanup()
    get_topogen().stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure():
    "Nothing to ask when a router is gone"
    if get_topogen().routers_have_failure():
        pytest.skip("skipped because of a router(s) failure")


def stop_hosts():
    "Nobody sends or listens"
    for host in ("h1", "h2", "h3", "h4"):
        app_helper.stop_host(host)


@pytest.fixture(params=sorted(FAMILIES))
def family(request):
    "One family after the other, and silent hosts afterwards"
    yield FAMILIES[request.param]
    stop_hosts()


def expect(what, function, seconds):
    "The function returns None within the seconds."
    _, result = topotest.run_and_expect(function, None, count=seconds, wait=1)
    assert result is None, "{}: {}".format(what, result)


def flow_of(family, router, group):
    "The entry of show ip mroute, empty when there is none"
    show = "show {} mroute {} json".format(family["ip"], group)
    found = get_topogen().gears[router].vtysh_cmd(show, isjson=True)
    return found.get(group, {}).get(family["source"], {})


def goes_out_of(family, group, wanted):
    "None while the flow goes out of those interfaces alone, for each router"
    for router, oil in wanted.items():
        found = flow_of(family, router, group).get("oil", {})
        found = sorted(oif for oif in found if not oif.startswith("pim"))
        if found != oil:
            return "{} forwards to {}, not {}".format(router, found, oil)
    return None


BOTH = {"r1": ["r1-eth1"], "r2": ["r2-eth1"], "r3": ["r3-eth1"], "r4": []}
ONLY_R2 = {"r1": ["r1-eth1"], "r2": ["r2-eth1"], "r3": [], "r4": []}
ONLY_R3 = {"r1": ["r1-eth1"], "r2": [], "r3": ["r3-eth1"], "r4": []}
NOBODY = {"r1": [], "r2": [], "r3": [], "r4": []}


def start(family, group, members=("h2", "h3")):
    "The members join, the source sends, and the flow is there"
    for host in members:
        app_helper.run_join(host, group, join_intf=host + "-eth0")
    app_helper.run_traffic("h1", group, bind_intf="h1-eth0")
    wanted = {("h2", "h3"): BOTH, ("h2",): ONLY_R2, ("h3",): ONLY_R3}[members]
    expect("the flow begins", functools.partial(goes_out_of, family, group, wanted), 60)


def address(data):
    "An encoded unicast address of a PIM message, and how long it is"
    size = 4 if data[0] == 1 else 16
    return str(ipaddress.ip_address(bytes(data[2 : 2 + size]))), 2 + size


def group_and_source(data):
    "An encoded group or source address, 4 and 4 octets before or within it"
    size = 4 if data[0] == 1 else 16
    return str(ipaddress.ip_address(bytes(data[4 : 4 + size]))), 4 + size


def read_join_prune(data):
    "Join/Prune, Graft and Graft-Ack: the upstream neighbor and each (S,G)"
    upstream, at = address(data)
    n_groups = data[at + 1]
    found = {"upstream": upstream, "join": [], "prune": []}
    at += 4
    for _ in range(n_groups):
        group, size = group_and_source(data[at:])
        at += size
        counts = (data[at] * 256 + data[at + 1], data[at + 2] * 256 + data[at + 3])
        at += 4
        for kind, count in zip(("join", "prune"), counts):
            for _ in range(count):
                source, size = group_and_source(data[at:])
                at += size
                found[kind].append((source, group))
    return found


def read_state_refresh(data):
    "The fields of RFC 3973 4.7.10"
    group, at = group_and_source(data)
    source, size = address(data[at:])
    at += size
    originator, size = address(data[at:])
    at += size + 8
    return {
        "flow": (source, group),
        "originator": originator,
        "mask": data[at],
        "ttl": data[at + 1],
        "prune": bool(data[at + 2] & 0x80),
        "interval": data[at + 3],
    }


class Sniffer:
    "The PIM messages of one family on an interface of a router"

    def __init__(self, family, router, interface):
        self.family = family
        gear = get_topogen().gears[router]
        self.path = "{}/{}/pim-{}-{}.txt".format(
            get_topogen().logdir, router, interface, family["ip"]
        )
        # pylint: disable=R1732
        self.out = open(self.path, "w", encoding="utf-8")
        self.process = gear.popen(
            [sys.executable, os.path.join(CWD, "sniff_pim.py"), interface],
            stdout=self.out,
        )

    def __enter__(self):
        def ready():
            with open(self.path, encoding="utf-8") as lines:
                return None if "ready" in lines.read() else "nothing is read yet"

        expect("the messages are read", ready, 10)
        return self

    def __exit__(self, *_):
        self.process.terminate()
        self.process.wait()
        self.out.close()

    def messages(self, *types):
        "Those of the family so far, each with what its header says"
        found = []
        with open(self.path, encoding="utf-8") as lines:
            for line in lines:
                # the last line may be half there
                if not line.startswith("{") or not line.endswith("}\n"):
                    continue
                message = json.loads(line)
                data = bytes.fromhex(message["message"])
                if message["ip"] != self.family["ip"] or data[0] & 15 not in types:
                    continue
                if data[0] & 15 == STATE_REFRESH:
                    message.update(read_state_refresh(data[4:]))
                else:
                    message.update(read_join_prune(data[4:]))
                message["type"] = data[0] & 15
                found.append(message)
        return found

    def of_flow(self, kind, group, message_type=JOIN_PRUNE):
        "Those with a join or a prune of the flow, or its State Refresh"
        flow = (self.family["source"], group)
        if message_type == STATE_REFRESH:
            return [m for m in self.messages(message_type) if m["flow"] == flow]
        return [m for m in self.messages(message_type) if flow in m[kind]]


def address_of(family, router, interface):
    "The address that the router has as a PIM neighbor there"
    show = "show {} pim interface {} json".format(family["ip"], interface)
    found = get_topogen().gears[router].vtysh_cmd(show, isjson=True)
    return found[interface]["address"]


def test_neighbors(family):
    "The routers know each other and the way to the source"

    def ready():
        for router, count in (("r1", 2), ("r2", 2), ("r3", 3), ("r4", 1)):
            gear = get_topogen().gears[router]
            show = "show {} pim neighbor json".format(family["ip"])
            found = gear.vtysh_cmd(show, isjson=True)
            found = sum(len(v) for v in found.values() if isinstance(v, dict))
            if found != count:
                return "{} has {} neighbors, not {}".format(router, found, count)
            show = "show {} route {} json".format(family["ip"], family["net"])
            if family["net"] not in gear.vtysh_cmd(show, isjson=True):
                return "{} has no route to the source".format(router)
        return None

    expect("the network", ready, 90)


def test_one_of_two_prunes(family):
    """
    The member of r2 goes, that of r3 stays: r2 prunes, r3 answers with a Join
    within the wait of r1, and the member of r3 misses no packet.
    """
    group = family["group"].format(1)
    start(family, group)

    with Sniffer(family, "r1", "r1-eth1") as sniffer:
        # one packet each 0.7 seconds: the member hears about 28 of them
        listener = (
            get_topogen()
            .gears["h3"]
            .popen(
                app_helper.base_cmd
                + ["--report-sources", "--report-duration=20", group, "h3-eth0"],
                encoding="utf-8",
            )
        )
        app_helper.stop_host("h2")
        gone = functools.partial(goes_out_of, family, group, ONLY_R3)
        expect("r2 prunes", lambda: goes_out_of(family, group, {"r2": []}), 15)
        out, _ = listener.communicate()
        expect("r1 goes on", gone, 1)

        prunes = sniffer.of_flow("prune", group)
        joins = sniffer.of_flow("join", group)
        r2, r3 = (address_of(family, r, r + "-eth0") for r in ("r2", "r3"))
        assert [m["from"] for m in prunes] == [r2], "the Prune of r2, and no echo"
        assert [m["from"] for m in joins] == [r3], "one Join of r3"
        assert 0 <= joins[0]["time"] - prunes[0]["time"] < OVERRIDE

    count = json.loads(out)["sources"].get(family["source"], 0)
    assert count >= 25, "the member heard {} packets of about 28".format(count)


def test_both_prune(family):
    """
    Nobody is left: r1 stops when the wait is over and says so to the LAN. A
    member that comes back gets the flow with a Graft, to r1 alone.
    """
    group = family["group"].format(2)
    start(family, group)
    r1, r2, r3 = (
        address_of(family, router, interface)
        for router, interface in (
            ("r1", "r1-eth1"),
            ("r2", "r2-eth0"),
            ("r3", "r3-eth0"),
        )
    )

    with Sniffer(family, "r1", "r1-eth1") as sniffer:
        app_helper.stop_host("h2")
        app_helper.stop_host("h3")
        nobody = functools.partial(goes_out_of, family, group, NOBODY)
        expect("the flow is pruned", nobody, 20)
        prunes = sniffer.of_flow("prune", group)
        assert {m["from"] for m in prunes[:-1]} <= {r2, r3}
        echo = prunes[-1]
        assert echo["from"] == r1 and echo["upstream"] == r1, "the echo of r1"
        assert echo["time"] - prunes[-2]["time"] > OVERRIDE - 1.5
        # the member of one goes later than that of the other, whose Prune it may
        # answer with a Join until then
        for join in sniffer.of_flow("join", group):
            assert [
                m
                for m in prunes[:-1]
                if m["from"] == join["from"] and m["time"] > join["time"]
            ], "a Join of a router that has pruned"

        app_helper.run_join("h3", group, join_intf="h3-eth0")
        back = functools.partial(goes_out_of, family, group, ONLY_R3)
        expect("the flow is grafted", back, 15)
        graft = sniffer.of_flow("join", group, GRAFT)[0]
        assert (graft["from"], graft["to"]) == (r3, r1), "it goes to the RPF neighbor"
        assert graft["upstream"] == r1 and graft["ip_ttl"] == 1
        ack = sniffer.of_flow("join", group, GRAFT_ACK)[0]
        assert (ack["from"], ack["to"], ack["ip_ttl"]) == (r1, r3, 1)


def test_state_refresh_on_the_wire(family):
    """
    The one that r3 hands on is that of r1: the originator and the interval are
    the first ones, the mask is that of the route to the source, and its IP
    header has a TTL of 1.
    """
    group = family["group"].format(3)
    with Sniffer(family, "r3", "r3-eth0") as before, Sniffer(
        family, "r4", "r4-eth0"
    ) as after:
        start(family, group, members=("h3",))

        def seen():
            found = after.of_flow(None, group, STATE_REFRESH)
            return None if found else "no State Refresh at r4"

        expect("r3 hands it on", seen, REFRESH + 15)
        first = before.of_flow(None, group, STATE_REFRESH)[-1]
        second = after.of_flow(None, group, STATE_REFRESH)[-1]

    length = ipaddress.ip_network(family["net"]).prefixlen
    assert first["originator"] == address_of(family, "r1", "r1-eth1")
    assert second["originator"] == first["originator"]
    assert second["interval"] == first["interval"] == REFRESH
    assert (first["mask"], second["mask"]) == (length, length)
    assert second["ttl"] == first["ttl"] - 1
    assert (first["ttl"] > 1, first["prune"], second["prune"]) == (True, False, True)
    for message in (first, second):
        assert (message["to"], message["ip_ttl"]) == (family["all-routers"], 1)


LAN = {"r1": "r1-eth1", "r2": "r2-eth0", "r3": "r3-eth0"}


def configure(router, interface, line):
    "One line of the configuration of an interface"
    get_topogen().gears[router].vtysh_cmd(
        "configure terminal\ninterface {}\n{}".format(interface, line)
    )


def set_override(family, wanted):
    "The routers of the LAN get these override intervals, and tell each other"
    for router, interval in wanted.items():
        line = "{} pim override-interval {}".format(family["ip"], interval)
        configure(router, LAN[router], line)

    def told():
        for router, interface in LAN.items():
            show = "show {} pim interface {} json".format(family["ip"], interface)
            found = get_topogen().gears[router].vtysh_cmd(show, isjson=True)
            found = found[interface]["overrideIntervalHighest"]
            highest = max(wanted[other] for other in LAN if other != router)
            if found != highest:
                return "{} heard of {}, not {}".format(router, found, highest)
        return None

    expect("the next Hello of each router says it", told, HELLO + 10)


def test_unequal_delays(family):
    """
    The router that floods the LAN has the largest override interval. The others
    take a time out of it for their Join, so it waits that long itself: the member
    of r3 misses no packet when r2 prunes, and the flow ends that long after the
    last Prune.
    """
    group = family["group"].format(4)
    interval = 5
    wait = interval + PROPAGATION
    set_override(family, {"r1": interval * 1000, "r2": 100, "r3": 100})
    start(family, group)
    r1, r2, r3 = (address_of(family, r, interface) for r, interface in LAN.items())

    with Sniffer(family, "r1", "r1-eth1") as sniffer:
        # one packet each 0.7 seconds: the member hears about 28 of them
        listener = (
            get_topogen()
            .gears["h3"]
            .popen(
                app_helper.base_cmd
                + ["--report-sources", "--report-duration=20", group, "h3-eth0"],
                encoding="utf-8",
            )
        )
        app_helper.stop_host("h2")
        out, _ = listener.communicate()

        prunes = sniffer.of_flow("prune", group)
        joins = sniffer.of_flow("join", group)
        assert [m["from"] for m in prunes] == [r2], "the Prune of r2, and no echo"
        assert [m["from"] for m in joins] == [r3], "one Join of r3"
        assert 0 <= joins[0]["time"] - prunes[0]["time"] < wait
        count = json.loads(out)["sources"].get(family["source"], 0)
        assert count >= 25, "the member heard {} packets of about 28".format(count)

        app_helper.stop_host("h3")
        nobody = functools.partial(goes_out_of, family, group, NOBODY)
        expect("the flow is pruned", nobody, 20)
        prune, echo = sniffer.of_flow("prune", group)[1:]
        assert (prune["from"], echo["from"]) == (r3, r1), "the echo of r1"
        assert wait - 0.5 < echo["time"] - prune["time"] < wait + 1.5


def test_last_other_router_leaves(family):
    """
    r2 prunes, and r1 waits for a Join of r3. That one leaves the LAN, so nobody
    is there who could send it: the wait is over.
    """
    group = family["group"].format(5)
    interval = 15
    configure(
        "r1",
        LAN["r1"],
        "{} pim override-interval {}".format(family["ip"], interval * 1000),
    )
    r2, r3 = (address_of(family, r, LAN[r]) for r in ("r2", "r3"))

    with Sniffer(family, "r1", "r1-eth1") as sniffer:

        def last_is(kind, router):
            found = sniffer.of_flow(kind, group)
            if not found or found[-1]["from"] != router:
                return "no {} of {}: {}".format(kind, router, found)
            return None

        start(family, group, members=("h2",))
        expect("r3 prunes", functools.partial(last_is, "prune", r3), 10)
        expect("r2 joins", functools.partial(last_is, "join", r2), interval + 5)

        app_helper.stop_host("h2")
        expect("r2 prunes", functools.partial(last_is, "prune", r2), 10)
        assert goes_out_of(family, group, {"r1": ["r1-eth1"]}) is None, "r1 waits"
        configure("r3", LAN["r3"], "no {} pim".format(family["ip"]))
        spared = functools.partial(goes_out_of, family, group, {"r1": []})
        expect("the flow is pruned", spared, interval + 10)
        prunes = sniffer.of_flow("prune", group)
        assert [m["from"] for m in prunes] == [r3, r2]
        waited = time.time() - prunes[-1]["time"]
        assert waited < interval, "r1 waited {} s".format(round(waited, 1))


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
