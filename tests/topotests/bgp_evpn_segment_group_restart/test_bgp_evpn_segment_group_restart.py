#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The hosts of Ethernet segments while bgpd restarts gracefully.

The host route of a host on a segment goes to a next-hop group of bgpd, one
for each segment and tenant, and the group goes to the leaves of the segment.
Over a graceful restart of bgpd zebra keeps the route and the group. Whatever
bgpd says of its segments in the meantime, and in what order, the packets of a
host go to the leaves of its own segment, in its own tenant.

r1 has the tenants red and blue. The leaves are addresses of p1 and p2, which
count the VXLAN packets that come to them. Their routes are routes of ExaBGP on
the same node. Behind p1 is the segment "low", behind p2 the segment "high",
by the order of their identifiers. A host of each tenant sends to the hosts of
the segments all the time, IPv4 and IPv6: a segment has a group for each. Both
tenants have the same addresses.

red has two BGP neighbors: c1, whose link one test brings up, and one that is
never there. While none is up, red waits for none.

The same holds when bgpd is killed again in that wait, when zebra restarts too
or alone, and with the host routes on next hops instead of groups. The groups
of a bgpd that is gone end with their last route.
"""

import collections
import itertools
import json
import os
import signal
import struct
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import evpn_wire as wire
from lib import exabgp6_peer, topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.in_memory import InMemory
from lib.mgmt_edit import config_loads_ok, edit_ok, vrf_xpath
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn]

ASN = 65000
SOURCE = "10.0.4.1"

FAMILIES = ("ipv4", "ipv6")
Tenant = collections.namedtuple("Tenant", "l2vni l3vni table senders")
TENANTS = {
    "red": Tenant(100, 1000, 1001, ("10.3.0.3", "2001:db8:3::3")),
    "blue": Tenant(200, 2000, 1002, ("10.3.0.4", "2001:db8:3::4")),
}
# senders and hosts: an address of each of FAMILIES
Segment = collections.namedtuple("Segment", "node esi vteps mac hosts")
SEGMENTS = {
    "low": Segment(
        "p1",
        "03:02:00:00:00:00:01:00:00:01",
        ("10.0.4.11", "10.0.4.12"),
        "02:aa:00:00:01:11",
        ("10.100.0.11", "2001:db8:100::11"),
    ),
    "high": Segment(
        "p2",
        "03:02:00:00:00:00:01:00:00:02",
        ("10.0.4.21", "10.0.4.22"),
        "02:aa:00:00:01:21",
        ("10.100.0.21", "2001:db8:100::21"),
    ),
}
SESSION = {"p1": "10.0.4.9", "p2": "10.0.4.10"}
# the neighbor of red that a test brings up
C1 = "10.11.0.2"

# the segments of the tenants in the order in which r1 learns them
Learned = collections.namedtuple("Learned", "tenant segment")
LOW_FIRST = (Learned("red", "low"), Learned("red", "high"))
HIGH_FIRST = (Learned("red", "high"), Learned("red", "low"))
RED_FIRST = (Learned("red", "low"), Learned("blue", "low"))
BLUE_FIRST = (Learned("blue", "low"), Learned("red", "low"))

# the other hosts of a segment that has many
CROWD = 2000

# the packets from the sender of a tenant to the host of a segment
Flow = collections.namedtuple("Flow", "tenant segment family")

injectors = {}
processes = []
# what the nodes write down, in memory until they have ended
records = []


def build_topo(tgen):
    "r1 with the two nodes of the leaves on one network, and a host of each tenant."
    tgen.add_router("r1")
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"], nodeif="r1-eth0")
    for node, address in SESSION.items():
        tgen.add_host(node, address + "/24", "via " + SOURCE)
        switch.add_link(tgen.gears[node], nodeif=node + "-eth0")
    for name, tenant in TENANTS.items():
        tgen.add_host("h" + name, tenant.senders[0] + "/24", "via 10.3.0.1")
        tgen.add_link(
            tgen.gears["r1"], tgen.gears["h" + name], "r1-" + name, "h%s-eth0" % name
        )
    tgen.add_router("c1")
    tgen.add_link(tgen.gears["r1"], tgen.gears["c1"], "r1-c1", "c1-eth0")


def _vni_lines(name, vni):
    "The bridge, an SVI of the tenant, and its VXLAN device."
    return (
        "ip link add br%d type bridge stp_state 0" % vni,
        "ip link set br%d addrgenmode none" % vni,
        "ip link set br%d master %s" % (vni, name),
        "ip link set br%d up" % vni,
        "ip link add vx%d type vxlan id %d dstport 4789 local %s nolearning"
        % (vni, vni, SOURCE),
        "ip link set vx%d master br%d addrgenmode none" % (vni, vni),
        "bridge link set dev vx%d learning off" % vni,
        "ip link set vx%d up" % vni,
    )


def _popen(node, *arguments):
    path = os.path.join(CWD, "frames.py")
    processes.append(node.popen([sys.executable, path] + list(arguments)))


def _record(node):
    "The packets that came to node."
    return records[0].path("frames-%s.txt" % node)


def setup_module(mod):
    if not exabgp6_peer.installed():
        pytest.skip("ExaBGP 6 is not installed in /opt/exabgp6")
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    r1 = tgen.gears["r1"]
    for name, tenant in TENANTS.items():
        for command in (
            (
                "ip link add %s type vrf table %d" % (name, tenant.table),
                "ip link set %s up" % name,
                "ip link set r1-%s master %s" % (name, name),
            )
            + _vni_lines(name, tenant.l2vni)
            + _vni_lines(name, tenant.l3vni)
        ):
            r1.cmd_raises(command)
    r1.cmd_raises("ip link set r1-c1 master red")
    r1.cmd_raises("sysctl -w net.ipv4.ip_forward=1")
    for name, tenant in TENANTS.items():
        for command in (
            "ip addr add %s/64 dev h%s-eth0 nodad" % (tenant.senders[1], name),
            "ip route add default via 2001:db8:3::1",
        ):
            tgen.gears["h" + name].cmd_raises(command)
    for family in FAMILIES:
        # a leaf is chosen by the ports too
        r1.cmd_raises("sysctl -w net.%s.fib_multipath_hash_policy=1" % family)
    for router in tgen.routers().values():
        router.load_frr_config(
            os.path.join(CWD, router.name, "frr.conf"),
            extra_daemons=[("bgpd", "--model")],
        )
    tgen.start_router()
    _c1_link("down")

    records.append(InMemory(tgen.logdir))
    for segment in SEGMENTS.values():
        node = tgen.gears[segment.node]
        for vtep in segment.vteps:
            node.cmd_raises("ip addr add %s/24 dev %s-eth0" % (vtep, segment.node))
        _popen(node, "receive", _record(segment.node))
    for name in TENANTS:
        hosts = [host for segment in SEGMENTS.values() for host in segment.hosts]
        _popen(tgen.gears["h" + name], "send", "h%s-eth0" % name, *hosts)


def teardown_module(_mod):
    for injector in injectors.values():
        injector.stop()
    for process in processes:
        process.terminate()
        process.wait()
    for files in records:
        files.keep()
    get_topogen().stop_topology()


def _r1():
    # a case that failed leaves nothing behind for the next one: none is skipped
    return get_topogen().gears["r1"]


def _expect(check, want, what, count=60):
    _, got = topotest.run_and_expect(check, want, count=count, wait=1)
    assert got == want, "%s: %s, not %s" % (what, got, want)


def _passes(seconds):
    there = time.monotonic()
    _expect(lambda: time.monotonic() - there > seconds, True, "%d s pass" % seconds)


# what the leaves send


def _hosts(segment, crowd):
    "The addresses of the hosts of segment, those of a crowd first."
    hosts = [
        (
            "02:aa:01:00:%02x:%02x" % divmod(i, 256),
            ("10.101.%d.%d" % divmod(i, 256), "2001:db8:101::%x" % (i + 1)),
        )
        for i in range(crowd)
    ]
    return hosts + [(segment.mac, segment.hosts)]


def _prefixes(last):
    "The networks of a tenant that only one leaf has, by the end of its address."
    return "10.200.%d.0/24" % last, "2001:db8:200:%d::/64" % last


def _routes(learned, crowd=0, gone=(), prefixes=False):
    """Of each leaf of a segment the A-D route of the segment, and for each
    tenant the A-D route of its bridge domain and the MAC/IP routes of the host
    and of a crowd of others before it. The leaves gone have none. With
    prefixes each leaf has an IP Prefix route of its own too, for each family."""
    routes = []
    for name, segment in SEGMENTS.items():
        tenants = [TENANTS[row.tenant] for row in learned if row.segment == name]
        esi = wire.esi_bytes(segment.esi)
        for vtep in segment.vteps if tenants else ():
            if vtep in gone:
                continue
            last = int(vtep.rsplit(".", 1)[1])
            rd = "10.255.0.%d:1" % last
            targets = b"".join(
                wire.rt_ec(ASN, tenant.l2vni) + wire.rt_ec(ASN, tenant.l3vni)
                for tenant in tenants
            )
            nlri = wire.type1_nlri(rd, esi, wire.MAX_ET, 0)
            routes.append((rd, nlri, targets + wire.esi_label_ec(), vtep))
            for tenant in tenants:
                rd = "10.255.0.%d:%d" % (last, tenant.l2vni)
                target = wire.rt_ec(ASN, tenant.l2vni)
                nlri = wire.type1_nlri(rd, esi, 0, tenant.l2vni)
                routes.append((rd, nlri, target, vtep))
                target += wire.rt_ec(ASN, tenant.l3vni)
                target += wire.router_mac_ec("02:aa:00:00:00:%02d" % last)
                for mac, host in (
                    (mac, host)
                    for mac, hosts in _hosts(segment, crowd)
                    for host in hosts
                ):
                    nlri = wire.type2_nlri(
                        rd,
                        mac,
                        host,
                        label1=tenant.l2vni,
                        label2=tenant.l3vni,
                        esi=esi,
                    )
                    routes.append((rd, nlri, target, vtep))
                for prefix in _prefixes(last) if prefixes else ():
                    nlri = wire.type5_nlri(rd, prefix, tenant.l3vni)
                    own = wire.rt_ec(ASN, tenant.l3vni)
                    own += wire.router_mac_ec("02:aa:00:00:00:%02d" % last)
                    routes.append((rd, nlri, own, vtep))
    return [
        {
            "rd": rd,
            "nlri": nlri.hex(),
            "ecom": (communities + wire.encap_ec()).hex(),
            "nexthop": vtep,
        }
        for rd, nlri, communities, vtep in routes
    ]


def _of(node, learned):
    "What of learned is behind node."
    return [row for row in learned if SEGMENTS[row.segment].node == node]


def _send(node, learned, **options):
    """The routes of node alone, by updates of the session that is there. The
    options are those of _routes()."""
    injector = injectors[node]
    loaded = injector.routes + ".loaded"
    with open(injector.routes, "w", encoding="utf-8") as f:
        f.write(json.dumps(_routes(learned, **options)))
    if os.path.exists(loaded):
        os.unlink(loaded)
    injector.proc.send_signal(signal.SIGUSR1)
    _expect(lambda: os.path.exists(loaded), True, "ExaBGP reads its routes")


def _received(node):
    "The number of EVPN routes bgpd has from node, None without a session."
    out = _r1().vtysh_cmd("show bgp l2vpn evpn summary json", isjson=True)
    peer = out.get("peers", {}).get(SESSION[node], {})
    return peer.get("pfxRcd") if peer.get("state") == "Established" else None


def _has(node, learned, count=90, **options):
    want = len(_routes(_of(node, learned), **options))
    _expect(lambda: _received(node), want, "the routes of " + node, count=count)


def _attribute(flags, kind, value):
    "A path attribute with a length of two octets."
    return struct.pack("!BBH", flags | 0x10, kind, len(value)) + value


def _update(attributes):
    body = struct.pack("!HH", 0, len(attributes)) + attributes
    return b"\xff" * 16 + struct.pack("!HB", 19 + len(body), 2) + body


def _swap(node, withdrawn, announced):
    """In one go and in this order: the withdrawal of routes and other routes.
    ExaBGP sends the messages as they are and does not know the routes."""
    evpn = struct.pack("!HB", 25, 70)
    old = b"".join(bytes.fromhex(route["nlri"]) for route in withdrawn)
    messages = [_update(_attribute(0x80, 15, evpn + old))]
    together = collections.defaultdict(bytes)
    for route in announced:
        together[route["nexthop"], route["ecom"]] += bytes.fromhex(route["nlri"])
    for (nexthop, communities), new in together.items():
        reach = evpn + b"\x04" + wire.ip_bytes(nexthop) + b"\x00" + new
        messages.append(
            _update(
                _attribute(0x40, 1, b"\x00")
                + _attribute(0x40, 2, b"")
                + _attribute(0x40, 5, struct.pack("!I", 100))
                + _attribute(0x80, 14, reach)
                + _attribute(0xC0, 16, bytes.fromhex(communities))
            )
        )
    raw = injectors[node].routes + ".raw"
    with open(raw + ".new", "w", encoding="utf-8") as f:
        f.write("".join(message.hex() + "\n" for message in messages))
    os.rename(raw + ".new", raw)


# where the packets go


def _flows(learned):
    "The flows to the hosts of learned."
    return [Flow(*row, family) for row in learned for family in FAMILIES]


def _arrivals(since):
    """The packets from the time since on: for each flow the time, the VTEP and the
    VNI it came to, and the turn of the sender."""
    flows = {
        (tenant.senders[i], segment.hosts[i]): Flow(name, where, family)
        for name, tenant in TENANTS.items()
        for where, segment in SEGMENTS.items()
        for i, family in enumerate(FAMILIES)
    }
    found = collections.defaultdict(list)
    for node in SESSION:
        with open(_record(node), encoding="utf-8") as f:
            lines = f.read().split("\n")[:-1]
        for line in lines:
            when, vtep, vni, source, destination, turn = line.split()
            if float(when) >= since and (source, destination) in flows:
                flow = flows[(source, destination)]
                found[flow].append((float(when), (vtep, int(vni)), int(turn)))
    return found


def _packets(since):
    """The packets from the time since on: for each flow the VTEP and the VNI
    each came to, with the times."""
    found = collections.defaultdict(lambda: collections.defaultdict(list))
    for flow, arrivals in _arrivals(since).items():
        for when, place, _ in arrivals:
            found[flow][place].append(when)
    return found


def _own(flow):
    "Where the packets of flow belong."
    l3vni = TENANTS[flow.tenant].l3vni
    return {(vtep, l3vni) for vtep in SEGMENTS[flow.segment].vteps}


def _forwards(learned, gone=()):
    """None while the packets of the last second went to the own leaves, to each
    but those gone."""
    packets = _packets(time.time() - 1)
    for flow in _flows(learned):
        if set(packets[flow]) != {
            place for place in _own(flow) if place[0] not in gone
        }:
            return "%s: %s" % (flow, sorted(packets[flow]))
    return None


def _astray(learned, since):
    "The packets that came to a leaf or in a tenant that is not theirs."
    report = []
    for flow, places in _packets(since).items():
        for place, times in sorted(places.items()):
            if flow in _flows(learned) and place not in _own(flow):
                report.append(
                    "%d packets of %s to the host of %s (%s) at %s in VNI %d, from %.1f s to %.1f s"
                    % (
                        (len(times),)
                        + flow
                        + place
                        + (min(times) - since, max(times) - since)
                    )
                )
    return report


def _lost(learned, since, gone):
    """Of the packets to the hosts of learned since the time since, those that came
    to no leaf of the segment but to one of gone or to none at all: how many, of
    how many, and when the last one was sent."""
    lost = sent = last = 0
    for flow in _flows(learned):
        good = {place for place in _own(flow) if place[0] not in gone}
        came = {}
        for when, place, turn in _arrivals(since).get(flow, ()):
            if place in good:
                came[turn] = when
        assert came, "no packet of %s came" % (flow,)
        sent += max(came) - min(came) + 1
        # the next one that came was sent one turn after the last lost one
        for before, after in itertools.pairwise(sorted(came)):
            if after - before > 1:
                lost += after - before - 1
                last = max(last, came[after] - since)
    return lost, sent, last


def _groups(when):
    "The numbers of the groups that bgpd has for its segments, and for the log."
    rows = _r1().vtysh_cmd("show bgp l2vpn evpn es-vrf json", isjson=True)
    logger.info("groups %s: %s", when, json.dumps(rows))
    return {row[family] for row in rows for family in ("ipv4NHG", "ipv6NHG")} - {0}


def _zebra_groups():
    """The numbers of the groups that zebra has from bgpd, of any life of it. zebra
    lists their members too, which are its own and depend on nothing."""
    out = _r1().vtysh_cmd("show nexthop-group rib bgp json", isjson=True)
    return {int(number) for number, nhe in out["default"].items() if "depends" in nhe}


# the restart


def _selected(flow):
    "Whether bgpd selected the route of the host."
    i = FAMILIES.index(flow.family)
    prefix = "%s/%d" % (SEGMENTS[flow.segment].hosts[i], (32, 128)[i])
    out = _r1().vtysh_cmd(
        "show bgp vrf %s %s unicast %s json" % (flow.tenant, flow.family, prefix),
        isjson=True,
    )
    return any("bestpath" in path for path in out.get("paths", []))


def _learn(learned, without_restart=(), **options):
    """r1 learns the segments one after the other. The nodes without_restart do
    not have the Graceful Restart capability. The options are those of
    _routes()."""
    tgen = get_topogen()
    for node, address in SESSION.items():
        injectors[node] = exabgp6_peer.Peer(
            tgen.gears[node],
            tgen.logdir,
            "exabgp-" + node,
            address,
            [SOURCE],
            manual_eor=node not in without_restart,
        )
        injectors[node].start()
        _has(node, ())
        if node not in without_restart:
            injectors[node].end_of_rib()
    for count, row in enumerate(learned):
        there = learned[: count + 1]
        node = SEGMENTS[row.segment].node
        _send(node, _of(node, there), **options)
        _has(node, there, **options)
        _expect(lambda there=there: _forwards(there), None, "the packets")
    _groups("before the restart")


def _restart(daemons=("bgpd",)):
    "The daemons are killed. The time before it."
    since = time.time()
    kill_router_daemons(get_topogen(), "r1", list(daemons), save_config=False)
    return since


def _start(daemons=("bgpd",)):
    start_router_daemons(get_topogen(), "r1", list(daemons))


def _finish(learned, since, gone=()):
    """The routes are selected again. No packet since since went astray. The
    leaves gone are not there any more."""
    for flow in _flows(learned):
        _expect(lambda flow=flow: _selected(flow), True, "%s is selected" % (flow,))
    _groups("after the restart")
    _passes(2)
    _expect(lambda: _forwards(learned, gone), None, "the packets in the end")
    astray = _astray(learned, since)
    assert not astray, "\n".join(astray)


@pytest.fixture(name="clean", autouse=True)
def fixture_clean():
    "Every test begins without a segment."
    yield
    for node, injector in injectors.items():
        if injector.proc:
            _expect(lambda node=node: _received(node) is None, False, "the session")
            _send(node, ())
            _has(node, ())
            injector.stop()


# the tests


def test_the_configuration_loads():
    for router in get_topogen().routers().values():
        config_loads_ok(router)


def test_the_show_names_the_numbers():
    """The show says from which numbers bgpd takes those of its groups, the ones
    zebra named, and the groups have numbers of them."""
    _learn(LOW_FIRST)
    rows = _r1().vtysh_cmd("show bgp l2vpn evpn es-vrf json", isjson=True)
    assert rows, "no segment in a tenant"
    for row in rows:
        numbers = row.get("nhgNumbers")
        assert numbers, "no numbers in %s" % (row,)
        for family in ("ipv4NHG", "ipv6NHG"):
            assert numbers["first"] <= row[family] <= numbers["last"], row


@pytest.mark.parametrize(
    "learned",
    [LOW_FIRST, HIGH_FIRST, RED_FIRST, BLUE_FIRST],
    ids=["low-first", "high-first", "red-first", "blue-first"],
)
def test_all_neighbors_come_back(learned):
    "The neighbors are there again at once and send what they sent before."
    _learn(learned)
    since = _restart()
    _start()
    for node in SESSION:
        _has(node, learned)
    for node in SESSION:
        injectors[node].end_of_rib()
    _finish(learned, since)


def _c1_link(state):
    get_topogen().gears["c1"].cmd_raises("ip link set c1-eth0 " + state)


def _c1_restarts():
    """Whether c1 said in its last OPEN that it restarted, None without a session:
    then red does not wait for it."""
    out = _r1().vtysh_cmd("show bgp vrf red neighbors %s json" % C1, isjson=True)
    c1 = out.get(C1, {})
    if c1.get("bgpState") != "Established":
        return None
    return bool(c1.get("neighborCapabilities", {}).get("rBitReceived"))


def _c1_is_up_for_long():
    """The time in which c1 says that it restarted begins again, with the
    restart-time of its frr.conf, and ends."""
    c1 = get_topogen().gears["c1"]
    for state in ("disable", "enable"):
        entry = {"name": "default", "frr-bgp:bgp": {"admin-state": state}}
        edit_ok(c1, "merge", vrf_xpath("default"), {"frr-vrf:vrf": [entry]})
    _passes(6)

    def says_no():
        if _c1_restarts() is True:
            c1.vtysh_cmd("clear bgp *")
        return _c1_restarts()

    _expect(says_no, False, "c1 says that it did not restart")


@pytest.fixture(name="c1")
def fixture_c1():
    "c1 is there for the test."
    _c1_link("up")
    yield
    _c1_link("down")


def _start_with_one_neighbor_down(learned, **options):
    """bgpd starts, and the leaves are there again, and c1. The routes of red
    wait for the other neighbor in red, until the time of the wait is over. The
    time at which the last leaf says that this is all."""
    # c1 comes when bgpd has its configuration, so bgpd knows of the other
    _c1_link("down")
    _start()
    for node in SESSION:
        _has(node, learned, **options)
    _c1_link("up")
    _expect(_c1_restarts, False, "c1 is there and did not restart")
    said = time.time()
    for node in SESSION:
        injectors[node].end_of_rib()
    return said


@pytest.mark.usefixtures("c1")
def test_a_neighbor_of_the_tenant_is_down():
    "The routes of red wait behind those of the leaves."
    _learn(HIGH_FIRST)
    _c1_is_up_for_long()
    since = _restart()
    _start_with_one_neighbor_down(HIGH_FIRST)
    _finish(HIGH_FIRST, since)


@pytest.mark.usefixtures("c1")
@pytest.mark.parametrize("when", ["bgpd-away", "tenant-waits"])
def test_a_leaf_of_a_segment_fails(when):
    """One of the two leaves of a segment is gone, and its routes. r1 learns the
    segments in the order from before. The packets go to the other leaf when
    bgpd has the word of the leaves, although red still waits. The leaves have
    networks of their own in red, whose kept routes hold them as next hops:
    without those the kernel passes over a leaf that has no neighbor entry."""
    leaf = SEGMENTS["low"].vteps[0]
    low = LOW_FIRST[:1]
    _learn(LOW_FIRST, prefixes=True)
    _c1_is_up_for_long()
    since = _restart()
    if when == "bgpd-away":
        _send("p1", low, gone=(leaf,), prefixes=True)
        told = _start_with_one_neighbor_down(LOW_FIRST, gone=(leaf,), prefixes=True)
    else:
        _start_with_one_neighbor_down(LOW_FIRST, prefixes=True)
        _passes(4)
        told = time.time()
        _send("p1", low, gone=(leaf,), prefixes=True)
        _has("p1", LOW_FIRST, gone=(leaf,), prefixes=True)
    _passes(4)
    waits = [flow for flow in _flows(low) if not _selected(flow)]
    assert waits == _flows(low), "red waits only for %s" % waits
    _finish(LOW_FIRST, since, gone=(leaf,))
    lost, sent, last = _lost(low, told, (leaf,))
    report = "%d of %d packets lost, the last after %.1f s" % (lost, sent, last)
    logger.info("%s: %s", when, report)
    assert last < 2, report


@pytest.mark.parametrize(
    "begins",
    [Learned("red", "high"), Learned("blue", "low")],
    ids=["in-the-tenant", "in-another-tenant"],
)
def test_a_segment_begins_while_another_one_ends(begins):
    """The A-D routes of a segment go, those of another one come right behind
    them, and bgpd runs. The hosts of the first segment are many, so zebra has
    their routes of before while it has the other segment."""
    ends = Learned("red", "low")
    _learn((ends,), crowd=CROWD)
    since = time.time()
    try:
        _swap(
            "p1",
            [route for route in _routes((ends,)) if route["nlri"].startswith("01")],
            _routes((begins,)),
        )
        _expect(lambda: _forwards((begins,)), None, "the packets to the new segment")
        _groups("with the new segment")
        _passes(5)
        astray = _astray((ends, begins), since)
    finally:
        # ExaBGP knows of the new segment too, and withdraws it in the end
        _send("p1", (begins,))
        _expect(lambda: _received("p1"), len(_routes((begins,))), "the routes of p1")
    assert not astray, "\n".join(astray)


def test_a_neighbor_without_graceful_restart():
    """p1 does not have the capability, so its routes are selected at once. p2 is
    late, and until it comes r1 has the kept routes of its segment."""
    _learn(HIGH_FIRST, without_restart=("p1",))
    p2 = get_topogen().gears["p2"]
    rule = "INPUT -p tcp --sport 179 -j DROP"
    since = _restart()
    p2.cmd_raises("iptables -A " + rule)
    try:
        _start()
        _has("p1", HIGH_FIRST)
        _passes(5)
    finally:
        p2.cmd_raises("iptables -D " + rule)
    _has("p2", HIGH_FIRST)
    injectors["p2"].end_of_rib()
    _finish(HIGH_FIRST, since)


@pytest.mark.usefixtures("c1")
def test_bgpd_is_killed_again_in_the_wait():
    """bgpd has its groups again and red still waits for a neighbor. Then bgpd is
    killed once more: zebra has the groups of two lives of it."""
    _learn(HIGH_FIRST)
    _c1_is_up_for_long()
    since = _restart()
    _start_with_one_neighbor_down(HIGH_FIRST)
    _passes(4)
    _groups("in the first wait")
    waits = [flow for flow in _flows(HIGH_FIRST) if not _selected(flow)]
    assert waits == _flows(HIGH_FIRST), "red waits only for %s" % waits
    _restart()
    _start_with_one_neighbor_down(HIGH_FIRST)
    _finish(HIGH_FIRST, since)


@pytest.fixture(name="zebra_keeps")
def fixture_zebra_keeps():
    "zebra keeps what it finds in the kernel when it starts again."
    options = _r1().net.daemons_options
    before = options.get("zebra", "")
    options["zebra"] = (before + " -K60").strip()
    yield
    options["zebra"] = before


@pytest.mark.usefixtures("zebra_keeps")
def test_zebra_restarts_too():
    "The groups of before are in the kernel only when bgpd says its own."
    daemons = ("zebra", "bgpd")
    _learn(HIGH_FIRST)
    since = _restart(daemons)
    _start(daemons)
    for node in SESSION:
        _has(node, HIGH_FIRST)
    for node in SESSION:
        injectors[node].end_of_rib()
    _finish(HIGH_FIRST, since)


@pytest.mark.usefixtures("zebra_keeps")
def test_zebra_restarts_alone():
    "bgpd says its groups again, and they are what they were."
    _learn(HIGH_FIRST)
    before = _groups("of bgpd")
    since = _restart(("zebra",))
    _start(("zebra",))
    _expect(lambda: before - _zebra_groups(), set(), "the groups zebra lacks")
    _finish(HIGH_FIRST, since)
    after = _groups("after")
    assert after == before, "the numbers are %s, not %s" % (after, before)
    # the kernel forwards by what the zebra before it left until bgpd has said all again
    lost, sent, last = _lost(HIGH_FIRST, since, ())
    assert lost < 5, "%d of %d packets lost, the last after %.1f s" % (lost, sent, last)


def _by_group(state):
    "The host routes use the groups of the segments, or do not (disable)."
    services = "frr-services:services"
    leaf = {"es-host-routes-use-nexthop-group": state}
    domain = {"name": "dc", "evpn": {"multihoming": leaf}}
    edit_ok(_r1(), "merge", "/" + services, {services: {"domain": [domain]}})


@pytest.fixture(name="no_groups")
def fixture_no_groups():
    _by_group("disable")
    yield
    _by_group("enable")


def _by_groups_of_bgpd(learned):
    "The host routes that use a group of bgpd."
    found = []
    for flow in _flows(learned):
        host = SEGMENTS[flow.segment].hosts[FAMILIES.index(flow.family)]
        command = "show %s route vrf %s %s json"
        ip = {"ipv4": "ip", "ipv6": "ipv6"}[flow.family]
        out = _r1().vtysh_cmd(command % (ip, flow.tenant, host), isjson=True)
        (entries,) = out.values()
        if entries[0]["nexthopGroupId"] in _zebra_groups():
            found.append(flow)
    return found


@pytest.mark.usefixtures("no_groups")
def test_host_routes_without_groups():
    "All neighbors come back. The host routes name the leaves themselves."
    _learn(HIGH_FIRST)
    assert not _by_groups_of_bgpd(HIGH_FIRST), "before the restart"
    since = _restart()
    _start()
    for node in SESSION:
        _has(node, HIGH_FIRST)
    for node in SESSION:
        injectors[node].end_of_rib()
    _finish(HIGH_FIRST, since)
    assert not _by_groups_of_bgpd(HIGH_FIRST), "after the restart"


def test_the_groups_of_the_bgpd_before_end():
    """A segment ends while bgpd is away, so nothing takes the place of its
    groups. zebra keeps a group that nothing uses for 5 s, by its frr.conf. Behind
    that it has the groups bgpd has now and no others."""
    now = LOW_FIRST[1:]
    _learn(LOW_FIRST)
    since = _restart()
    _send("p1", ())
    _start()
    for node in SESSION:
        _has(node, now)
    for node in SESSION:
        injectors[node].end_of_rib()
    _finish(now, since)
    _passes(5)
    want = _groups("in the end")
    assert want, "bgpd has no group"
    _expect(_zebra_groups, want, "the groups of zebra", count=30)


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
