# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Two Ethernet segments of two leaves, a third leaf and a scripted peer.

    leaf3 --- s1 (underlay) --- leaf1 --- h1, h2, w
      |        |    |
      w      peer  leaf2 --- h1, h2, w

h1 and h2 have a port to leaf1 and one to leaf2, each a bond of the leaf on the
segment ONE or TWO. w has a port of no segment at each leaf. The leaves have 20
VLANs, each a bridge domain with a VNI. No two ports of a host are joined, so no
frame goes round and each port shows what its leaf lets out.

peer is ExaBGP and a BGP neighbor of all leaves. It speaks for a member of ONE
that has no port here, with the routes of recorded.py or some of its own. Its
addresses 192.0.2.1 and 192.0.2.2 are above those of the leaves, 10.0.0.9 is
below.

openings() asks the ports and no show: peer sends one broadcast in each VNI to a
leaf, from the address of no member, and the hosts say where it came out.
"""

import collections
import json
import os
import re
import shlex
import signal
import time

import pytest
from lib import evpn_wire as wire
from lib import exabgp6_peer, topotest
from lib.evpn_df_election import AC_DF, HIGHEST, HRW, LOWEST, MODULO, elect, say
from lib.evpn_segment import segment_entry, segment_path
from lib.in_memory import InMemory
from lib.mgmt_edit import edits_ok
from lib.topogen import Topogen
from recorded import ESI

CWD = os.path.dirname(os.path.realpath(__file__))
FRAMES = os.path.join(CWD, "vlan_frames.py")

LEAVES = ("leaf1", "leaf2", "leaf3")
# the leaves on the segments
PAIR = ("leaf1", "leaf2")
LO = {"leaf1": "10.0.0.11", "leaf2": "10.0.0.12", "leaf3": "10.0.0.13"}
PEER, PROBE = "10.0.0.9", "10.0.0.8"
ASN = 65000
SROS1, SROS2 = "192.0.2.1", "192.0.2.2"
VLANS = tuple(range(101, 121))
ALL = frozenset(VLANS)
NONE = frozenset()
# neither VLAN mod 2 nor VLAN mod 3 is the VNI's
VNI = {vlan: vlan + 1001 for vlan in VLANS}

Segment = collections.namedtuple("Segment", "port esi host")
ONE = Segment("hostbond1", ESI, "h1")
TWO = Segment("hostbond2", "03:44:38:39:ff:ff:02:00:00:02", "h2")
PREFERENCE = {ONE: {"leaf1": 200, "leaf2": 100}, TWO: {"leaf1": 100, "leaf2": 200}}

# leaf: (port, host, port of the host)
PORTS = {
    "leaf1": (
        ("leaf1-eth1", "h1", "h1-eth0"),
        ("leaf1-eth2", "h2", "h2-eth0"),
        ("leaf1-eth3", "w", "w-eth0"),
    ),
    "leaf2": (
        ("leaf2-eth1", "h1", "h1-eth1"),
        ("leaf2-eth2", "h2", "h2-eth1"),
        ("leaf2-eth3", "w", "w-eth1"),
    ),
    "leaf3": (("leaf3-eth1", "w", "w-eth2"),),
}
LEAF_AT = {theirs: leaf for leaf, ports in PORTS.items() for _, _, theirs in ports}

# the time a change of a route or a setting has to reach the ports, and the
# same with the wait of a segment that is new (3 s)
SOON, START = 5, 15


def run(node, *commands):
    for command in commands:
        node.cmd_raises(command)


def has_sanitizer(leaf):
    "bgpd is built with the address sanitizer, and takes several times as long."
    bgpd = os.path.join(leaf.net.daemondir, "bgpd")
    return leaf.cmd("grep -c __asan_init %s" % bgpd).strip() not in ("", "0")


def build_topo(tgen):
    "See the picture above."
    s1 = tgen.add_switch("s1")
    for name in LEAVES:
        tgen.add_router(name)
        s1.add_link(tgen.gears[name], nodeif=name + "-eth0")
    tgen.add_host("peer", PEER + "/24", "via " + LO["leaf1"])
    s1.add_link(tgen.gears["peer"])
    for number, name in enumerate(("h1", "h2", "w"), 1):
        tgen.add_host(name, "203.0.113.%d/24" % number, "via 203.0.113.254")
    for name in LEAVES:
        for port, host, theirs in PORTS[name]:
            tgen.add_link(tgen.gears[name], tgen.gears[host], port, theirs)


def leaf_setup(leaf):
    "One bridge with one VXLAN device, a bond for each segment, the port to w."
    run(
        leaf,
        "ip route add 192.0.2.0/24 dev %s-eth0" % leaf.name,
        "ip link add br0 type bridge vlan_filtering 1 vlan_default_pvid 0 mcast_snooping 0",
        "ip link set br0 addrgenmode none",
        "ip link add vxlan0 type vxlan dstport 4789 local %s nolearning external"
        % LO[leaf.name],
        "ip link set vxlan0 master br0 addrgenmode none",
        "bridge link set dev vxlan0 vlan_tunnel on learning off",
    )
    ports = ["vxlan0"]
    for port, host, _ in PORTS[leaf.name]:
        bond = {ONE.host: ONE.port, TWO.host: TWO.port}.get(host)
        if bond:
            run(
                leaf,
                "ip link add %s type bond mode active-backup miimon 100" % bond,
                "ip link set %s down" % port,
                "ip link set %s master %s" % (port, bond),
                "ip link set %s up" % port,
            )
        run(leaf, "ip link set %s master br0 addrgenmode none" % (bond or port))
        ports.append(bond or port)
    for port in ports:
        run(leaf, "bridge vlan add vid %d-%d dev %s" % (VLANS[0], VLANS[-1], port))
    for vlan, vni in VNI.items():
        run(leaf, "bridge vlan add dev vxlan0 vid %d tunnel_info id %d" % (vlan, vni))
    for port in ["br0"] + ports:
        run(leaf, "ip link set %s up" % port)


def lab(request, manual_eor=False):
    "For a fixture tgen: everything up, the peer without a route."
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    if not exabgp6_peer.installed():
        pytest.skip("ExaBGP 6 is not installed in /opt/exabgp6")
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    peer = tgen.gears["peer"]
    run(peer, "ip addr add %s/24 dev peer-eth0" % PROBE)
    for address in (SROS1, SROS2):
        run(peer, "ip addr add %s/32 dev peer-eth0" % address)
    for name in LEAVES:
        leaf_setup(tgen.gears[name])
        tgen.gears[name].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    tgen.exabgp = exabgp6_peer.Peer(
        peer,
        tgen.logdir,
        "exabgp6",
        PEER,
        [LO[name] for name in LEAVES],
        manual_eor=manual_eor,
    )
    tgen.exabgp.start()
    tgen.probes = 0
    files = InMemory(tgen.logdir)
    tgen.heard = {}
    listeners = []
    for host in ("h1", "h2", "w"):
        ports = [theirs for theirs in LEAF_AT if theirs.startswith(host + "-")]
        tgen.heard[host] = path = files.path(host + "-frames")
        args = " ".join(["listen", shlex.quote(path)] + ports)
        listeners.append(
            tgen.gears[host].popen(
                "exec python3 -I %s %s" % (shlex.quote(FRAMES), args)
            )
        )
        topotest.expect_within(
            lambda at=path: os.path.exists(at) and os.path.getsize(at) > 0,
            True,
            20,
            host,
        )
    yield tgen
    for listener in listeners:
        listener.send_signal(signal.SIGTERM)
        listener.wait(timeout=10)
    files.keep()
    tgen.exabgp.stop()
    tgen.stop_topology()


#
# the configuration, and what the peer says
#


def edit_segment(leaf, segment, preference=None, **election):
    """The entry of segment and nothing else in it. election has more leaves of
    df-election."""
    if preference is None:
        preference = PREFERENCE[segment][leaf.name]
    entry = segment_entry(segment.port, segment.esi, preference=preference)
    entry["frr-services:ethernet-segment"][0]["df-election"].update(election)
    edits_ok(leaf, [("replace", segment_path(segment.port), entry)])


def recorded_route(body, nexthop=None):
    "The octets of the route and of its communities in an UPDATE of recorded.py."
    update = wire.update(body)
    nlri = update["announce"][0]
    return {
        "rd": nlri["rd"],
        "nlri": nlri["raw"].hex(),
        "ecom": bytes(update["attrs"][16][1]).hex(),
        "nexthop": nexthop or update["nexthop"],
    }


def scripted_route(originator, *communities, nexthop=None):
    "An Ethernet Segment route of ONE with the DF Election communities given."
    rd = PEER + ":7"
    ecom = wire.es_import_ec("22:22:22:22:22:22") + b"".join(communities)
    return {
        "rd": rd,
        "nlri": wire.type4_nlri(rd, wire.esi_bytes(ONE.esi), originator).hex(),
        "ecom": ecom.hex(),
        "nexthop": nexthop or originator,
    }


def ad_routes(node, vlans=VLANS, per_es=True):
    """The Ethernet A-D routes of node for ONE: per ES, for all VLANs, and per EVI for
    vlans. Its Ethernet Segment route has the same next hop."""

    def route(rd, etag, label, vnis, *communities):
        targets = [wire.rt_ec(ASN, vni) for vni in vnis] + [wire.encap_ec()]
        nlri = wire.type1_nlri(rd, wire.esi_bytes(ONE.esi), etag, label)
        return {
            "rd": rd,
            "nlri": nlri.hex(),
            "ecom": b"".join(targets + list(communities)).hex(),
            "nexthop": node,
        }

    out = [
        route("%s:%d" % (node, vlan), 0, VNI[vlan], (VNI[vlan],))
        for vlan in sorted(vlans)
    ]
    if per_es:
        out.append(
            route(
                node + ":5", wire.MAX_ET, 0, sorted(VNI.values()), wire.esi_label_ec()
            )
        )
    return out


def member(route):
    "An Ethernet Segment route with the Ethernet A-D routes of a node that has all VLANs."
    return [route] + ad_routes(route["nexthop"])


def df_communities(attributes):
    ecom = bytes(attributes[16][1])
    each = [ecom[at : at + 8] for at in range(0, len(ecom), 8)]
    return [octets for octets in each if octets[:2] == b"\x06\x06"]


def announce(tgen, *routes):
    "The peer has these routes and no other, on the same session."
    path = tgen.exabgp.routes
    with open(path + ".new", "w", encoding="utf-8") as out:
        json.dump(list(routes), out)
    os.rename(path + ".new", path)
    tgen.exabgp.proc.send_signal(signal.SIGUSR1)


def say_again(tgen, body):
    "The peer sends the UPDATE body once more as it is."
    message = b"\xff" * 16 + (19 + len(body)).to_bytes(2, "big") + b"\x02" + body
    path = tgen.exabgp.routes + ".raw"
    with open(path + ".new", "w", encoding="utf-8") as out:
        out.write(message.hex() + "\n")
    os.rename(path + ".new", path)
    topotest.expect_within(
        lambda: os.path.exists(path), False, 20, "the UPDATE is sent"
    )


#
# what the leaves say
#


def bgp_segment(leaf, segment=ONE):
    out = leaf.vtysh_cmd("show bgp l2vpn evpn es %s json" % segment.esi, isjson=True)
    return out if isinstance(out, dict) else {}


def zebra_segment(leaf, segment=ONE):
    out = leaf.vtysh_cmd("show evpn es %s json" % segment.esi, isjson=True)
    return out if isinstance(out, dict) else {}


def has_es_route(leaf, originator):
    "None when bgpd of leaf has the Ethernet Segment route of originator for ONE."
    out = leaf.vtysh_cmd("show bgp l2vpn evpn route type es json", isjson=True)
    for routes in out.values():
        for prefix in routes if isinstance(routes, dict) else ():
            if ONE.esi in prefix and "[%s]" % originator in prefix:
                return None
    return "%s has no route of %s" % (leaf.name, originator)


def sessions(tgen):
    "None when each leaf has its sessions with the others and the peer."
    for name in LEAVES:
        out = tgen.gears[name].vtysh_cmd(
            "show bgp l2vpn evpn summary json", isjson=True
        )
        have = {p: v.get("state") for p, v in out.get("peers", {}).items()}
        for address in [LO[other] for other in LEAVES if other != name] + [PEER]:
            if have.get(address) != "Established":
                return "%s: %s is %s" % (name, address, have.get(address))
    return None


def log_lines(leaf, *words):
    "The lines of bgpd's log that have all of words."
    path = os.path.join(leaf.gearlogdir, "bgpd.log")
    with open(path, encoding="utf-8", errors="replace") as lines:
        return [line for line in lines if all(word in line for word in words)]


def sent(tgen, name, segment=ONE):
    "The DF Election communities of the leaf's Ethernet Segment route as the peer got it."
    routes = [
        route
        for route in tgen.exabgp.rib(LO[name]).values()
        if route["type"] == wire.ES and route["esi"] == segment.esi
    ]
    return df_communities(routes[0]["attrs"]) if len(routes) == 1 else routes


def has_left(tgen, name):
    """The leaf knows that its port at ONE is down, and took its route back. Its bond looks
    at the link from time to time: one that is up again by then was never down for it, and
    what a host gets says nothing of that while its own port is down."""
    topotest.expect_within(
        lambda: sent(tgen, name), [], START, "%s has left the segment" % name
    )


#
# what the ports let out
#


def _heard(tgen, tag):
    "{(port of a host, VLAN): frames} with this tag."
    got = collections.Counter()
    for path in tgen.heard.values():
        with open(path, encoding="utf-8") as lines:
            for line in lines:
                words = line.split()
                if len(words) == 3 and line.endswith("\n") and int(words[1]) == tag:
                    got[(words[0], int(words[2]))] += 1
    return got


def _send(tgen, node, what, args, leaves):
    """The frames of one round, when the port to w of each of leaves had them all:
    a bridge gives a broadcast to all its ports at once."""
    tgen.probes += 1
    tag = tgen.probes
    run(
        tgen.gears[node],
        "python3 -I %s %s %d %s" % (shlex.quote(FRAMES), what, tag, args),
    )
    beside = [
        port
        for port, leaf in LEAF_AT.items()
        if port.startswith("w-") and leaf in leaves
    ]

    def missing():
        got = _heard(tgen, tag)
        return [(p, v) for p in beside for v in VLANS if not got[(p, v)]]

    topotest.expect_within(
        missing, [], 10, "the broadcast at the ports to w", wait=0.05
    )
    settled = _heard(tgen, tag)
    while True:
        time.sleep(0.2)
        now = _heard(tgen, tag)
        if now == settled:
            return now
        settled = now


class Stream:
    """Broadcasts of the overlay to both leaves, one in each of vlans every so many ms,
    and what comes out at the two ports of h1. vlans: {VLAN: VNI}."""

    def __init__(self, tgen, vlans, every):
        self.path = tgen.heard["h1"]
        self.host = tgen.gears["h1"]
        self.vlans, self.every = vlans, every
        tgen.probes += 1
        self.first = tgen.probes << 16
        self.sent = "%s-sent-%d" % (self.path, tgen.probes)
        self.sender = tgen.gears["peer"].popen(
            "exec python3 -I %s stream %d %d %s %s %s %s"
            % (
                shlex.quote(FRAMES),
                self.first,
                every,
                shlex.quote(self.sent),
                PROBE,
                ",".join("%d:%d" % pair for pair in vlans.items()),
                " ".join(LO[name] for name in PAIR),
            )
        )

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.sender.send_signal(signal.SIGTERM)
        self.sender.wait(timeout=10)

    def lost(self):
        "How many frames h1 had no room for, they look as if no leaf had sent them."
        sockets = self.host.cmd_raises("ss -0 -m")
        return sum(map(int, re.findall(r",d(\d+)\)", sockets)))

    def rounds(self):
        """{VLAN: for each round so far the ports of h1 that had it}, but for the last
        ones. A round that nobody let out is there too, also at the end."""
        got = {vlan: {} for vlan in self.vlans}
        last = self.first
        if os.path.exists(self.sent):
            with open(self.sent, encoding="utf-8") as lines:
                last += sum(line.endswith("\n") for line in lines)
        with open(self.path, encoding="utf-8") as lines:
            for line in lines:
                words = line.split()
                if len(words) != 3 or not line.endswith("\n"):
                    continue
                port, number, vlan = words[0], int(words[1]), int(words[2])
                if number >= self.first and vlan in got:
                    got[vlan].setdefault(number, []).append(port)
        ends = last - max(2, 100 // self.every)
        return {
            vlan: [ports.get(number, []) for number in range(self.first, ends)]
            for vlan, ports in got.items()
        }

    def steady(self, port=None):
        """None when h1 had each round of the last second once in each VLAN, and at
        port, if one is given. Else how many VLANs are not so."""
        count = max(2, 1000 // self.every)
        bad = 0
        for rounds in self.rounds().values():
            end = rounds[-count:]
            bad += len(end) < count or any(
                len(ports) != 1 or port not in (None, ports[0]) for ports in end
            )
        return bad or None


class Site:
    """Broadcasts of h1 into its port to leaf, one in vlan every so many ms. As long as
    no other leaf on the segment knows leaf it lets them out again to h1."""

    def __init__(self, tgen, leaf, vlan, every=10):
        self.tgen, self.leaf, self.vlan, self.every = tgen, leaf, vlan, every
        self.port = next(theirs for _, host, theirs in PORTS[leaf] if host == ONE.host)
        tgen.probes += 1
        self.first = tgen.probes << 16
        self.sender = tgen.gears[ONE.host].popen(
            "exec python3 -I %s site %d %d %s %s %d"
            % (
                shlex.quote(FRAMES),
                self.first,
                every,
                shlex.quote("%s-site-%d" % (tgen.heard[ONE.host], tgen.probes)),
                self.port,
                vlan,
            )
        )

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.sender.send_signal(signal.SIGTERM)
        self.sender.wait(timeout=10)

    def _had(self, host):
        "{port of host: the rounds that came out there}"
        got = collections.defaultdict(set)
        with open(self.tgen.heard[host], encoding="utf-8") as lines:
            for line in lines:
                words = line.split()
                if len(words) != 3 or not line.endswith("\n"):
                    continue
                if int(words[1]) >= self.first and int(words[2]) == self.vlan:
                    got[words[0]].add(int(words[1]) - self.first)
        return got

    def back(self):
        "The rounds that came back to h1, and those that were flooded to each other leaf."
        back = set().union(*self._had(ONE.host).values())
        flooded = {LEAF_AT[port]: had for port, had in self._had("w").items()}
        flooded.pop(self.leaf, None)
        return back, flooded


def openings(tgen, names=PAIR):
    "{(leaf, host): the VLANs whose broadcast from the overlay leaves the port}."
    vnis = ",".join("%d:%d" % pair for pair in VNI.items())
    addresses = " ".join(LO[name] for name in names)
    args = "%s %s %s" % (PROBE, vnis, addresses)
    got = _send(tgen, "peer", "vxlan", args, names)
    out = {(name, segment.host): set() for name in names for segment in (ONE, TWO)}
    for port, vlan in got:
        key = (LEAF_AT[port], port.split("-")[0])
        if key in out:
            out[key].add(vlan)
    return {key: frozenset(vlans) for key, vlans in out.items()}


def copies(tgen):
    """{host: {VLAN: frames}} of one broadcast of w in each VLAN through leaf3,
    which is on no segment."""
    vlans = ",".join(map(str, VLANS))
    got = _send(tgen, "w", "tagged", "w-eth2 " + vlans, PAIR)
    out = {segment.host: dict.fromkeys(VLANS, 0) for segment in (ONE, TWO)}
    for (port, vlan), count in got.items():
        host = port.split("-")[0]
        if host in out:
            out[host][vlan] += count
    return out


def text(vlans):
    if vlans in (ALL, NONE):
        return "all" if vlans else "none"
    return ",".join(map(str, sorted(vlans)))


def differs(tgen, want):
    "None when openings() is want, for the ports that want names."
    got = openings(tgen, sorted({leaf for leaf, _ in want}))
    wrong = {key: vlans for key, vlans in want.items() if got[key] != vlans}
    if not wrong:
        return None
    return "; ".join(
        "%s lets out to %s: %s, not %s"
        % (leaf, host, text(got[(leaf, host)]), text(vlans))
        for (leaf, host), vlans in sorted(wrong.items())
    )


def opened(tgen, want, what, limit=SOON):
    topotest.expect_within(lambda: differs(tgen, want), None, limit, what)


def stays(tgen, want, what, seconds=4):
    "want is there in each look for seconds. How many looks there were."
    end, looks = time.monotonic() + seconds, 0
    while time.monotonic() < end:
        result = differs(tgen, want)
        assert result is None, "%s: %s" % (what, result)
        looks += 1
    return looks


#
# what the RFCs say
#

ALGORITHM = {
    None: HIGHEST,
    "preference": HIGHEST,
    "lowest-preference": LOWEST,
    "modulo": MODULO,
    "hrw": HRW,
}


def elected(members, segment=ONE, numbers=None, ranges=()):
    """{leaf: the VLANs it forwards}: members is {leaf or address: the DF Election
    communities of its route}. numbers: {VLAN: V} or one of these for each leaf,
    where V is not the VLAN. A leaf that is no member is not there."""
    listed = [
        (LO.get(name, name), communities) for name, communities in members.items()
    ]
    out = {name: set() for name in PAIR if name in members}
    for name in out:
        own = (numbers or {}).get(name, numbers or {})
        for vlan in VLANS:
            v = own.get(vlan, vlan)
            lowest = any(first <= v <= last for first, last in ranges)
            if elect(listed, segment.esi, v, lowest)[1] == LO[name]:
                out[name].add(vlan)
    return {(name, segment.host): frozenset(vlans) for name, vlans in out.items()}


def own_say(name, segment=ONE, algorithm=None, preference=None):
    "The communities of a leaf with these settings, it says AC-DF by default."
    if preference is None:
        preference = PREFERENCE[segment][name]
    return [say(ALGORITHM[algorithm], AC_DF, preference)]


def said(body):
    "The DF Election communities in an UPDATE of recorded.py."
    return df_communities(wire.update(body)["attrs"])


# the segment TWO as it is all the time, no route of the peer is about it
OTHER = {("leaf1", "h2"): NONE, ("leaf2", "h2"): ALL}


def start(tgen, *routes, members=None, limit=START):
    """Both leaves on both segments with their preferences and nothing else, the
    peer with routes. Returns when the ports are as members of ONE elect: by
    default the two leaves, as the peer has no route."""
    topotest.expect_within(lambda: sessions(tgen), None, 60, "the sessions")
    announce(tgen, *routes)
    for name in PAIR:
        for segment in (ONE, TWO):
            edit_segment(tgen.gears[name], segment)
    if members is None:
        members = {name: own_say(name) for name in PAIR}
    opened(tgen, {**elected(members), **OTHER}, "the state a test starts from", limit)
