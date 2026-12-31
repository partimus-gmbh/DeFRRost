# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Two leaves on one Ethernet segment, a remote one and a scripted peer.

      h3 --- leaf3 --- s1 (underlay) --- leaf1 --- o1
                       |    |              |
                     peer leaf2 --- o2     |
                            |              |
                        sw-eth1         sw-eth0
                            +----- sw -----+
                                   |
                                   h1

The topology, its hosts and the count of the frames that return to the switch
sw are those of bgp_evpn_es_downstream_bridge/downstream.py. Here the trunks
have the VLANs 10 to 13, all in the VRF RED with an SVI on each leaf. peer is
ExaBGP and a BGP neighbor of leaf1 alone: it can speak for one more node of the
segment, without a port to the switch.

openings() says which frames a leaf lets in and out at its port to sw. It sends
to one port of sw alone, or from the host at the leaf's other port, and reads
what comes out at the other side of the leaf. A trunk of sw drops these frames
behind the reader, so none of them goes round.
"""

import json
import os
import shlex
import signal
import time

import pytest
from lib import evpn_wire as wire
from lib import exabgp6_peer, topotest
from lib.evpn_segment import segment_entry, segment_path
from lib.in_memory import InMemory
from lib.mgmt_edit import edits_ok
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
RULER = os.path.join(CWD, "../bgp_evpn_es_downstream_bridge")

import downstream
from downstream import (
    ADDRESS,
    ES_PORT,
    GATEWAY_MAC,
    LEAVES,
    TRUNK,
    add_bridge,
    close_by_hand,
    host_setup,
    leaf_ports,
    open_by_hand,
    run,
)

VLANS = (10, 11, 12, 13)
L3VNI = 4001
ASN = 65000
PEER = "10.0.0.9"
LO = ADDRESS["ipv4"]
ESI = "03:44:38:39:ff:ff:01:00:00:01"
SYSMAC = "44:38:39:ff:ff:01"
MAX_ET = 4294967295
PREFERENCE = {"leaf1": 200, "leaf2": 100}
# the host at the other port of each leaf with a port to sw
BESIDE = {"leaf1": "o1", "leaf2": "o2"}

KINDS = frozenset(("broadcast", "multicast", "unknown", "known"))
# what openings() sends: its number and MAC say the leaf and the direction, the
# known targets are in the FDB of the leaf while it runs
PROBE = "00:00:5e:00:54:%02d"
INTO = {"leaf1": 41, "leaf2": 42}
OUT_OF = {"leaf1": 51, "leaf2": 52}
AT_THE_SITE = {"leaf1": PROBE % 61, "leaf2": PROBE % 62}
AT_THE_LEAF = {"leaf1": PROBE % 71, "leaf2": PROBE % 72}
NOBODY = PROBE % 99


def build_topo(tgen):
    "See the picture above."
    downstream.build_topo(tgen)
    tgen.add_host("peer", PEER + "/24", "via " + LO["leaf1"])
    tgen.gears["s1"].add_link(tgen.gears["peer"])


def leaf_setup(leaf, single=False):
    "The bridge with a VXLAN device and an SVI in RED for each VLAN and the L3VNI."
    add_bridge(leaf)
    run(
        leaf,
        "ip link add RED type vrf table 10",
        "ip link set RED up",
        "ip link set br0 address %s" % GATEWAY_MAC,
    )
    if single:
        run(
            leaf,
            "ip link add vxlan0 type vxlan dstport 4789 local %s nolearning external"
            % LO[leaf.name],
            "ip link set vxlan0 master br0 addrgenmode none",
            "bridge link set dev vxlan0 vlan_tunnel on learning off",
        )
    for vni in VLANS + (L3VNI,):
        svi = "vlan%d" % vni
        if single:
            run(
                leaf,
                "bridge vlan add vid %d dev vxlan0" % vni,
                "bridge vlan add vid %d dev vxlan0 tunnel_info id %d" % (vni, vni),
            )
        else:
            dev = "vxlan%d" % vni
            run(
                leaf,
                "ip link add %s type vxlan id %d dstport 4789 local %s nolearning"
                % (dev, vni, LO[leaf.name]),
                "ip link set %s master br0 addrgenmode none" % dev,
                "bridge link set dev %s learning off" % dev,
                "bridge vlan add vid %d dev %s pvid untagged" % (vni, dev),
                "ip link set %s up" % dev,
            )
        run(
            leaf,
            "bridge vlan add vid %d dev br0 self" % vni,
            "ip link add link br0 name %s type vlan id %d" % (svi, vni),
            "ip link set %s addrgenmode none master RED" % svi,
            "ip link set %s up" % svi,
        )
        if vni != L3VNI:
            run(leaf, "ip addr add 10.10.%d.1/24 dev %s" % (vni, svi))
    if single:
        run(leaf, "ip link set vxlan0 up")
    # the MAC of the L3VNI is the leaf's own
    own = "02:aa:00:00:00:%02x" % int(LO[leaf.name].split(".")[3])
    run(leaf, "ip link set vlan%d address %s" % (L3VNI, own))
    leaf_ports(leaf, VLANS)


def single_device_setup(leaf):
    """One VXLAN device for all VNIs. zebra can tell the frames of the other leaf
    apart there alone, and an all-active segment needs that."""
    leaf_setup(leaf, single=True)


def plain_port_setup(leaf):
    """The same, and the port to sw is no bond: the link itself has the bond's name, and
    its place in the bridge."""
    single_device_setup(leaf)
    if leaf.name not in TRUNK:
        return
    run(
        leaf,
        "ip link del %s" % ES_PORT,
        "ip link set %s-eth1 down" % leaf.name,
        "ip link set %s-eth1 name %s addrgenmode none" % (leaf.name, ES_PORT),
    )
    downstream.trunk(leaf, ES_PORT, VLANS)


def one_domain_setup(leaf):
    """The bridge does not filter VLANs, so it is one bridge domain, that of VNI 10.
    leaf1 has VLANs at its ports all the same, for the day when it filters. leaf2
    has only what the kernel gives each port."""
    if leaf.name == "leaf1":
        add_bridge(leaf)
        run(leaf, "ip link set br0 type bridge vlan_filtering 0")
    else:
        run(
            leaf,
            "ip link add br0 type bridge",
            "ip link set br0 addrgenmode none",
            "ip link set br0 up",
        )
    vni = VLANS[0]
    dev = "vxlan%d" % vni
    run(
        leaf,
        "ip link add %s type vxlan id %d dstport 4789 local %s nolearning"
        % (dev, vni, LO[leaf.name]),
        "ip link set %s master br0 addrgenmode none" % dev,
        "bridge link set dev %s learning off" % dev,
    )
    if leaf.name == "leaf1":
        run(leaf, "bridge vlan add vid %d dev %s pvid untagged" % (vni, dev))
    run(leaf, "ip link set %s up" % dev)
    leaf_ports(leaf, VLANS if leaf.name == "leaf1" else ())


def lab(request, manual_eor=False, setup=single_device_setup):
    """For a fixture tgen: everything up, the peer without a route. setup: what
    the kernel of a leaf has."""
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    if not exabgp6_peer.installed():
        pytest.skip("ExaBGP 6 is not installed in /opt/exabgp6")
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    for name in LEAVES:
        setup(tgen.gears[name])
        tgen.gears[name].load_frr_config(extra_daemons=[("bgpd", "--model")])
    host_setup(tgen, VLANS)
    for port in TRUNK.values():
        run(
            tgen.gears["sw"],
            "tc filter add dev %s ingress pref 2 protocol all flower src_mac"
            " %s/ff:ff:ff:ff:ff:00 action drop" % (port, PROBE % 0),
        )
    tgen.start_router()
    tgen.exabgp = exabgp6_peer.Peer(
        tgen.gears["peer"],
        tgen.logdir,
        "exabgp6",
        PEER,
        [LO["leaf1"]],
        manual_eor=manual_eor,
    )
    tgen.exabgp.start()
    yield tgen
    tgen.exabgp.stop()
    tgen.stop_topology()


def within(seconds, check, what, wait=0.2):
    "check() returns None before seconds are over. The seconds it took."
    began = time.monotonic()
    while True:
        result = check()
        took = time.monotonic() - began
        if result is None:
            topotest.logger.info("%s: after %.1f s", what, took)
            return took
        assert took < seconds, "%s, not within %d s: %s" % (what, seconds, result)
        time.sleep(wait)


#
# the configuration
#


def configure(leaf, preference=None, port=ES_PORT, esi=ESI, instead=None, **leaves):
    """The entry of the segment at port and nothing else in it: its preference,
    leaves are more of its settings (mode="single-active"). instead: the port whose
    entry goes in the same commit."""
    entry = segment_entry(port, esi, preference=preference or PREFERENCE[leaf.name])
    segment = entry["frr-services:ethernet-segment"][0]
    segment["df-election"].update(leaves.pop("df_election", {}))
    for name, value in leaves.items():
        segment[name.replace("_", "-")] = value
    edits = [("replace", segment_path(port), entry)]
    if instead:
        edits.insert(0, ("remove", segment_path(instead), None))
    edits_ok(leaf, edits)


def no_segment(leaf, port=ES_PORT):
    edits_ok(leaf, [("remove", segment_path(port), None)])


#
# what the scripted peer says
#


# the capability that every leaf says by default (RFC 8584 2.2)
AC_DF = 0x4000


def route(nlri, vnis, *communities):
    "One route of the peer with the route targets of vnis."
    ecs = [wire.rt_ec(ASN, vni) for vni in vnis] + [wire.encap_ec()]
    return {
        "rd": PEER + ":1",
        "nlri": nlri.hex(),
        "ecom": b"".join(ecs + list(communities)).hex(),
        "nexthop": PEER,
    }


def member(single_active, vnis=VLANS, preference=1):
    "The routes of a node of the segment: ES, A-D per ES, A-D per EVI."
    esi = wire.esi_bytes(ESI)
    return [
        {
            "rd": PEER + ":5",
            "nlri": wire.type4_nlri(PEER + ":5", esi, PEER).hex(),
            "ecom": (
                wire.encap_ec()
                + wire.es_import_ec(SYSMAC)
                + wire.df_election_ec(2, preference, AC_DF)
            ).hex(),
            "nexthop": PEER,
        },
        route(
            wire.type1_nlri(PEER + ":5", esi, MAX_ET, 0),
            vnis,
            wire.esi_label_ec(single_active=single_active),
        ),
    ] + [
        route(wire.type1_nlri("%s:%d" % (PEER, vni), esi, 0, vni), (vni,))
        for vni in vnis
    ]


def host_route(mac, ip, vni):
    "The peer has the host at its port of the segment."
    esi = wire.esi_bytes(ESI)
    nlri = wire.type2_nlri("%s:%d" % (PEER, vni), mac, ip, vni, L3VNI, esi=esi)
    return route(nlri, (vni, L3VNI), wire.router_mac_ec("02:aa:00:00:00:09"))


def announce(tgen, *groups):
    "The peer has the routes of groups and no other, on the same session."
    path = tgen.exabgp.routes
    with open(path + ".new", "w", encoding="utf-8") as out:
        json.dump([r for group in groups for r in group], out)
    os.rename(path + ".new", path)
    tgen.exabgp.proc.send_signal(signal.SIGUSR1)


#
# what the leaves say
#


def sessions(tgen, name, *peers):
    "A check: the leaf has a session with each of peers, all when none is named."
    want = peers or [LO[other] for other in LEAVES if other != name]
    if name == "leaf1" and not peers:
        want.append(PEER)

    def check():
        out = tgen.gears[name].vtysh_cmd(
            "show bgp l2vpn evpn summary json", isjson=True
        )
        have = {p: v.get("state") for p, v in out.get("peers", {}).items()}
        down = [p for p in want if have.get(p) != "Established"]
        return "%s has no session with %s" % (name, down) if down else None

    return check


def bgp_segment(leaf):
    out = leaf.vtysh_cmd("show bgp l2vpn evpn es %s json" % ESI, isjson=True)
    return out if isinstance(out, dict) else {}


def zebra_segment(leaf):
    out = leaf.vtysh_cmd("show evpn es %s json" % ESI, isjson=True)
    return out[0] if isinstance(out, list) and out else out or {}


def members_are(tgen, name, *addresses):
    """A check: the segment is a local one of the leaf's bgpd, which has the
    routes of the other nodes addresses, each active."""

    def check():
        segment = bgp_segment(tgen.gears[name])
        have = {
            vtep["vtep_ip"]
            for vtep in segment.get("vteps", [])
            if {"esr", "active"} <= set(vtep.get("flags", []))
        }
        if "local" in segment.get("type", []) and have == set(addresses):
            return None
        return "%s has %s, type %s" % (name, sorted(have), segment.get("type"))

    return check


def end_of_rib(tgen, name):
    """The peer sends its End-of-RIB until bgpd of the leaf has it: one that is
    sent before ExaBGP takes its session for established is lost."""
    leaf = tgen.gears[name]
    words = ("rcvd End-of-RIB for L2VPN EVPN from %s " % PEER,)
    before = len(log_lines(leaf, *words))

    def heard():
        tgen.exabgp.end_of_rib()
        time.sleep(1)
        return None if len(log_lines(leaf, *words)) > before else "not received"

    within(20, heard, "the End-of-RIB of the peer")


def log_lines(leaf, *words):
    "The lines of bgpd's log that have all of words."
    path = os.path.join(leaf.gearlogdir, "bgpd.log")
    with open(path, encoding="utf-8", errors="replace") as lines:
        return [line for line in lines if all(w in line for w in words)]


#
# what a leaf lets through
#


def _python(node, script, args, err):
    return node.popen(
        "exec python3 -B %s %s 2> %s" % (shlex.quote(script), args, shlex.quote(err))
    )


def _probe(tgen, names, known):
    """The frames that came through each of names, as (direction, VLAN, kind)
    per leaf. known: the kind "unknown" goes to MACs the leaf has in its FDB."""
    _probe.runs = getattr(_probe, "runs", 0) + 1
    files, procs = InMemory(tgen.logdir), []
    try:
        base = files.path("probe%d-" % _probe.runs)
        return _probed(tgen, names, known, base, procs)
    finally:
        for proc in procs:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
        files.keep()


def _probed(tgen, names, known, base, procs):
    vlans = ",".join(str(vlan) for vlan in VLANS)
    tool = os.path.join(RULER, "numbered_frames.py")
    # node: its ports and the numbers of the frames to look for
    readers = {"sw": ([TRUNK[n] for n in names], [OUT_OF[n] for n in names])}
    readers.update({BESIDE[n]: ([BESIDE[n] + "-eth0"], [INTO[n]]) for n in names})
    watching = {}
    for node, (ports, numbers) in readers.items():
        args = " ".join(
            ["--dev " + p for p in ports] + ["--below %d" % n for n in numbers]
        )
        args = "watch %s --events %s --out %s" % (
            args,
            base + node + ".ev",
            base + node,
        )
        watching[node] = _python(tgen.gears[node], tool, args, base + node + ".err")
        procs.append(watching[node])
    for node in readers:
        live = base + node + ".live"
        within(
            20,
            lambda: None if os.path.exists(live) else "no file",
            "reading at " + node,
        )
    sending = []
    for name in names:
        for node, port, number, target in (
            ("sw", TRUNK[name], INTO[name], AT_THE_LEAF[name]),
            (BESIDE[name], BESIDE[name] + "-eth0", OUT_OF[name], AT_THE_SITE[name]),
        ):
            args = (
                "%s %s %d send --dev %s --sender %d --mac %s --vlans %s --count %d --interval 2"
                % (
                    shlex.quote(RULER),
                    target if known else NOBODY,
                    1000 * _probe.runs,
                    port,
                    number,
                    PROBE % number,
                    vlans,
                    9 * len(VLANS),
                )
            )
            out = base + "send%d" % number
            script = os.path.join(CWD, "targeted_frames.py")
            args += " --out " + shlex.quote(out)
            sending.append((_python(tgen.gears[node], script, args, out + ".err"), out))
            procs.append(sending[-1][0])
    for proc, out in sending:
        assert proc.wait(timeout=30) == 0, "sending failed, see %s.err" % out
    came = {name: set() for name in names}
    where = {}
    for name in names:
        where[(TRUNK[name], OUT_OF[name])] = (name, "out")
        where[(BESIDE[name] + "-eth0", INTO[name])] = (name, "in")
    for node, proc in watching.items():
        proc.send_signal(signal.SIGTERM)
        assert proc.wait(timeout=30) == 0, "reading failed, see %s%s.err" % (base, node)
        with open(base + node + ".ev", encoding="utf-8") as events:
            for event in map(json.loads, events):
                at = where.get((event["port"], event["sender"]))
                if at:
                    came[at[0]].add((at[1], event["vlan"], event["kind"]))
    return came


def fdb_places(leaf):
    "What names the bridge domains of the leaf in an entry of its FDB."
    if leaf.cmd_raises("cat /sys/class/net/br0/bridge/vlan_filtering").strip() == "0":
        return [""]
    return [" vlan %d" % vlan for vlan in VLANS]


def openings(tgen, names=tuple(TRUNK)):
    """{leaf: {VLAN: {"in": kinds, "out": kinds}}}: what passes the leaf's port to
    sw."""
    got = {n: {v: {"in": set(), "out": set()} for v in VLANS} for n in names}
    for name, seen in _probe(tgen, names, False).items():
        for direction, vlan, kind in seen:
            got[name][vlan][direction].add(kind)
    targets = [
        (tgen.gears[name], at, mac, port)
        for name in names
        for at in fdb_places(tgen.gears[name])
        for mac, port in (
            (AT_THE_SITE[name], ES_PORT),
            (AT_THE_LEAF[name], name + "-eth2"),
        )
    ]
    entries = sorted(
        {
            (leaf.name, "%s dev %s%s" % (mac, port, at))
            for leaf, at, mac, port in targets
        }
    )
    for name, entry in entries:
        run(tgen.gears[name], "bridge fdb replace %s master dynamic" % entry)
    try:
        for name, seen in _probe(tgen, names, True).items():
            for direction, vlan, kind in seen:
                if kind == "unknown":
                    got[name][vlan][direction].add("known")
    finally:
        for name, entry in entries:
            tgen.gears[name].run("bridge fdb del %s master" % entry)
    return got


def text(got):
    "openings() in one line, a direction with all kinds is short."

    def side(kinds):
        return "all" if kinds == KINDS else "+".join(sorted(kinds)) or "none"

    return "; ".join(
        "%s VLAN %d in %s out %s" % (name, vlan, side(ways["in"]), side(ways["out"]))
        for name, per_vlan in got.items()
        for vlan, ways in per_vlan.items()
    )


def is_closed(ways):
    return not ways["in"] and not ways["out"]


def is_open(ways):
    return ways["in"] == KINDS and ways["out"] == KINDS


def closed(tgen, *names):
    "A check: no frame passes the ports of names, in no VLAN and no direction."

    def check():
        got = openings(tgen, names)
        if all(
            is_closed(ways) for per_vlan in got.values() for ways in per_vlan.values()
        ):
            return None
        return text(got)

    return check


def known_unicast_passes(tgen, *names):
    """A check: the ports of names let every kind of frame in and known unicast
    out, as each port of an all-active segment does."""

    def check():
        got = openings(tgen, names)
        for per_vlan in got.values():
            for ways in per_vlan.values():
                if ways["in"] != KINDS or "known" not in ways["out"]:
                    return text(got)
        return None

    return check


def one_forwarder(tgen, *want):
    """A check: each VLAN is open for all frames at one leaf and closed for all
    at the other. With want that one is a leaf of want."""

    def check():
        got = openings(tgen)
        for vlan in VLANS:
            opened = [name for name in got if is_open(got[name][vlan])]
            shut = [name for name in got if is_closed(got[name][vlan])]
            if len(opened) != 1 or len(shut) != 1 or (want and opened[0] not in want):
                return text(got)
        return None

    return check


def end_the_loops(tgen):
    "What still goes round between the switch and the leaves is dropped."
    for name in TRUNK:
        close_by_hand(tgen.gears[name])
    time.sleep(0.5)
    for name in TRUNK:
        open_by_hand(tgen.gears[name])
