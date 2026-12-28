# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Three leaves on one single-active Ethernet segment, a remote one, two reflectors.

      peer1 --- rr1 --+           +-- rr2 --- peer2
                      |           |
      ----------------+-----------+---------------- s1 (underlay)
         |          |          |          |
       leaf1      leaf2      leaf3      leaf4
         |          |          |          |
      sw-eth0    sw-eth1    sw-eth2       h4
         +---------- sw -------+
                      |
                      h1

Each leaf has a session with both reflectors and with nobody else. So it has each
route of another leaf by two paths. sw is a Linux bridge that forwards between its
trunks, with the VLANs 10 to 29. h1 and h4 only send and hear numbered frames, see
handover_frames.py.

peer1 and peer2 are ExaBGP, clients of one reflector each. Together they speak for
one more node of the segment, NODE, and can say two things about it. The leaves
have a way to NODE only while a test gives them one, the reflectors have it always:
a reflector passes on no route whose next hop it cannot resolve.
"""

import json
import os
import signal
import time

import pytest
from lib import evpn_wire as wire
from lib import exabgp6_peer, topotest
from lib.mgmt_edit import edits_ok
from lib.topogen import Topogen

VLANS = tuple(range(10, 30))
MEMBERS = ("leaf1", "leaf2", "leaf3")
LEAVES = MEMBERS + ("leaf4",)
REFLECTORS = ("rr1", "rr2")
LO = {name: "10.0.0.%d" % i for i, name in enumerate(LEAVES, start=1)}
LO.update(rr1="10.0.0.11", rr2="10.0.0.12", peer1="10.0.0.21", peer2="10.0.0.22")
PEERS = {"peer1": "rr1", "peer2": "rr2"}
NODE = "198.51.100.9"
MAC = {"h1": "00:00:5e:00:53:11", "h4": "00:00:5e:00:53:14"}
ASN = 65000
ESI = "03:44:38:39:ff:ff:01:00:00:01"
ES_PORT = "hostbond1"
SEGMENT = "/frr-services:services/ethernet-segment[name='%s']" % ES_PORT


def run(node, *commands):
    for command in commands:
        node.cmd_raises(command)


def build_topo(tgen):
    "See the picture above."
    underlay = tgen.add_switch("s1")
    for name in LEAVES + REFLECTORS:
        tgen.add_router(name)
        underlay.add_link(tgen.gears[name])
    for name in PEERS:
        tgen.add_host(name, LO[name] + "/24", "via " + LO[PEERS[name]])
        underlay.add_link(tgen.gears[name])
    # it only bridges: leaf_setup() of sw takes the address away
    tgen.add_host("sw", "192.0.2.11/24", "via 192.0.2.1")
    for name in MEMBERS:
        tgen.add_link(tgen.gears[name], tgen.gears["sw"])
    # the ports sw-eth3 and leaf4-eth1. No address stays: leaf_setup() of sw
    for number, (name, host) in enumerate((("sw", "h1"), ("leaf4", "h4")), start=12):
        tgen.add_host(host, "192.0.2.%d/24" % number, "via 192.0.2.1")
        tgen.add_link(tgen.gears[name], tgen.gears[host])


def add_bridge(node):
    run(
        node,
        "ip link add br0 type bridge vlan_filtering 1 vlan_default_pvid 0",
        "ip link set br0 addrgenmode none",
        "ip link set br0 up",
    )


def trunk(node, port):
    run(
        node,
        "ip link set %s master br0 addrgenmode none" % port,
        "bridge vlan add vid %d-%d dev %s" % (VLANS[0], VLANS[-1], port),
        "ip link set %s up" % port,
    )


def bound(switch, port):
    """Two open leaves are a loop, and it must not take the machine down: no frame of
    h1 comes in again at port, and of the others some four times what h4 sends."""
    run(
        switch,
        "tc qdisc add dev %s clsact" % port,
        "tc filter add dev %s ingress pref 1 protocol all flower src_mac %s action drop"
        % (port, MAC["h1"]),
        "tc filter add dev %s ingress pref 2 protocol all matchall action"
        " police pkts_rate 4000 pkts_burst 400 conform-exceed drop/ok" % port,
    )


def leaf_setup(leaf):
    "One VXLAN device for all VNIs, and on a member the port to sw, a bond."
    name = leaf.name
    add_bridge(leaf)
    run(
        leaf,
        "ip link add vxlan0 type vxlan dstport 4789 local %s nolearning external"
        % LO[name],
        "ip link set vxlan0 master br0 addrgenmode none",
        "bridge link set dev vxlan0 vlan_tunnel on learning off",
        "bridge vlan add vid %d-%d dev vxlan0" % (VLANS[0], VLANS[-1]),
        "bridge vlan add vid %d-%d dev vxlan0 tunnel_info id %d-%d"
        % (VLANS[0], VLANS[-1], VLANS[0], VLANS[-1]),
        "ip link set vxlan0 up",
    )
    if name not in MEMBERS:
        trunk(leaf, name + "-eth1")
        return
    run(
        leaf,
        "ip link add %s type bond mode active-backup miimon 100" % ES_PORT,
        "ip link set %s-eth1 down" % name,
        "ip link set %s-eth1 master %s" % (name, ES_PORT),
        "ip link set %s-eth1 up" % name,
    )
    trunk(leaf, ES_PORT)


def lab(request, *daemons):
    """For a fixture tgen: everything up, the peers without a route. daemons run on the
    leaves and the reflectors beside those that have a configuration."""
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    if not exabgp6_peer.installed():
        pytest.skip("ExaBGP 6 is not installed in /opt/exabgp6")
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    for name in LEAVES:
        leaf_setup(tgen.gears[name])
        tgen.gears[name].load_frr_config(extra_daemons=[("bgpd", "--model"), *daemons])
    for name in REFLECTORS:
        node = tgen.gears[name]
        run(node, "ip route add %s/32 dev %s-eth0" % (NODE, name))
        node.load_frr_config(extra_daemons=[("bgpd", "--model"), *daemons])
    switch = tgen.gears["sw"]
    run(switch, "ip addr flush dev sw-eth0")
    add_bridge(switch)
    for number in range(len(MEMBERS)):
        bound(switch, "sw-eth%d" % number)
        trunk(switch, "sw-eth%d" % number)
    trunk(switch, "sw-eth%d" % len(MEMBERS))
    for name in ("h1", "h4"):
        run(tgen.gears[name], "ip addr flush dev %s-eth0" % name)
    tgen.start_router()
    # (router, daemon) that handover_events.py has ended
    tgen.ended = set()
    tgen.peers = {}
    for name, reflector in PEERS.items():
        tgen.peers[name] = exabgp6_peer.Peer(
            tgen.gears[name], tgen.logdir, name, LO[name], [LO[reflector]]
        )
        tgen.peers[name].start()
    yield tgen
    for peer in tgen.peers.values():
        peer.stop()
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


def stays(seconds, check, what, wait=0.5):
    "check() returns None each time until seconds are over."
    began = time.monotonic()
    while time.monotonic() - began < seconds:
        result = check()
        assert result is None, "%s, after %.1f s: %s" % (
            what,
            time.monotonic() - began,
            result,
        )
        time.sleep(wait)


#
# what the scripted peers say
#


def number(v, count=0):
    "The number of a question or an answer: that of the EVI and a count."
    return v << 24 | count


def text(value):
    "A number as the shows print it."
    digits = "%012x" % value
    return ".".join(digits[i : i + 4] for i in (0, 4, 8))


def question_ec(value):
    return b"\x8d\x01" + value.to_bytes(6, "big")


def answer_ec(value):
    return b"\x8d\x02" + value.to_bytes(6, "big")


def says(vni, *communities, rd=None, etag=0, targets=None):
    "The A-D per EVI route of NODE for the EVI of vni."
    rd = rd or "%s:%d" % (NODE, vni)
    ecs = [wire.rt_ec(ASN, target) for target in targets or (vni,)]
    return {
        "rd": rd,
        "nlri": wire.type1_nlri(rd, wire.esi_bytes(ESI), etag, vni).hex(),
        "ecom": b"".join(ecs + [wire.encap_ec()] + list(communities)).hex(),
        "nexthop": NODE,
    }


def announce(tgen, name, *routes):
    "The peer has these routes and no other, on the same session."
    path = tgen.peers[name].routes
    with open(path + ".new", "w", encoding="utf-8") as out:
        json.dump(list(routes), out)
    os.rename(path + ".new", path)
    tgen.peers[name].proc.send_signal(signal.SIGUSR1)


def way_to_node(leaf, there):
    leaf.cmd_raises(
        "ip route %s %s/32 dev %s-eth0"
        % ("replace" if there else "del", NODE, leaf.name)
    )


#
# what the leaves say
#


def es_evi(leaf, vni):
    "The segment in the EVI, {} without it."
    shown = leaf.vtysh_cmd(
        "show bgp l2vpn evpn es-evi vni %d json detail" % vni, isjson=True
    )
    for entry in shown or []:
        if entry.get("esi") == ESI:
            return entry
    return {}


def handover(leaf, vni):
    return es_evi(leaf, vni).get("handover")


def segment(leaf):
    return leaf.vtysh_cmd("show bgp l2vpn evpn es %s json" % ESI, isjson=True)


def member(leaf, vni, address):
    "What the node says by all its paths, None: it is not there."
    for entry in (handover(leaf, vni) or {}).get("members", []):
        if entry["nextHop"] == address:
            return entry
    return None


def paths(leaf, vni, address):
    "{(reflector, RD): what the path says} of a node."
    names = {LO[name]: name for name in REFLECTORS}
    found = member(leaf, vni, address) or {"paths": []}
    return {
        (names[path["peer"].split("(")[0]], path["rd"]): path for path in found["paths"]
    }


def differs(got, want):
    "None if got has all of want, a dict in it is compared the same way."
    if got is None:
        return "nothing there, want %s" % want
    wrong = {k: got.get(k) for k, v in want.items() if got.get(k) != v}
    return "%s, want %s" % (wrong, want) if wrong else None


def sessions(tgen):
    "A check: every session of the reflectors is up."

    def check():
        for name in REFLECTORS:
            out = tgen.gears[name].vtysh_cmd(
                "show bgp l2vpn evpn summary json", isjson=True
            )
            for peer, entry in out.get("peers", {}).items():
                if entry.get("state") != "Established":
                    return "%s has no session with %s" % (name, peer)
            if len(out.get("peers", {})) != len(LEAVES) + 1:
                return "%s knows %d peers" % (name, len(out.get("peers", {})))
        return None

    return check


def merge(leaf, **settings):
    "Settings of the segment, the others stay."
    entry = {"name": ES_PORT}
    entry.update(settings)
    edits_ok(leaf, [("merge", SEGMENT, {"frr-services:ethernet-segment": [entry]})])


def domain_path(vni):
    "The EVPN settings of a bridge domain."
    return "/frr-services:services/vpls[name='bd%d']/domain[name='dc']/evpn" % vni
