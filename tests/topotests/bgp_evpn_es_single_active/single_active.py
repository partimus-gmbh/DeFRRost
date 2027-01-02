#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What the test files of this directory share: a leaf that has no port on an
Ethernet segment, and one ExaBGP that speaks for the nodes V, W and X of it,
each a next hop and a router MAC of its own.

leaf is a VTEP with the VRF RED (L3VNI 4001) and in it the bridges br100 and
br200 (VNI 100 and 200), and the VRF BLUE (L3VNI 4002) with br50 (VNI 50).
"""

import json
import os
import signal

import pytest
from lib import evpn_wire as wire
from lib import exabgp6_peer, topotest
from lib.kernel_nexthop import gone, kernel_nexthop
from lib.mgmt_edit import edit_ok
from lib.topogen import Topogen

LEAF = "10.0.0.1"
PEER = "10.0.0.9"
V, W, X = "10.0.0.2", "10.0.0.3", "10.0.0.4"
ESI = wire.esi_bytes("03:44:38:39:ff:ff:01:00:00:01")
MAX_ET = 4294967295
ASN = 65000
L3VNI = 4001
BLUE_L3VNI = 4002
MULTIHOMING = "/frr-services:services/domain[name='dc']/evpn/multihoming"
SETTINGS = ("es-host-routes-use-nexthop-group", "ead-evi-receive")
# the hosts of the segment: MAC, addresses and VNI
H1 = ("00:00:5e:00:53:11", ("10.10.100.11", "2001:db8:100::11"), 100)
H2 = ("00:00:5e:00:53:12", ("10.10.100.12", "2001:db8:100::12"), 100)
H3 = ("00:00:5e:00:53:13", ("10.10.200.13", "2001:db8:200::13"), 200)


def build_topo(tgen):
    "The leaf and the peer on one link."
    tgen.add_router("leaf")
    tgen.add_host("peer", PEER + "/24", "via " + LEAF)
    tgen.add_link(tgen.gears["leaf"], tgen.gears["peer"], "leaf-eth0", "peer-eth0")


def run(node, *commands):
    for command in commands:
        node.cmd_raises(command)


def add_bridge(leaf, vni, *addresses, vrf="RED"):
    "br<vni> in the VRF with vxlan<vni>, the leaf's addresses on the bridge."
    run(
        leaf,
        "ip link add br%d type bridge" % vni,
        "ip link set br%d master %s" % (vni, vrf),
        "ip link add vxlan%d type vxlan id %d dstport 4789 local %s nolearning"
        % (vni, vni, LEAF),
        "ip link set vxlan%d master br%d addrgenmode none" % (vni, vni),
        "bridge link set dev vxlan%d learning off" % vni,
        "ip link set br%d up" % vni,
        "ip link set vxlan%d up" % vni,
    )
    for address in addresses:
        run(leaf, "ip addr add %s dev br%d nodad" % (address, vni))


def start(request):
    "A generator for the fixture tgen of a test file: the topology, stopped after its tests."
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    if not exabgp6_peer.installed():
        pytest.skip("ExaBGP 6 is not installed in /opt/exabgp6")
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    leaf, peer = tgen.gears["leaf"], tgen.gears["peer"]
    run(leaf, "ip link add RED type vrf table 10", "ip link set RED up")
    add_bridge(leaf, L3VNI)
    add_bridge(leaf, 100, "10.10.100.1/24", "2001:db8:100::1/64")
    add_bridge(leaf, 200, "10.10.200.1/24", "2001:db8:200::1/64")
    run(leaf, "ip link add BLUE type vrf table 20", "ip link set BLUE up")
    add_bridge(leaf, BLUE_L3VNI, vrf="BLUE")
    add_bridge(leaf, 50, "10.10.50.1/24", "2001:db8:50::1/64", vrf="BLUE")
    for address in (V, W, X):
        run(peer, "ip addr add %s/24 dev peer-eth0" % address)
    leaf.load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    tgen.exabgp = exabgp6_peer.Peer(peer, tgen.logdir, "exabgp6", PEER, [LEAF])
    tgen.exabgp.start()
    yield tgen
    tgen.exabgp.stop()
    tgen.stop_topology()


def expect(check, what, count=30):
    "check() returns None within count seconds."
    _, result = topotest.run_and_expect(check, None, count=count, wait=1)
    assert result is None, "%s: %s" % (what, result)


#
# what the nodes of the segment say
#


def rmac(node):
    return "02:aa:00:00:00:%02x" % int(node.split(".")[3])


def route(node, nlri, vnis, *communities):
    "One route of node with the route targets of vnis."
    ecs = [wire.rt_ec(ASN, vni) for vni in vnis] + [wire.encap_ec()]
    return {
        "rd": node + ":1",
        "nlri": nlri.hex(),
        "ecom": b"".join(ecs + list(communities)).hex(),
        "nexthop": node,
    }


def ead_es(node, single_active, vnis=(100, 200), number=5):
    """The A-D per ES route of node with the redundancy mode it says. A node can have
    several, each with a number and VNIs of its own."""
    nlri = wire.type1_nlri("%s:%d" % (node, number), ESI, MAX_ET, 0)
    return route(node, nlri, vnis, wire.esi_label_ec(single_active=single_active))


def ead_evi(node, vnis=(100, 200), attributes=()):
    "The A-D per EVI routes of node, attributes are their L2 attributes."
    return [
        route(
            node,
            wire.type1_nlri("%s:%d" % (node, vni), ESI, 0, vni),
            (vni,),
            *attributes
        )
        for vni in vnis
    ]


def member(node, single_active):
    "All A-D routes of node."
    return [ead_es(node, single_active)] + ead_evi(node)


def report(node, *hosts, vnis=()):
    """The MAC/IP routes of node for hosts, IPv4 and IPv6. vnis are the VNIs of their
    route targets beside RED's, if not the host's own alone."""
    return [
        route(
            node,
            wire.type2_nlri("%s:%d" % (node, vni), mac, ip, vni, L3VNI, esi=ESI),
            tuple(vnis or (vni,)) + (L3VNI,),
            wire.router_mac_ec(rmac(node)),
        )
        for mac, ips, vni in hosts
        for ip in ips
    ]


def announce(tgen, *groups):
    "The peer has the routes of groups and no other, on the same session."
    path = tgen.exabgp.routes
    with open(path + ".new", "w", encoding="utf-8") as out:
        json.dump([r for group in groups for r in group], out)
    os.rename(path + ".new", path)
    tgen.exabgp.proc.send_signal(signal.SIGUSR1)


def announce_and_wait(tgen, *groups):
    """announce(), and the leaf has read all of it: a MAC of no segment comes
    in a change of its own behind the others."""
    leaf = tgen.gears["leaf"]
    for behind in (False, True):
        tgen.marks = getattr(tgen, "marks", 0) + 1
        mark = "02:ee:00:00:%02x:%02x" % divmod(tgen.marks, 256)
        nlri = wire.type2_nlri(PEER + ":9", mark, None, 200)
        last = [route(PEER, nlri, (200,))]
        announce(tgen, *groups, last)

        def check(mark=mark):
            rows = json.loads(leaf.run("bridge -j fdb show dev vxlan200") or "[]")
            return None if any(r.get("mac") == mark for r in rows) else "not yet"

        what = "the second mark" if behind else "the first mark"
        topotest.expect_within(check, None, 30, what, wait=0.2)


def settings(leaf, **values):
    "The two settings of the domain, unset where values does not name one."
    for name in SETTINGS:
        value = values.get(name.replace("-", "_"))
        path = "%s/%s" % (MULTIHOMING, name)
        if value is None:
            edit_ok(leaf, "remove", path)
        else:
            edit_ok(leaf, "merge", path, {"frr-services:" + name: value})


def announce_from_nothing(tgen, *groups, **values):
    "The settings of values, no route of the peer, then those of groups."
    leaf = tgen.gears["leaf"]

    def session():
        out = leaf.vtysh_cmd("show bgp l2vpn evpn summary json", isjson=True)
        peer = out.get("peers", {}).get(PEER, {})
        return None if peer.get("state") == "Established" else json.dumps(peer)

    expect(session, "the session with the peer", 60)
    announce(tgen)
    for host in (H1, H2, H3):
        expect(forwarded(leaf, host, None), "nothing of %s" % host[0])
    settings(leaf, **values)
    announce(tgen, *groups)
    return leaf


#
# where the leaf sends a frame
#


def hop(entry):
    "The IPv4 address of a next hop of ip -json, None without one."
    address = entry.get("gateway") or entry.get("via", {}).get("host") or ""
    return address.replace("::ffff:", "") or None


def nexthops(leaf, number):
    "The addresses of the kernel's next hop or next hop group number."
    entry = kernel_nexthop(leaf, number)
    if entry is None:
        return [gone(number)]
    if "group" in entry:
        return sorted(a for m in entry["group"] for a in nexthops(leaf, m["id"]))
    return [hop(entry)] if hop(entry) else []


def bridged(leaf, host):
    "The nodes the kernel sends a frame for the host's MAC to, None: it floods."
    mac, _, vni = host
    out = json.loads(leaf.run("bridge -j fdb show dev vxlan%d" % vni) or "[]")
    for entry in out:
        if entry.get("mac") != mac:
            continue
        if "nhid" in entry:
            return nexthops(leaf, entry["nhid"])
        if "dst" in entry:
            return [entry["dst"]]
    return None


def routed(leaf, address):
    "The nodes the kernel routes a packet in RED for address to, None: no host route."
    six = ":" in address
    out = json.loads(
        leaf.run(
            "ip -j %s route show table 10 exact %s"
            % ("-6" if six else "-4", address + ("/128" if six else "/32"))
        )
        or "[]"
    )
    if not out:
        return None
    hops = [hop(n) for n in out[0].get("nexthops", [out[0]])]
    if hops == [None] and "nhid" in out[0]:
        return nexthops(leaf, out[0]["nhid"])
    return sorted(h for h in hops if h)


def forwarded(leaf, host, nodes, l2=True, l3=True):
    """A check: bridged frames for host (l2) and routed ones (l3) go to nodes,
    None for neither a MAC nor a host route."""
    want = sorted(nodes) if nodes else None

    def check():
        have = {"bridged": bridged(leaf, host)} if l2 else {}
        if l3:
            have.update({ip: routed(leaf, ip) for ip in host[1]})
        if all(value == want for value in have.values()):
            return None
        return "%s: %s, not %s" % (host[0], json.dumps(have), want)

    return check


LAYERS = pytest.mark.parametrize(
    "l2, l3", ((True, False), (False, True)), ids=("bridged", "routed")
)
