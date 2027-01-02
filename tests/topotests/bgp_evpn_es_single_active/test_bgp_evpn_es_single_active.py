#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A leaf that has no port on an Ethernet segment whose nodes say single-active:
one of them alone forwards (RFC 7432 14.1.1, 8.2.1), the leaf hears it in the
ESI label community of their A-D per ES routes.

leaf is a VTEP with the VRF RED (L3VNI 4001) and in it the bridges br100 and
br200 (VNI 100 and 200). peer is ExaBGP, it speaks for the nodes V, W and X of
the segment, each a next hop and a router MAC of its own. The reporter of a
host is the node whose MAC/IP route the leaf has selected.

- While a node says single-active, frames for a host of the segment go to its
  reporter alone, bridged (the MAC in the kernel's FDB) and routed (the host
  route in RED), or to the one other node when the reporter has withdrawn.
- While all say all-active they go to all nodes.

Each test announces its routes from nothing (announce_from_nothing()) and sets
the settings of the domain it needs.
"""

import json
import os
import signal
import sys

import pytest
from lib import evpn_wire as wire
from lib import exabgp6_peer, topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.mgmt_edit import edit_ok
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

LEAF = "10.0.0.1"
PEER = "10.0.0.9"
V, W, X = "10.0.0.2", "10.0.0.3", "10.0.0.4"
ESI = wire.esi_bytes("03:44:38:39:ff:ff:01:00:00:01")
MAX_ET = 4294967295
ASN = 65000
L3VNI = 4001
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


def add_bridge(leaf, vni, *addresses):
    "br<vni> in RED with vxlan<vni>, the leaf's addresses on the bridge."
    run(
        leaf,
        "ip link add br%d type bridge" % vni,
        "ip link set br%d master RED" % vni,
        "ip link add vxlan%d type vxlan id %d dstport 4789 local %s nolearning"
        % (vni, vni, LEAF),
        "ip link set vxlan%d master br%d addrgenmode none" % (vni, vni),
        "bridge link set dev vxlan%d learning off" % vni,
        "ip link set br%d up" % vni,
        "ip link set vxlan%d up" % vni,
    )
    for address in addresses:
        run(leaf, "ip addr add %s dev br%d nodad" % (address, vni))


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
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


def ead_es(node, single_active, vnis=(100, 200)):
    "The A-D per ES route of node with the redundancy mode it says."
    nlri = wire.type1_nlri(node + ":5", ESI, MAX_ET, 0)
    return route(node, nlri, vnis, wire.esi_label_ec(single_active=single_active))


def ead_evi(node, vnis=(100, 200)):
    return [
        route(node, wire.type1_nlri("%s:%d" % (node, vni), ESI, 0, vni), (vni,))
        for vni in vnis
    ]


def member(node, single_active):
    "All A-D routes of node."
    return [ead_es(node, single_active)] + ead_evi(node)


def report(node, *hosts):
    "The MAC/IP routes of node for hosts, IPv4 and IPv6."
    return [
        route(
            node,
            wire.type2_nlri("%s:%d" % (node, vni), mac, ip, vni, L3VNI, esi=ESI),
            (vni, L3VNI),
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
    out = json.loads(leaf.run("ip -j nexthop show id %d" % number) or "[]")
    got = []
    for entry in out:
        if "group" in entry:
            for each in entry["group"]:
                got += nexthops(leaf, each["id"])
        elif hop(entry):
            got.append(hop(entry))
    return sorted(got)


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


#
# the cases
#


def test_all_active(tgen):
    "Both nodes say all-active: a host of either goes to both."
    leaf = announce_from_nothing(
        tgen, member(V, False), member(W, False), report(V, H1), report(W, H2, H3)
    )
    for host in (H1, H2, H3):
        expect(forwarded(leaf, host, [V, W]), "all-active")


@LAYERS
@pytest.mark.parametrize("first", ("members", "hosts"))
def test_reporter_alone(tgen, first, l2, l3):
    "Each host goes to its reporter, two of one VNI and one of another."
    leaf = tgen.gears["leaf"]
    members = member(V, True) + member(W, True)
    hosts = report(V, H1) + report(W, H2, H3)
    announce_from_nothing(tgen, members if first == "members" else hosts)
    announce(tgen, members, hosts)
    for host, node in ((H1, V), (H2, W), (H3, W)):
        expect(forwarded(leaf, host, [node], l2, l3), "the reporter")


@LAYERS
def test_reporter_leaves_and_returns(tgen, l2, l3):
    "Two nodes: the other one is the backup until the reporter is back."
    leaf = announce_from_nothing(
        tgen, member(V, True), member(W, True), report(V, H1), report(W, H2)
    )
    expect(lambda: None if bridged(leaf, H1) else "no MAC of H1", "both nodes")
    announce(tgen, ead_evi(V), member(W, True), report(V, H1), report(W, H2))
    expect(forwarded(leaf, H1, [W], l2, l3), "the backup")
    announce(tgen, member(V, True), member(W, True), report(V, H1), report(W, H2))
    expect(forwarded(leaf, H1, [V], l2, l3), "the reporter is back")


@LAYERS
def test_reporter_of_three_leaves(tgen, l2, l3):
    """Two others are left and nothing says which one forwards: no MAC and no
    host route, until one of them reports the host. The tenant knows the
    router MACs of both."""
    others = report(W, H2) + report(X, H3)
    leaf = announce_from_nothing(
        tgen, member(V, True), member(W, True), member(X, True), report(V, H1), others
    )
    expect(lambda: None if bridged(leaf, H1) else "no MAC of H1", "three nodes")
    announce(tgen, ead_evi(V), member(W, True), member(X, True), report(V, H1), others)
    expect(forwarded(leaf, H1, None, l2, l3), "the reporter of three left")
    announce(tgen, member(W, True), member(X, True), report(X, H1))
    expect(forwarded(leaf, H1, [X], l2, l3), "the new reporter")


@LAYERS
def test_mode_changes(tgen, l2, l3):
    "All-active, single-active and all-active again, the hosts stay."
    hosts = report(V, H1) + report(W, H2)
    leaf = announce_from_nothing(tgen, member(V, False), member(W, False), hosts)
    expect(forwarded(leaf, H1, [V, W], l2, l3), "all-active")
    announce(tgen, member(V, True), member(W, True), hosts)
    expect(forwarded(leaf, H1, [V], l2, l3), "single-active")
    announce(tgen, member(V, False), member(W, False), hosts)
    expect(forwarded(leaf, H1, [V, W], l2, l3), "all-active again")


@LAYERS
@pytest.mark.parametrize("says", (V, W), ids=("reporter", "other"))
def test_nodes_disagree(tgen, says, l2, l3):
    "One node says single-active, the other all-active: single-active."
    leaf = announce_from_nothing(
        tgen,
        member(V, says == V),
        member(W, says == W),
        report(V, H1),
        report(W, H2),
    )
    expect(forwarded(leaf, H1, [V], l2, l3), "the nodes disagree")


@pytest.mark.parametrize(
    "says", ((), (V,), (W,), (V, W)), ids=("none", "first", "second", "both")
)
def test_mode_shown(tgen, says):
    "bgpd shows the mode of the segment, which node says so, and that they disagree."
    leaf = announce_from_nothing(tgen, *(member(node, node in says) for node in (V, W)))
    want = {
        "mode": "single-active" if says else "all-active",
        "mismatch": len(says) == 1,
        "nodes": {V: V in says, W: W in says},
    }

    def check():
        out = leaf.vtysh_cmd(
            "show bgp l2vpn evpn es %s json" % wire.esi_str(ESI), isjson=True
        )
        have = {
            "mode": out.get("redundancyMode"),
            "mismatch": out.get("redundancyModeMismatch"),
            "nodes": {
                v["vtep_ip"]: v.get("singleActive") for v in out.get("vteps", [])
            },
        }
        return None if have == want else json.dumps(have)

    expect(check, "the shown mode")


def forwarder(leaf, host):
    "What zebra shows of the way to host on the segment, with the group its MAC has in the kernel."
    mac, _, vni = host
    es = leaf.vtysh_cmd("show evpn es %s json" % wire.esi_str(ESI), isjson=True)
    shown = leaf.vtysh_cmd("show evpn mac vni %d mac %s json" % (vni, mac), isjson=True)
    rows = json.loads(leaf.run("bridge -j fdb show dev vxlan%d" % vni) or "[]")
    return {
        "mode": es.get("redundancyMode"),
        "ways": [
            (f["reporter"], f["answer"], f.get("vtep"), f["macCount"])
            for f in es.get("forwarders", [])
        ],
        "to": shown.get(mac, shown).get("forwardingVtep"),
        "its group": [r["nhid"] for r in rows if r.get("mac") == mac and "nhid" in r]
        == [f["nexthopGroup"] for f in es.get("forwarders", []) if "vtep" in f],
    }


def test_forwarder_shown(tgen):
    "zebra shows the node that a host's frames go to, and keeps the group when that changes."
    nodes = (member(V, True), member(W, True))
    leaf = announce_from_nothing(tgen, *nodes, report(V, H1))

    def shows(ways, to):
        want = {"mode": "single-active", "ways": ways, "to": to, "its group": True}

        def check():
            have = forwarder(leaf, H1)
            return None if have == want else json.dumps(have)

        return check

    expect(shows([(V, "reporter", V, 1)], V), "the reporter")
    rows = json.loads(leaf.run("bridge -j fdb show dev vxlan%d" % H1[2]))
    group = [r["nhid"] for r in rows if r.get("mac") == H1[0] and "nhid" in r]

    announce(tgen, nodes[1], report(V, H1))
    expect(shows([(V, "backup", W, 1)], W), "the reporter has left the segment")
    rows = json.loads(leaf.run("bridge -j fdb show dev vxlan%d" % H1[2]))
    assert group == [r["nhid"] for r in rows if r.get("mac") == H1[0] and "nhid" in r]

    announce(tgen, *nodes, member(X, True), report(V, H1))
    expect(shows([(V, "reporter", V, 1)], V), "it is back, and there is a third node")
    announce(tgen, nodes[1], member(X, True), report(V, H1))
    expect(shows([(V, "none", None, 1)], None), "it leaves two others")


@pytest.mark.parametrize("group", ("enable", "disable"))
@pytest.mark.parametrize("ead_evi_receive", ("enable", "disable"))
@LAYERS
def test_settings(tgen, group, ead_evi_receive, l2, l3):
    "Each state of the two settings, unset is what the other tests have."
    leaf = announce_from_nothing(
        tgen,
        member(V, True),
        member(W, True),
        report(V, H1),
        report(W, H2),
        es_host_routes_use_nexthop_group=group,
        ead_evi_receive=ead_evi_receive,
    )
    expect(forwarded(leaf, H1, [V], l2, l3), "the reporter")


@pytest.mark.parametrize("group", (None, "enable", "disable"))
def test_two_nodes_report_a_host(tgen, group):
    "The selected MAC/IP route alone says where routed frames go."
    leaf = announce_from_nothing(
        tgen,
        member(V, True),
        member(W, True),
        report(V, H1),
        report(W, H1),
        es_host_routes_use_nexthop_group=group,
    )

    def check():
        out = leaf.vtysh_cmd(
            "show bgp vrf RED ipv4 unicast %s json" % H1[1][0], isjson=True
        )
        paths = out.get("paths", [])
        best = [p for p in paths if p.get("bestpath", {}).get("overall")]
        if len(paths) < 2 or not best:
            return "bgpd has %d paths" % len(paths)
        node = best[0]["nexthops"][0]["ip"]
        return forwarded(leaf, H1, [node], l2=False)()

    expect(check, "two reports of one host")


@pytest.mark.parametrize("daemon", ("zebra", "bgpd"))
def test_daemon_restarts(tgen, daemon):
    leaf = announce_from_nothing(
        tgen, member(V, True), member(W, True), report(V, H1), report(W, H2)
    )
    expect(lambda: None if bridged(leaf, H1) else "no MAC of H1", "before the restart")
    kill_router_daemons(tgen, "leaf", [daemon], save_config=False)
    start_router_daemons(tgen, "leaf", [daemon])
    expect(forwarded(leaf, H1, [V]), "after the restart of %s" % daemon, 90)


def subnet(node):
    "The IP prefix route of node for the subnet of the VNI 100."
    return [
        route(
            node,
            wire.type5_nlri("%s:%d" % (node, L3VNI), "10.10.100.0/24", L3VNI),
            (L3VNI,),
            wire.router_mac_ec(rmac(node)),
        )
    ]


@pytest.mark.parametrize("sent", ("nothing", "subnet", "host"))
def test_router_mac_of_the_backup(tgen, sent):
    """The host route goes to the backup if the tenant has its router MAC, which
    comes with another host that the backup reports. Without it there is no host
    route, and packets take the connected route of the subnet. The prefix route
    of the subnet brings the MAC to zebra alone, though it loses there against
    the connected one."""
    other = {"nothing": [], "subnet": subnet(W), "host": report(W, H2)}[sent]
    leaf = announce_from_nothing(
        tgen, member(V, True), member(W, True), report(V, H1), other
    )
    expect(lambda: None if bridged(leaf, H1) else "no MAC of H1", "both nodes")
    announce(tgen, ead_evi(V), member(W, True), report(V, H1), other)
    expect(forwarded(leaf, H1, [W], l3=False), "the backup")
    routes = [W] if sent == "host" else None
    expect(forwarded(leaf, H1, routes, l2=False), "the host route")
    if sent == "subnet":

        def received():
            out = leaf.vtysh_cmd(
                "show bgp vrf RED ipv4 unicast 10.10.100.0/24 json", isjson=True
            )
            return None if out.get("paths") else "no prefix route in RED"

        expect(received, "the prefix route")

    def neighbor():
        out = json.loads(leaf.run("ip -j neigh show dev br%d" % L3VNI) or "[]")
        have = {n["dst"].replace("::ffff:", ""): n.get("lladdr") for n in out}
        want = None if sent == "nothing" else rmac(W)
        return None if have.get(W) == want else json.dumps(have)

    expect(neighbor, "the neighbor of the backup")


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
