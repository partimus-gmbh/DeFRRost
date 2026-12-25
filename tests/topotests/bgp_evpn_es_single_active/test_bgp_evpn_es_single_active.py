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
import sys

import pytest
from lib import evpn_wire as wire
from lib.common_config import kill_router_daemons, start_router_daemons

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
import single_active as lab
from single_active import (
    ASN,
    ESI,
    H1,
    H2,
    H3,
    L3VNI,
    LAYERS,
    V,
    W,
    X,
    announce,
    announce_from_nothing,
    bridged,
    ead_evi,
    expect,
    forwarded,
    hop,
    member,
    report,
    rmac,
    route,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    yield from lab.start(request)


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


def way(leaf, host):
    "The number of the group that the kernel's row of the host points to."
    for row in json.loads(leaf.run("bridge -j fdb show dev vxlan%d" % host[2])):
        if row.get("mac") == host[0] and "nhid" in row:
            return row["nhid"]
    raise AssertionError("no row of %s points to a group" % host[0])


def test_somebody_deletes_the_group_of_a_host(tgen):
    """Another program deletes the group for the hosts of V. It comes back, and
    with it the hosts' row. The hosts of W are not concerned."""
    leaf = announce_from_nothing(
        tgen, member(V, True), member(W, True), report(V, H1), report(W, H2)
    )
    for host, node in ((H1, V), (H2, W)):
        expect(forwarded(leaf, host, [node], l3=False), "before")
    leaf.cmd_raises("ip nexthop del id %d" % way(leaf, H1))
    assert forwarded(leaf, H2, [W], l3=False)() is None
    expect(forwarded(leaf, H1, [V], l3=False), "the group is there again", 15)


def test_somebody_deletes_the_next_hop_of_the_backup(tgen):
    """Another program deletes the next hop to W, that no host's frames go to. The
    reporter leaves the segment, and W is the one that forwards: they go there."""
    leaf = announce_from_nothing(tgen, member(V, True), member(W, True), report(V, H1))
    expect(forwarded(leaf, H1, [V], l3=False), "the reporter")

    def next_hops_to_w():
        things = json.loads(leaf.run("ip -j nexthop show"))
        return [n["id"] for n in things if hop(n) == W and "fdb" in n]

    expect(lambda: None if next_hops_to_w() else "none", "the next hop to W")
    for number in next_hops_to_w():
        leaf.cmd_raises("ip nexthop del id %d" % number)
    announce(tgen, ead_evi(V), member(W, True), report(V, H1))
    expect(forwarded(leaf, H1, [W], l3=False), "the backup forwards", 15)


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
            (f["to"], f["answer"], f.get("vtep"), f["macCount"])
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

    expect(shows([(V, "to", V, 1)], V), "the reporter")
    rows = json.loads(leaf.run("bridge -j fdb show dev vxlan%d" % H1[2]))
    group = [r["nhid"] for r in rows if r.get("mac") == H1[0] and "nhid" in r]

    announce(tgen, nodes[1], report(V, H1))
    expect(shows([(V, "only-other", W, 1)], W), "the reporter has left the segment")
    rows = json.loads(leaf.run("bridge -j fdb show dev vxlan%d" % H1[2]))
    assert group == [r["nhid"] for r in rows if r.get("mac") == H1[0] and "nhid" in r]

    announce(tgen, *nodes, member(X, True), report(V, H1))
    expect(shows([(V, "to", V, 1)], V), "it is back, and there is a third node")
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
