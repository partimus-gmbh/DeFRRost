#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Two nodes with one originator address on one Ethernet segment, an error of the
configuration of one of them.

leaf is a VTEP with the VNI 100 and a bond, which is the port of a segment.
peer is ExaBGP and sends the Ethernet Segment route of another node, under an RD
of its own, whose originator is the address of the leaf (RFC 7432 7.4).

- The route is there before the leaf has the segment: the leaf announces its own
  ES and Ethernet A-D routes all the same, and bgpd runs on.
- The log has one warning for it, which names the segment and the address.
- The other route goes: the leaf's own stays.
"""

import json
import os
import signal
import sys

import pytest
from lib import evpn_wire as wire
from lib import exabgp6_peer, topotest
from lib.evpn_segment import segment_ok
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

LEAF = "10.0.0.1"
PEER = "10.0.0.9"
ESI = "03:44:38:39:ff:ff:01:00:00:01"
SYSTEM_MAC = "44:38:39:ff:ff:01"
WARNING = "with the originator address"


def build_topo(tgen):
    "The leaf and the peer on one link."
    tgen.add_router("leaf")
    tgen.add_host("peer", PEER + "/24", "via " + LEAF)
    tgen.add_link(tgen.gears["leaf"], tgen.gears["peer"], "leaf-eth0", "peer-eth0")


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
    for command in (
        "ip link add RED type vrf table 10",
        "ip link set RED up",
        "ip link add br100 type bridge",
        "ip link set br100 master RED",
        "ip link add vxlan100 type vxlan id 100 dstport 4789 local %s nolearning"
        % LEAF,
        "ip link set vxlan100 master br100 addrgenmode none",
        "bridge link set dev vxlan100 learning off",
        "ip link set br100 up",
        "ip link set vxlan100 up",
        "ip link add bond1 type bond mode active-backup miimon 100",
        "ip link set bond1 master br100",
        "ip link add port1 type dummy",
        "ip link set port1 master bond1",
    ):
        leaf.cmd_raises(command)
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


def announce(tgen, *routes):
    "The peer has these routes and no other, on the same session."
    path = tgen.exabgp.routes
    with open(path + ".new", "w", encoding="utf-8") as out:
        json.dump(routes, out)
    os.rename(path + ".new", path)
    tgen.exabgp.proc.send_signal(signal.SIGUSR1)


def es_route_with_our_address():
    ecs = (
        wire.encap_ec(),
        wire.es_import_ec(SYSTEM_MAC),
        wire.df_election_ec(2, preference=100),
    )
    return {
        "rd": PEER + ":7",
        "nlri": wire.type4_nlri(PEER + ":7", wire.esi_bytes(ESI), LEAF).hex(),
        "ecom": b"".join(ecs).hex(),
        "nexthop": PEER,
    }


def session(leaf):
    "None when the peer has its session with the leaf, and so takes routes."
    out = leaf.vtysh_cmd("show bgp l2vpn evpn summary json", isjson=True)
    peer = out.get("peers", {}).get(PEER, {})
    return None if peer.get("state") == "Established" else json.dumps(peer)


def paths(leaf, route_type):
    "Whether each path of the segment of route_type in the global table is the leaf's own."
    table = leaf.vtysh_cmd(
        "show bgp l2vpn evpn route type %s json" % route_type, isjson=True
    )
    return sorted(
        path["peerId"] == "(unspec)"
        for routes in table.values()
        if isinstance(routes, dict)
        for entry in routes.values()
        if isinstance(entry, dict)
        for group in entry.get("paths", [])
        for path in (group if isinstance(group, list) else [group])
    )


def has(leaf, es, ead):
    "The ES routes and the A-D routes there are, each by whether it is the leaf's own."

    def check():
        got = (paths(leaf, "es"), paths(leaf, "ead"))
        return None if got == (es, ead) else got

    return check


def warnings(leaf):
    return [
        line for line in leaf.net.getLog("log", "bgpd").splitlines() if WARNING in line
    ]


def test_our_address_from_a_peer(tgen):
    "The other route is first, then the segment comes to the leaf."
    leaf = tgen.gears["leaf"]
    expect(lambda: session(leaf), "the session with the peer", 60)
    announce(tgen, es_route_with_our_address())
    expect(has(leaf, [False], []), "the route of the peer")

    leaf.cmd_raises("ip link set port1 up; ip link set bond1 up")
    segment_ok(leaf, "bond1", ESI)
    expect(
        has(leaf, [False, True], [True, True]), "the leaf's own routes beside it", 60
    )
    lines = warnings(leaf)
    assert len(lines) == 1 and ESI in lines[0] and LEAF in lines[0], lines


def test_the_other_route_goes(tgen):
    leaf = tgen.gears["leaf"]
    announce(tgen)
    expect(has(leaf, [True], [True, True]), "the leaf's own routes alone")


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
