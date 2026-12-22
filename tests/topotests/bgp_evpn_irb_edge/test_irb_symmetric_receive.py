#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What a leaf does with the L3 attributes of the MAC/IP routes it receives
(rt2-irb-model receive): accept-symmetric imports them into the IP-VRF, a
host route over the L3VNI per remote host. strip-symmetric uses them as if
they carried no L3 attributes (RFC 9135 5.2 of a PE with asymmetric IRB
only): no host route, the tenant's hosts are reached through the bridge
domain. The receiving node decides for itself, the peer goes on as before.

The layout is that of irb_wire_common.py with the L3VNI 4000 of
irb_symmetric_common.py on both leaves, dual stack, h1 behind leaf1 in
VLAN 100, h2 behind leaf2 in VLAN 200. Both leaves have both subnets. The
captures on the underlay show in which VNI the packets travel.

ExaBGP 6 (10.20.1.9 in the spine's namespace) is an iBGP neighbor of both
leaves and a route reflector client of leaf1: it receives leaf2's routes
from leaf2 and once more from leaf1, which reflects them. A stripping leaf1
must reflect what it received: the NLRI octet by octet and every attribute,
with nothing but the ORIGINATOR_ID and the CLUSTER_LIST added.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import evpn_wire as wire
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.route_watch import RouteWatch
from lib.topogen import get_topogen

from irb_edge_common import (
    HOSTS,
    LEAF_LO,
    LEAVES,
    MODULE,
    ROOT,
    T10,
    check_vteps,
    edits_ok,
    expect,
    host_mac,
    host_ports,
    ip_vrf,
    neighbor_set,
    ping,
    vip,
    vip6,
    vrf_edits,
)
import irb_wire_common
from irb_symmetric_common import (
    L3VNI,
    VxlanCapture,
    check_host_route,
    check_l3vni,
    check_local_host,
    check_vnis,
    host_of,
    l3vni_dataplane,
)
from irb_wire_common import (
    EXA_IP,
    LEAF_ADDR,
    peer,
    setup_wire,
    start_exabgp,
    teardown_wire,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

HOST_IP6 = {"h1": "2001:db8:100::10", "h2": "2001:db8:200::20"}
IP1, IP2 = HOSTS["h1"]["ip"], HOSTS["h2"]["ip"]

L3VPN = T10 + "/frr-services:l3vpn"
# the levels of rt2-irb-model, the least specific first
LEVELS = {
    "node": ROOT + "/evpn",
    "domain": ROOT + "/domain[name='dc']/evpn",
    "tenant": L3VPN + "/evpn",
    "tenant in the domain": L3VPN + "/domain[name='dc']/evpn",
}
LAST = "tenant in the domain"

# the path attributes a route reflector adds (RFC 4456)
ORIGINATOR_ID, CLUSTER_LIST = 9, 10
EXT_COMMUNITIES = 16


def dataplane(leaf):
    irb_wire_common.dataplane(leaf)
    l3vni_dataplane(leaf)
    host_ports(leaf)


def setup_module(mod):
    setup_wire(mod, dataplane)


def teardown_module(_mod):
    teardown_wire()


def _tgen():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


#
# the setting
#


def rt2(leaf, level, **values):
    """Set the leaves send and receive of rt2-irb-model at level in one
    commit, a value None removes that leaf."""
    edits = [
        ("remove", "%s/rt2-irb-model/%s" % (LEVELS[level], k), None)
        for k, v in values.items()
        if v is None
    ]
    keep = {k: v for k, v in values.items() if v is not None}
    if keep:
        evpn = {"rt2-irb-model": keep}
        if level == "node":
            edits.append(("merge", ROOT, {MODULE: {"evpn": evpn}}))
        elif level == "domain":
            domain = {"name": "dc", "evpn": evpn}
            edits.append(("merge", ROOT, {MODULE: {"domain": [domain]}}))
        else:
            block = {"evpn": evpn}
            if level == LAST:
                block = {"domain": [{"name": "dc", "evpn": evpn}]}
            entry = {"name": "T10", "frr-services:l3vpn": block}
            edits.extend(vrf_edits("merge", {"frr-vrf:vrf": [entry]}))
    edits_ok(leaf, edits)


def check_receive(leaf, value):
    "What bgpd shows of t10's receive setting."
    out = leaf.vtysh_cmd("show bgp l2vpn evpn vni %d json" % L3VNI, isjson=True)
    if out.get("rt2Receive") != value:
        return "%s: rt2Receive %s, expected %s" % (
            leaf.name,
            out.get("rt2Receive"),
            value,
        )
    return None


#
# the routes to a remote host
#


def host_routes(leaf, host):
    """{address: next hop devices} of the host routes to host in t10: bgpd's
    paths, zebra's routes and the kernel's, None where there is none."""
    found = {}
    for ip, afi, show in (
        (HOSTS[host]["ip"], "ipv4", "ip"),
        (HOST_IP6[host], "ipv6", "ipv6"),
    ):
        prefix = "%s/%d" % (ip, 32 if afi == "ipv4" else 128)
        bgp = leaf.vtysh_cmd(
            "show bgp vrf t10 %s unicast %s json" % (afi, prefix), isjson=True
        )
        rib = leaf.vtysh_cmd(
            "show %s route vrf t10 %s json" % (show, prefix), isjson=True
        )
        family = "-4" if afi == "ipv4" else "-6"
        fib = json.loads(
            leaf.cmd_raises("ip -j %s route show vrf t10 %s" % (family, prefix)) or "[]"
        )
        found[prefix] = (
            len(bgp.get("paths", [])),
            len(rib.get(prefix, [])),
            len(fib),
        )
    return found


def check_remote_entry(leaf, host):
    """leaf has host as remote entry of its bridge domain at the host's leaf,
    both addresses, and its route in the EVPN table with the L3VNI."""
    h = HOSTS[host]
    vtep = LEAF_LO[h["leaf"]]
    out = leaf.vtysh_cmd("show evpn arp-cache vni %d json" % h["vni"], isjson=True)
    for ip in (h["ip"], HOST_IP6[host]):
        n = out.get(ip)
        if not n or n.get("type") != "remote" or n.get("remoteVtep") != vtep:
            return "%s vni %d %s: %s" % (leaf.name, h["vni"], ip, n)
    return None


def check_stripped(leaf, host):
    """leaf has no host route to host in t10, in bgpd, zebra and the
    kernel, and has the host in the bridge domain."""
    routes = host_routes(leaf, host)
    if any(any(n) for n in routes.values()):
        return "%s: host routes to %s in t10 (bgpd, zebra, kernel): %s" % (
            leaf.name,
            host,
            routes,
        )
    return check_remote_entry(leaf, host)


def check_accepted(leaf, host):
    "leaf has the host routes to host in t10 and the host in the bridge domain."
    routes = host_routes(leaf, host)
    if not all(all(n) for n in routes.values()):
        return "%s: host routes to %s in t10 (bgpd, zebra, kernel): %s" % (
            leaf.name,
            host,
            routes,
        )
    return check_host_route(leaf, get_topogen().gears[host]) or check_remote_entry(
        leaf, host
    )


def traffic(there, back):
    """h1 pings h2 and h2 pings h1, in IPv4 and in IPv6: what leaf1 sends to
    h2 crosses the fabric in the VNI there, what leaf2 sends to h1 in the VNI
    back."""
    tgen = get_topogen()
    h1, h2 = tgen.gears["h1"], tgen.gears["h2"]
    # (address of h1, address of h2, echo request, echo reply)
    families = ((IP1, IP2, 8, 0), (HOST_IP6["h1"], HOST_IP6["h2"], 128, 129))
    for ip1, ip2, _, _ in families:
        expect(ping, h1, ip2)
        expect(ping, h2, ip1)
    caps = {leaf: VxlanCapture(tgen.gears[leaf]) for leaf in LEAVES}
    for _ in range(3):
        for ip1, ip2, _, _ in families:
            assert ping(h1, ip2) is None, "h1 lost a ping to %s" % ip2
            assert ping(h2, ip1) is None, "h2 lost a ping to %s" % ip1
    seen = {leaf: cap.stop() for leaf, cap in caps.items()}
    # what leaf2 receives from leaf1 and leaf1 from leaf2
    for ip1, ip2, request, reply in families:
        for icmp_type in (request, reply):
            check_vnis(seen["leaf2"], ip1, ip2, icmp_type, there)
            check_vnis(seen["leaf1"], ip2, ip1, icmp_type, back)


#
# tests
#


def test_evpn_convergence():
    """Both leaves see each other as remote VTEP on both L2VNIs, t10 is an
    EVPN VRF with L3VNI 4000 on both, ExaBGP has a session to each, and
    each leaf has the other's host with its host routes."""
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)
    for leaf in LEAVES:
        ip_vrf(tgen.gears[leaf], L3VNI)
    irb_wire_common.apply()
    start_exabgp()
    for leaf in LEAVES:
        expect(check_l3vni, tgen.gears[leaf], count=60)
    for host in ("h1", "h2"):
        h = tgen.gears[host]
        dev = "%s-eth0" % host
        h.cmd_raises("ip -6 addr add %s/64 dev %s nodad" % (HOST_IP6[host], dev))
        gateway = vip6(HOSTS[host]["vni"])
        h.cmd_raises("ip -6 route add default via %s dev %s" % (gateway, dev))
    for leaf in LEAVES:
        host = tgen.gears[host_of(leaf)]
        host.run("ip neigh flush dev %s-eth0" % host.name)
        expect(ping, host, vip(HOSTS[host.name]["vni"]))
        expect(ping, host, vip6(HOSTS[host.name]["vni"]))
        expect(check_local_host, tgen.gears[leaf], host)
    expect(check_accepted, tgen.gears["leaf1"], "h2")
    expect(check_accepted, tgen.gears["leaf2"], "h1")


def test_unset_accepts():
    """Nothing written: both leaves show accept-symmetric, the packets
    between the hosts travel in the L3VNI both ways."""
    tgen = _tgen()
    for leaf in LEAVES:
        assert check_receive(tgen.gears[leaf], "accept-symmetric") is None
    traffic(L3VNI, L3VNI)


@pytest.mark.parametrize("level", list(LEVELS))
def test_levels(level):
    """strip-symmetric at one level of leaf1, live: the host routes to h2
    go, the host stays in its bridge domain. accept-symmetric of the
    tenant in the domain decides over the level above it, and unset gives
    the decision back to it. With the level unset the host routes are
    back. leaf2's host routes to h1 stay all the time."""
    tgen = _tgen()
    leaf1, leaf2 = tgen.gears["leaf1"], tgen.gears["leaf2"]
    rt2(leaf1, level, receive="strip-symmetric")
    expect(check_stripped, leaf1, "h2")
    assert check_receive(leaf1, "strip-symmetric") is None
    assert check_receive(leaf2, "accept-symmetric") is None
    assert check_accepted(leaf2, "h1") is None

    if level != LAST:
        rt2(leaf1, LAST, receive="accept-symmetric")
        expect(check_accepted, leaf1, "h2")
        assert check_receive(leaf1, "accept-symmetric") is None
        rt2(leaf1, LAST, receive=None)
        expect(check_stripped, leaf1, "h2")

    rt2(leaf1, level, receive=None)
    expect(check_accepted, leaf1, "h2")
    assert check_receive(leaf1, "accept-symmetric") is None
    assert check_accepted(leaf2, "h1") is None


def test_traffic():
    """While leaf1 strips, what it sends to h2 travels in h2's VNI 200, and
    what leaf2 sends to h1 in the L3VNI, whichever host asked. Written
    accept-symmetric, both ways are the L3VNI's again."""
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]
    rt2(leaf1, LAST, receive="strip-symmetric")
    expect(check_stripped, leaf1, "h2")
    traffic(200, L3VNI)
    rt2(leaf1, LAST, receive="accept-symmetric")
    expect(check_accepted, leaf1, "h2")
    traffic(L3VNI, L3VNI)
    rt2(leaf1, LAST, receive=None)


@pytest.mark.parametrize("send", ("prefer-symmetric", "asymmetric-only"))
@pytest.mark.parametrize("receive", ("accept-symmetric", "strip-symmetric"))
def test_send_and_receive(send, receive):
    """Each pair of send and receive on leaf1: leaf2's host routes to h1
    follow what leaf1 sends, leaf1's to h2 what it does with leaf2's
    routes, and the packets of each direction travel accordingly."""
    tgen = _tgen()
    leaf1, leaf2 = tgen.gears["leaf1"], tgen.gears["leaf2"]
    rt2(leaf1, LAST, send=send, receive=receive)
    symmetric = {
        "leaf1": receive == "accept-symmetric",
        "leaf2": send == "prefer-symmetric",
    }
    for leaf, host in ((leaf1, "h2"), (leaf2, "h1")):
        check = check_accepted if symmetric[leaf.name] else check_stripped
        expect(check, leaf, host)
    traffic(
        L3VNI if symmetric["leaf1"] else 200,
        L3VNI if symmetric["leaf2"] else 100,
    )


def reflected(leaf2_mac):
    """run_and_expect-compatible: every MAC/IP route of leaf2_mac that ExaBGP
    has from leaf2 it has from leaf1 too, with the same NLRI octets and
    the same attributes apart from ORIGINATOR_ID and CLUSTER_LIST, the
    extended communities in any order."""
    exa = peer["exabgp"]
    direct, mirror = (
        {
            r["raw"]: r
            for r in exa.rib(LEAF_ADDR[leaf]).values()
            if r["type"] == wire.MACIP and r["mac"] == leaf2_mac
        }
        for leaf in ("leaf2", "leaf1")
    )
    # both families of h2 with the L3VNI
    if len([r for r in direct.values() if r["label2"] == L3VNI]) < 2:
        return "leaf2 sends %s" % sorted(direct)
    if set(direct) != set(mirror):
        return "leaf1 reflects %s, leaf2 sends %s" % (sorted(mirror), sorted(direct))
    for raw, r in direct.items():
        sent, got = dict(r["attrs"]), dict(mirror[raw]["attrs"])
        added = [got.pop(code, None) for code in (ORIGINATOR_ID, CLUSTER_LIST)]
        if not all(added):
            return "leaf1 did not reflect %s: %s" % (raw.hex(), mirror[raw]["attrs"])
        # the NLRI of one UPDATE may be grouped in another way
        for attrs in (sent, got):
            attrs.pop(wire.MP_REACH, None)
            # bgpd keeps the communities it receives in sorted order
            flags, value = attrs[EXT_COMMUNITIES]
            attrs[EXT_COMMUNITIES] = (
                flags,
                sorted(value[i : i + 8] for i in range(0, len(value), 8)),
            )
        if got != sent or mirror[raw]["nexthop"] != r["nexthop"]:
            return "%s: leaf1 reflects %s, leaf2 sends %s" % (
                raw.hex(),
                mirror[raw],
                r,
            )
    return None


def test_reflected_routes_are_not_stripped():
    """leaf1 strips for itself and reflects h2's routes to its client as
    leaf2 sent them: label 2, the Router's MAC and every route target. A
    client that accepts keeps its choice."""
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]
    mac = host_mac(tgen.gears["h2"])
    rt2(leaf1, LAST, send=None, receive=None)
    neighbor_set(
        leaf1, EXA_IP, "address-family/l2vpn-evpn/route-reflector-client", True
    )
    expect(reflected, mac, count=60)
    since = peer["exabgp"].mark(LEAF_ADDR["leaf1"])
    rt2(leaf1, LAST, receive="strip-symmetric")
    expect(check_stripped, leaf1, "h2")
    assert reflected(mac) is None
    # the setting is not of the received route: nothing is sent again
    peer["exabgp"].check_no_announcement(LEAF_ADDR["leaf1"], since, wire.MACIP)


@pytest.mark.parametrize("daemon", ("bgpd", "zebra"))
def test_restart(daemon):
    """leaf1 strips and restarts a daemon: from before it until the routes
    are back, the kernel of leaf1 never gets a host route to h2, and the
    hosts reach each other as before, leaf1 in h2's VNI."""
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]
    rt2(leaf1, LAST, receive="strip-symmetric")
    expect(check_stripped, leaf1, "h2")
    watch = RouteWatch(leaf1)
    kill_router_daemons(tgen, "leaf1", [daemon], save_config=False)
    start_router_daemons(tgen, "leaf1", [daemon])
    expect(check_l3vni, leaf1, count=60)
    expect(check_receive, leaf1, "strip-symmetric")
    expect(check_stripped, leaf1, "h2", count=60)
    traffic(200, L3VNI)
    seen = watch.changes(IP2, HOST_IP6["h2"])
    assert seen == [], "host routes to h2 on leaf1 during the restart: %s" % seen
    # the watch does see one
    rt2(leaf1, LAST, receive=None)
    expect(check_accepted, leaf1, "h2")
    for address in (IP2, HOST_IP6["h2"]):
        assert watch.changes(address), "the watch missed the route to %s" % address
    watch.stop()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
