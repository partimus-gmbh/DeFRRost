#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The ARP/ND extended community (RFC 9047) on received MAC/IP routes, as a
host sees it: the Neighbor Advertisement leaf2 answers the host's
solicitation with, on behalf of the peer's neighbor.

Layout and injector as in irb_receive_common.py: ExaBGP 6 at 10.20.1.9 in
the spine's namespace, an iBGP neighbor of leaf2 only, sends hand-built
dynamic MAC/IP routes of bridge domain 200 with MACs of no device. h2 is
the host of leaf2 in that bridge domain. The VXLAN port of leaf2 has
neigh_suppress on, so the bridge answers h2's Neighbor Solicitation from
the neighbor entry zebra installed and does not flood it.

test_irb_receive_arp_nd.py checks the router flag of that entry in zebra
and the kernel, test_irb_receive_immutable.py the I flag. Here:
- the flags of the answer (RFC 9047 3.2, R and O flag processing),
- the community on a route for an IPv4 address (R and O ignored),
- the community on a route without an address (all flags ignored).

The O flag of the answer is 1 whatever the route says: the Linux bridge
sets it in every answer of its ND suppression and takes no value from
the neighbor entry. evpn.rst documents it, the fork has no receive
setting for O.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from scapy.all import Ether, ICMPv6ND_NA, ICMPv6NDOptDstLLAddr, IPv6, rdpcap

from lib import topotest
from lib.scapy_capture import start_capture, stop_capture
from lib.topogen import get_topogen

from irb_edge_common import (
    ROOT,
    check_oper_setting,
    check_vteps,
    edit_ok,
    expect,
    set_setting,
    start,
    std_services,
    stop_checked,
    zebra_mac,
    zebra_neigh,
)
from irb_receive_common import (
    EXABGP6,
    INJ_IP,
    check_fdb_remote,
    check_neigh,
    check_remote_mac,
    dataplane,
    inject,
    route,
    stop_injector,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

R = 0x01
O = 0x02
I = 0x08

VNI = 200
SVI = "vlan200"
H2_DEV = "h2-eth0"
H2_IP6 = "2001:db8:200::20"

DEFAULT_ROUTER = "arp-nd-community/default-router-flag"
IMMUTABLE = "arp-nd-community/receive-immutable-flag"

# (name, MAC, IPv6 address, ARP/ND flags octets in wire order, R of the
# answer, None where the default for routes without the community decides).
# No two cases carry the same set of communities: ExaBGP sends routes
# whose attributes read the same, communities sorted, in one UPDATE with
# the order of one of them.
CASES = [
    ("none", "02:aa:00:00:04:01", "2001:db8:200::101", [], None),
    ("router", "02:aa:00:00:04:02", "2001:db8:200::102", [R | O], True),
    ("host", "02:aa:00:00:04:03", "2001:db8:200::103", [O], False),
    ("router-first", "02:aa:00:00:04:04", "2001:db8:200::104", [R | O, O], True),
    ("host-first", "02:aa:00:00:04:05", "2001:db8:200::105", [O, R | O | I], False),
    ("router-no-override", "02:aa:00:00:04:06", "2001:db8:200::106", [R], True),
    ("router-immutable", "02:aa:00:00:04:07", "2001:db8:200::107", [R | O | I], True),
    ("host-immutable", "02:aa:00:00:04:08", "2001:db8:200::108", [O | I], False),
]

# routes for an IPv4 address: with R and O, with R, O and I, without any
V4_CASES = [
    ("v4-router", "02:aa:00:00:04:11", "10.0.200.111", [R | O]),
    ("v4-router-immutable", "02:aa:00:00:04:12", "10.0.200.112", [R | O | I]),
    ("v4-none", "02:aa:00:00:04:13", "10.0.200.113", []),
]

# routes without an address: with every flag, and their twin without any
MAC_FLAGS = "02:aa:00:00:04:21"
MAC_PLAIN = "02:aa:00:00:04:22"


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    if not os.path.exists(EXABGP6):
        pytest.skip("ExaBGP 6 is not installed in /opt/exabgp6")
    tgen = start(mod, dataplane)
    tgen.gears["spine"].cmd_raises("ip addr add %s/24 dev spine-eth0" % INJ_IP)
    tgen.gears["leaf2"].cmd_raises("bridge link set dev vxlan0 neigh_suppress on")
    h2 = tgen.gears["h2"]
    h2.cmd_raises("sysctl -w net.ipv6.conf.%s.disable_ipv6=0" % H2_DEV)
    h2.cmd_raises("ip -6 addr add %s/64 dev %s nodad" % (H2_IP6, H2_DEV))


def teardown_module(_mod):
    stop_injector()
    stop_checked(get_topogen())


def _tgen():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


def nd_route(mac, ip, nds):
    r = route(mac, ip, vni=VNI, static=False)
    r["arp_nd"] = nds
    return r


def all_routes():
    routes = [nd_route(mac, ip, nds) for _, mac, ip, nds, _ in CASES]
    routes += [nd_route(mac, ip, nds) for _, mac, ip, nds in V4_CASES]
    routes += [nd_route(MAC_FLAGS, None, [R | O | I]), nd_route(MAC_PLAIN, None, [])]
    return routes


#
# the answer to a host's solicitation
#

captures = {"count": 0}


def answers(tgen, ip):
    """h2 forgets ip and pings it, so its kernel solicits ip: the Neighbor
    Advertisements for ip that h2 received, as dicts."""
    h2 = tgen.gears["h2"]
    captures["count"] += 1
    path = os.path.join(tgen.logdir, "na-%d.pcap" % captures["count"])
    proc = start_capture(h2, H2_DEV, path, "icmp6")
    h2.run("ip -6 neigh del %s dev %s" % (ip, H2_DEV))
    h2.run("ping -6 -c 1 -W 1 %s" % ip)
    stop_capture(h2, proc, path)
    out = []
    for pkt in rdpcap(path):
        if ICMPv6ND_NA not in pkt or pkt[ICMPv6ND_NA].tgt != ip:
            continue
        na = pkt[ICMPv6ND_NA]
        opt = pkt[ICMPv6NDOptDstLLAddr] if ICMPv6NDOptDstLLAddr in pkt else None
        out.append(
            {
                "smac": pkt[Ether].src,
                "src": pkt[IPv6].src,
                "dst": pkt[IPv6].dst,
                "R": na.R,
                "S": na.S,
                "O": na.O,
                "lladdr": opt.lladdr if opt else None,
            }
        )
    return out


def check_answer(tgen, ip, mac, router):
    """h2's solicitation of ip gets one answer: from ip and mac to h2,
    solicited, the target link-layer address mac, R as router and O 1."""
    got = answers(tgen, ip)
    want = {
        "smac": mac,
        "src": ip,
        "dst": H2_IP6,
        "R": int(router),
        "S": 1,
        "O": 1,
        "lladdr": mac,
    }
    if got != [want]:
        return "h2 solicited %s: answers %s, expected %s" % (ip, got, [want])
    return None


def check_router_flags(leaf, ip, router, community, family):
    """zebra's neighbor ip has routerFlag router and arpNdCommunity
    community, and the kernel's entry on the SVI the router flag exactly
    when router."""
    n = zebra_neigh(leaf, VNI, ip)
    if (
        not n
        or n.get("routerFlag") is not router
        or n.get("arpNdCommunity") is not community
    ):
        return "%s %s: %s, expected routerFlag %s arpNdCommunity %s" % (
            leaf.name,
            ip,
            n,
            router,
            community,
        )
    out = leaf.cmd_raises("ip -j -%d neigh show dev %s" % (family, SVI))
    have = [e for e in json.loads(out or "[]") if e.get("dst") == ip]
    if not have or ("router" in have[0]) != router:
        return "%s %s: kernel neighbor %s, expected router %s" % (
            leaf.name,
            ip,
            have,
            router,
        )
    return None


def set_global(leaf, path, oper, origin_leaf, value, default):
    """evpn/<path> at the node (None removes it), and wait until bd200
    runs on it."""
    set_setting(leaf, path, value, "global")
    expect(
        check_oper_setting,
        leaf,
        VNI,
        "arp-nd-community",
        oper,
        value or default,
        origin_leaf,
        "global" if value else "default",
        count=15,
    )


def set_default_router(leaf, value):
    set_global(
        leaf,
        DEFAULT_ROUTER,
        "oper-default-router-flag",
        "default-router-flag-origin",
        value,
        "host",
    )


def set_immutable(leaf, value):
    set_global(
        leaf,
        IMMUTABLE,
        "oper-receive-immutable-flag",
        "receive-immutable-flag-origin",
        value,
        "honor",
    )


#
# tests
#


def test_evpn_convergence():
    "Both leaves see each other as remote VTEP and take the standard sets."
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)
    for name in ("leaf1", "leaf2"):
        edit_ok(tgen.gears[name], "merge", ROOT, std_services(name))


def test_routes_received():
    """Every route installs on leaf2: a remote neighbor per address, a
    remote MAC per route without one. Precondition of the tests below."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    inject(tgen, all_routes())
    for case in CASES + V4_CASES:
        expect(check_neigh, leaf2, VNI, case[2], "remote", case[1])
    for mac in (MAC_FLAGS, MAC_PLAIN):
        expect(check_remote_mac, leaf2, VNI, mac, True)


@pytest.mark.parametrize("default", ["host", "router", None])
def test_answer_flags(default):
    """RFC 9047 3.2: "If the EVPN MAC/IP Advertisement route contains an
    IPv6 address and the EVPN ARP/ND Extended Community, the PE MUST add
    the R and O flag values to the ND entry in the ND or proxy-ND table
    and propagate the value of the R and O flags from the ARP/ND Extended
    Community to the Neighbor Advertisements when replying to a
    solicitation for the IPv6 address." and "If no EVPN ARP/ND Extended
    Community is received along with the route, the PE will add the
    default R and O flags to the entry. The default R flag SHOULD be an
    administrative choice. The default O flag SHOULD be 1." and "If more
    than one ARP/ND Extended Community is received, the PE MUST consider
    only the first one on the list for processing purposes".

    h2 solicits each address. The answer has the R of the route's first
    community, with or without I next to it, and for the route without a
    community the R of default-router-flag (host, router, and unset,
    which is host). O is 1 in every answer, also for the route that came
    with O 0 (see the module text)."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    set_default_router(leaf2, default)
    for _, mac, ip, _, router in CASES:
        if router is None:
            router = default == "router"
        expect(check_answer, tgen, ip, mac, router, count=10)


@pytest.mark.parametrize("immutable", ["ignore", "honor", None])
def test_answer_flags_with_immutable_setting(immutable):
    """receive-immutable-flag (ignore, honor, and unset, which is honor)
    does not change the answers: the R of a route with I is the R of its
    community in each state."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    set_immutable(leaf2, immutable)
    for name, mac, ip, _, router in CASES:
        if "immutable" in name:
            expect(check_answer, tgen, ip, mac, router, count=10)


@pytest.mark.parametrize("default", ["router", "host", None])
def test_ipv4_route_flags_ignored(default):
    """RFC 9047 3.2: "A PE MUST ignore the received R and O flags for an
    EVPN MAC/IP Advertisement route that contains an IPv4->MAC pair."

    A route for an IPv4 address with R and O, one with R, O and I and one
    without the community: none is a router in zebra or in the kernel,
    under each value of default-router-flag (router, host, unset)."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    set_default_router(leaf2, default)
    for _, _, ip, nds in V4_CASES:
        expect(check_router_flags, leaf2, ip, False, bool(nds), 4)
    # the control: the setting is in use, the IPv6 route without the
    # community follows it
    ip = CASES[0][2]
    expect(check_router_flags, leaf2, ip, default == "router", False, 6)


def mac_state(leaf, mac):
    "zebra's entry of mac without its name, its age and that of its rows' answers."
    m = dict(zebra_mac(leaf, VNI, mac) or {})
    for key in ("mac", "uptime"):
        m.pop(key, None)
    for row in ("vxlanRow", "bridgeRow"):
        if row in m:
            m[row] = dict(m[row])
            m[row].pop("answeredSecondsAgo", None)
    return m


@pytest.mark.parametrize("immutable", ["ignore", "honor", None])
def test_route_without_address_flags_ignored(immutable):
    """RFC 9047 3.2: "The R, O, and I flags MUST be ignored if they are
    advertised along with an EVPN MAC/IP Advertisement route that does
    not contain an IP (IPv4 or IPv6) address."

    A MAC-only route with R, O and I and its twin without the community:
    zebra holds the same state for both, a remote MAC without neighbor,
    and the kernel a dynamic remote FDB entry for both, under each value
    of receive-immutable-flag (ignore, honor, unset)."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    set_immutable(leaf2, immutable)
    for mac in (MAC_FLAGS, MAC_PLAIN):
        expect(check_remote_mac, leaf2, VNI, mac, True)
        expect(check_fdb_remote, leaf2, mac, VNI, False)
    flags, plain = mac_state(leaf2, MAC_FLAGS), mac_state(leaf2, MAC_PLAIN)
    assert flags == plain, "with the community %s, without %s" % (flags, plain)
    assert flags.get("neighbors") == "none", flags
