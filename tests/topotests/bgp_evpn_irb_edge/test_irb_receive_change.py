#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What a change of rt2-irb-model receive does with the routes of a peer that
are present and that an import would not take as they are now: a prefix route
for the VPN table, and a host the peer moved to an Ethernet segment that is
local to the receiver.

Topology, fixtures and helpers: irb_receive_common.py. The routes are the
octets of a peer (lib/exabgp6_evpn.py), leaf2 receives them. leaf2 has the
IP-VRF t10 with the L3VNI 4000 and the bridge domain of VNI 200.
"""

import ipaddress
import os
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from irb_edge_common import MODULE, ROOT, edit_ok, expect
from irb_receive_common import (
    test_evpn_convergence,
    pytestmark,
    setup_module_l3vni as setup_module,
    teardown_module,
    ESI,
    INJ_IP,
    _tgen,
    check_injected,
    ensure_es,
    inject,
    reload_injector,
    route,
    route5,
)

L2VNI, L3VNI = 200, 4000
PEER_RMAC = "02:aa:00:00:06:ff"


def octets(mac):
    return bytes.fromhex(mac.replace(":", ""))


def route_target(number):
    return b"\x00\x02" + (65000).to_bytes(2, "big") + number.to_bytes(4, "big")


def host_route(number, ip, vni=L2VNI, esi=None):
    """The MAC/IP route of the host ip with the MAC of number, the L3VNI as
    second label, a Router's MAC and the route targets of the bridge domain of
    vni and of the IP-VRF. esi: the host's Ethernet segment, None: none."""
    mac = "02:aa:00:00:06:%02x" % number
    r = route(mac, ip, vni=vni, static=False)
    address = ipaddress.ip_address(ip).packed
    value = b"\x00\x01" + ipaddress.ip_address(INJ_IP).packed
    value += vni.to_bytes(2, "big")
    # the ESI, Ethernet Tag 0
    value += (octets(esi) if esi else bytes(10)) + bytes(4)
    value += b"\x30" + octets(mac) + bytes([8 * len(address)]) + address
    value += vni.to_bytes(3, "big")
    ecom = route_target(vni) + route_target(L3VNI)
    # the encapsulation VXLAN
    ecom += b"\x03\x0c" + bytes(4) + b"\x00\x08"
    value += L3VNI.to_bytes(3, "big")
    ecom += b"\x06\x03" + octets(PEER_RMAC)
    r["nlri"] = (bytes([2, len(value)]) + value).hex()
    r["ecom"] = ecom.hex()
    return r


def vpn_prefix_route(prefix):
    """A prefix route with the L3VNI as label and the route target of the
    IP-VRF, without the encapsulation: a route for the VPN table."""
    r = route5(prefix, PEER_RMAC)
    net = ipaddress.ip_network(prefix)
    address = net.network_address.packed
    value = b"\x00\x01" + ipaddress.ip_address(INJ_IP).packed
    value += L3VNI.to_bytes(2, "big")
    # ESI 0, Ethernet Tag 0, no gateway IP
    value += bytes(10) + bytes(4) + bytes([net.prefixlen]) + address
    value += bytes(len(address)) + L3VNI.to_bytes(3, "big")
    r["nlri"] = (bytes([5, len(value)]) + value).hex()
    r["ecom"] = (route_target(L3VNI) + b"\x06\x03" + octets(PEER_RMAC)).hex()
    return r


def set_receive(leaf, value):
    "rt2-irb-model receive of the node, None: unset."
    if value is None:
        edit_ok(leaf, "remove", ROOT + "/evpn/rt2-irb-model/receive")
    else:
        evpn = {"rt2-irb-model": {"receive": value}}
        edit_ok(leaf, "merge", ROOT, {MODULE: {"evpn": evpn}})


def check_host_route(leaf, ip, present):
    "bgpd has (or has not) a path to the host ip in t10, zebra a route."
    return check_route(leaf, "%s/%d" % (ip, 128 if ":" in ip else 32), present)


def check_route(leaf, prefix, present):
    "bgpd has (or has not) a path to prefix in t10, zebra a route."
    afi, show = ("ipv6", "ipv6") if ":" in prefix else ("ipv4", "ip")
    paths = leaf.vtysh_cmd(
        "show bgp vrf t10 %s unicast %s json" % (afi, prefix), isjson=True
    ).get("paths", [])
    routes = leaf.vtysh_cmd(
        "show %s route vrf t10 %s json" % (show, prefix), isjson=True
    ).get(prefix, [])
    if (bool(paths), bool(routes)) != (present, present):
        return "%s: %s in t10, expected %s: bgpd %s, zebra %s" % (
            leaf.name,
            prefix,
            "there" if present else "not there",
            paths,
            routes,
        )
    return None


def check_segment(leaf, hosts):
    "ES 1 is local in bgpd, linked to t10, and hosts paths received are on it."
    es = leaf.vtysh_cmd("show bgp l2vpn evpn es %s json" % ESI[1], isjson=True)
    have = ("local" in es.get("type", []), es.get("vrfCount"))
    have += (es.get("macipGlobalPathCount"),)
    if have != (True, 1, hosts):
        return "%s: ES 1 is local, VRFs, paths %s, expected %s: %s" % (
            leaf.name,
            have,
            (True, 1, hosts),
            es,
        )
    return None


def test_change_of_receive_beside_a_vpn_prefix_route():
    """Prefix routes without an encapsulation go to the VPN table, t10 takes
    nothing from it. A change of the receive setting, in either direction, is
    about MAC/IP routes and brings none of them into t10, and the peer's
    withdrawal leaves none there."""
    leaf2 = _tgen().gears["leaf2"]
    prefixes = ["10.30.0.0/24", "2001:db8:30::/64"]
    host = "10.0.200.64"
    marker = host_route(7, host)
    inject(_tgen(), [marker] + [vpn_prefix_route(p) for p in prefixes])
    expect(check_host_route, leaf2, host, True)
    for prefix in prefixes:
        assert check_route(leaf2, prefix, False) is None

    for value, imported in (("strip-symmetric", False), (None, True)):
        set_receive(leaf2, value)
        # the host's route moves in the same pass
        expect(check_host_route, leaf2, host, imported)
        for prefix in prefixes:
            result = check_route(leaf2, prefix, False)
            assert result is None, "receive %s: %s" % (value, result)

    reload_injector(_tgen(), [marker])
    expect(check_injected, leaf2, 1)
    for prefix in prefixes:
        expect(check_route, leaf2, prefix, False)


def test_strip_after_a_host_moved_to_a_local_segment():
    """A peer moves its hosts to an Ethernet segment that is local to leaf2
    and linked to t10 already. Under strip-symmetric t10 has no route to
    them, whatever became of the received route since its import."""
    leaf2 = _tgen().gears["leaf2"]
    ensure_es(_tgen())
    hosts = {8: "10.0.100.65", 9: "2001:db8:100::65"}

    def routes(esi):
        return [host_route(n, ip, 100, esi) for n, ip in hosts.items()]

    before = routes(None)
    inject(_tgen(), before)
    expect(check_segment, leaf2, 0)
    for ip in hosts.values():
        expect(check_host_route, leaf2, ip, True)
    # The segment is no part of a route's key (RFC 7432 7.2), but it is for the
    # injector, which would withdraw what is gone from its list.
    reload_injector(_tgen(), before + routes(ESI[1]))
    expect(check_segment, leaf2, len(hosts))

    set_receive(leaf2, "strip-symmetric")
    for ip in hosts.values():
        expect(check_host_route, leaf2, ip, False)

    # the hosts are local ones: an accepting tenant does not import them either
    set_receive(leaf2, None)
    for ip in hosts.values():
        assert check_host_route(leaf2, ip, False) is None
