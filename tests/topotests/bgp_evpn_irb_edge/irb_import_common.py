#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Routes and checks of the test_irb_import_*.py modules: which MAC/IP and IP
prefix routes of a peer the tenant t10 of leaf2 imports.

Topology and injector: irb_receive_common.py. leaf2 has the IP-VRF t10 with
the L3VNI 4000 and the bridge domain of VNI 200. The routes are the octets of
a peer at INJ_IP. Every test offers its own hosts and prefixes, and beside
them the host of a marker route t10 can use: once zebra has the marker, bgpd
has decided about the others too.

The tests of a module do not depend on each other: none is skipped because
another one failed.
"""

import functools
import ipaddress
import itertools
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import policy_model
from lib.topogen import get_topogen
from lib.topotest import expect_within

from irb_edge_common import bgp_merge, edit_ok, expect, neighbor_set
from irb_receive_common import (
    INJ_IP,
    INJ_RD,
    check_injected,
    inject,
    injector,
    reload_injector,
)

L2VNI, L3VNI = 200, 4000
PEER_RMAC = "02:aa:00:00:07:ff"
OTHER_RMAC = "02:aa:00:00:07:fe"
ZERO = "00:00:00:00:00:00"
MULTICAST = "01:00:5e:00:00:01"
BROADCAST = "ff:ff:ff:ff:ff:ff"
# tunnel types of the encapsulation community
RESERVED, GRE, VXLAN, MPLS = 0, 2, 8, 10

ROUTE_MAPS = policy_model.ROUTE_MAP
IMPORT_MAP = "address-family/l2vpn-evpn/import-route-map"

# what new_hosts() and new_prefixes() gave out, for each test file: its topology is new
given = {}


def soon(fn, *args, **kwargs):
    "fn(*args, **kwargs) is None within 10 s."
    expect_within(functools.partial(fn, *args, **kwargs), None, 10)


def leaf2():
    return get_topogen().gears["leaf2"]


def octets(mac):
    return bytes.fromhex(mac.replace(":", ""))


def route_target(number):
    return b"\x00\x02" + (65000).to_bytes(2, "big") + number.to_bytes(4, "big")


def communities(targets, encaps, rmac, site=None):
    """The extended communities of a route: its route targets, one
    encapsulation per tunnel type, the Router's MAC (None: without), the site
    of origin 65000:site (None: without)."""
    ecom = b"".join(route_target(t) for t in targets)
    if site is not None:
        ecom += b"\x00\x03" + (65000).to_bytes(2, "big") + site.to_bytes(4, "big")
    for encap in encaps:
        ecom += b"\x03\x0c" + bytes(4) + encap.to_bytes(2, "big")
    if rmac is not None:
        ecom += b"\x06\x03" + octets(rmac)
    return ecom.hex()


def built(kind, number, value, ecom):
    """One route for the injector from the octets of its NLRI, under its route
    distinguisher of that number."""
    nlri = b"\x00\x01" + ipaddress.ip_address(INJ_IP).packed
    nlri += number.to_bytes(2, "big") + value
    return {
        "rd": INJ_RD % number,
        "nlri": (bytes([kind, len(nlri)]) + nlri).hex(),
        "ecom": ecom,
        "nexthop": INJ_IP,
    }


def mac_of(number):
    return "02:aa:00:00:08:%02x" % number


def host_route(
    number,
    ip,
    label2=L3VNI,
    rmac=PEER_RMAC,
    encaps=(VXLAN,),
    esi=None,
    rd=L2VNI,
    site=None,
):
    """The MAC/IP route of the host ip with the MAC of number. label2: the
    second label, None: it has one label. rd: the number of its route
    distinguisher."""
    address = ipaddress.ip_address(ip).packed
    # the ESI, Ethernet Tag 0
    value = (octets(esi) if esi else bytes(10)) + bytes(4)
    value += b"\x30" + octets(mac_of(number)) + bytes([8 * len(address)]) + address
    value += L2VNI.to_bytes(3, "big")
    if label2 is not None:
        value += label2.to_bytes(3, "big")
    return built(2, rd, value, communities((L2VNI, L3VNI), encaps, rmac, site))


def prefix_route(
    prefix, label=L3VNI, rmac=PEER_RMAC, encaps=(VXLAN,), esi=None, gateway=None
):
    "The IP prefix route of prefix."
    net = ipaddress.ip_network(prefix)
    address = net.network_address.packed
    value = (octets(esi) if esi else bytes(10)) + bytes(4)
    value += bytes([net.prefixlen]) + address
    value += ipaddress.ip_address(gateway).packed if gateway else bytes(len(address))
    value += label.to_bytes(3, "big")
    return built(5, L3VNI, value, communities((L3VNI,), encaps, rmac))


def _new_number(kind, last, where):
    "The next number of kind in the test file that runs, from 1 to last."
    test_file = os.environ["PYTEST_CURRENT_TEST"].split("::")[0]
    number = next(given.setdefault((kind, test_file), itertools.count(1)))
    assert number <= last, "no more %s in %s" % (kind, where)
    return number


def new_hosts():
    "(number, address) of a host in each family, that no other test of the file has."
    number = _new_number("hosts", 154, "10.0.200.0/24")
    return [
        (number, "10.0.200.%d" % (100 + number)),
        (number, "2001:db8:200::7:%x" % number),
    ]


def new_prefixes():
    "A prefix in each family, that no other test of the file has."
    number = _new_number("prefixes", 255, "10.40.0.0/16")
    return ["10.40.%d.0/24" % number, "2001:db8:40:%x::/64" % number]


def offer(routes, marker=True, refused=0):
    """The injector's routes are these and the marker. Returns once leaf2
    has them, but for refused that it treats as withdrawn, and t10 the
    marker's host."""
    routes = list(routes)
    if marker:
        number, ip = new_hosts()[0]
        routes.append(host_route(number, ip))
    if injector.get("proc"):
        reload_injector(get_topogen(), routes)
        expect(check_injected, leaf2(), len(routes) - refused)
    else:
        inject(get_topogen(), routes)
    if marker:
        expect(check_tenant, prefix_of(ip), True)


def prefix_of(ip):
    return "%s/%d" % (ip, 128 if ":" in ip else 32)


def zebra_rmacs():
    "The router MACs zebra has for the injector's tunnel address in the L3VNI."
    rmacs = leaf2().vtysh_cmd("show evpn rmac vni %d json" % L3VNI, isjson=True)
    return [
        m for m, r in rmacs.items() if isinstance(r, dict) and r["vtepIp"] == INJ_IP
    ]


def kernel_nexthop(v6=False):
    "What the kernel has for the injector's tunnel address on the L3VNI's SVI."
    return (
        leaf2()
        .run("ip %s neigh show dev vlan%d" % ("-6" if v6 else "-4", L3VNI))
        .splitlines()
    )


def check_peer_rmac(rmac):
    "The kernel sends to the injector's tunnel address by rmac, in both families."
    for v6 in (False, True):
        have = [e for e in kernel_nexthop(v6) if INJ_IP in e.split()[0]]
        if len(have) != 1 or rmac not in have[0]:
            return (
                "the next hop %s on the SVI, expected %s, IPv%d: %s, zebra has %s"
                % (
                    INJ_IP,
                    rmac,
                    6 if v6 else 4,
                    have,
                    zebra_rmacs(),
                )
            )
    return None


def check_tenant(prefix, present):
    """bgpd has (or has not) a path to prefix in t10, zebra and the kernel a
    route. The answer to a wrong one says what forwards it."""
    v6 = ":" in prefix
    afi, show = ("ipv6", "ipv6") if v6 else ("ipv4", "ip")
    paths = (
        leaf2()
        .vtysh_cmd("show bgp vrf t10 %s unicast %s json" % (afi, prefix), isjson=True)
        .get("paths", [])
    )
    routes = (
        leaf2()
        .vtysh_cmd("show %s route vrf t10 %s json" % (show, prefix), isjson=True)
        .get(prefix, [])
    )
    kernel = leaf2().run(
        "ip %s route show vrf t10 exact %s" % ("-6" if v6 else "-4", prefix)
    )
    have = (bool(paths), bool(routes), bool(kernel.strip()))
    if have == (present, present, present):
        return None
    return (
        "%s %s in t10, there is (bgpd, zebra, kernel) %s: kernel route %s, "
        "zebra's router MACs of %s %s, neighbors on the SVI %s, zebra %s"
        % (
            prefix,
            "missing" if present else "not expected",
            have,
            kernel.split(),
            INJ_IP,
            zebra_rmacs(),
            kernel_nexthop(v6),
            [nh for r in routes for nh in r.get("nexthops", [])],
        )
    )


@pytest.fixture
def import_map():
    """import_map(route_type, (leaf, value), ...) lets the injector's routes of
    route_type ("macip", "prefix") through a route-map that sets each leaf to
    its value, in this order. The other routes pass unchanged."""
    # the neighbor is there, and has no route
    offer([], marker=False)
    name = "set-at-import"

    def bind(route_type, *sets):
        kind = "frr-bgp-route-map:evpn-route-type"
        entries = [
            policy_model.entry(
                10 * number,
                "permit",
                exit_policy="next",
                matches=[policy_model.condition(kind, {kind: route_type})],
                actions=[
                    policy_model.change(
                        "frr-bgp-route-map:set-" + leaf,
                        {"frr-bgp-route-map:" + leaf: value},
                    )
                ],
            )
            for number, (leaf, value) in enumerate(sets, 1)
        ]
        entries.append({"sequence": 1000, "action": "permit"})
        edit_ok(
            leaf2(),
            "merge",
            "/" + ROUTE_MAPS,
            policy_model.route_maps(policy_model.route_map(name, *entries)),
        )
        family = {"l2vpn-evpn": {"import-route-map": name}}
        bgp_merge(
            leaf2(), {"neighbor": [{"address": INJ_IP, "address-family": family}]}
        )

    yield bind
    neighbor_set(leaf2(), INJ_IP, IMPORT_MAP, None)
    edit_ok(leaf2(), "delete", "/%s/route-map[name='%s']" % (ROUTE_MAPS, name))
