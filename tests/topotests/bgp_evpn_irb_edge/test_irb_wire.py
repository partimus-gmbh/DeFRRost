#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The IRB routes as the leaves put them on the wire, octet by octet against
the RFCs.

An FRR-to-FRR test cannot see an encoding that FRR gets wrong the same way
on both ends. Here ExaBGP 6 (lib/exabgp6_peer.py) is a BGP neighbor of
each leaf and records every UPDATE message as received, the tests decode
the octets with lib/evpn_wire.py, written from the RFC text, and check
that ExaBGP decoded the same routes.

ExaBGP sits in the spine's namespace at 10.20.1.9, an iBGP neighbor of
both leaves, so it gets exactly the routes each leaf originates. The
bridges have no host ports: the routes are the IRB routes and one
Inclusive Multicast Ethernet Tag route per VNI.

Standard layout, dual stack:
- bd100 in mode 2: vlan100 carries the leaf's unique MAC, IPv4, IPv6 and
  the kernel's EUI-64 link-local (link-local auto), anycast set gw has
  IPv4 on macvlan gw100 (00:00:5e:00:01:01) and IPv6 with link-local
  fe80::1 on macvlan gw100v6 (00:00:5e:00:02:01).
- bd200 in mode 1: vlan200 carries the shared MAC and the anycast set's
  IPv4, IPv6 and link-local fe80::200:1 on both leaves.

What a route must be, per RFC:
- NLRI (RFC 7432 7.2): RD type 1 with the router ID (7.9), ESI zero,
  Ethernet Tag 0 (RFC 8365 5.1.3, VLAN-based service), MAC length 48, IP
  length 0, 32 or 128, Label1 the VNI in all 24 bits (RFC 8365 5.1.3), no
  Label2 (t10 is no EVPN VRF here, RFC 9135 4.2).
- MP_REACH_NLRI (RFC 4760 3): AFI 25, SAFI 70, the VTEP address as
  4-octet next hop (RFC 8365 5.1.3), reserved octet 0.
- ORIGIN IGP, empty AS_PATH, LOCAL_PREF, nothing else but the extended
  communities (and the PMSI tunnel on RT-3).
- Extended communities, exactly: the bridge domain's RT, the BGP
  Encapsulation community for VXLAN (RFC 9012 4.1, RFC 8365 5.1.3), one
  MAC Mobility community with the static flag and sequence 0 (RFC 7432
  7.7, 15.2), never the Default Gateway community, and on every MAC/IP
  route one ARP/ND community (RFC 9047 2 and 3.1, arp-nd-community send
  unset is always): I set, on IPv6 O set and R as advertise-router-flag
  says, on IPv4 R and O 0. None on a MAC-only route.
- RT-3 (RFC 7432 7.3, RFC 8365 5.1.3): originator the VTEP, Ethernet Tag
  0, PMSI tunnel ingress replication (type 6) with the VNI as label and
  the VTEP as tunnel identifier (RFC 6514 5).
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.topogen import get_topogen

from irb_edge_common import (
    VPLS,
    bd,
    check_vteps,
    edit_ok,
    eui64_ll,
    expect,
    set_leaf,
    unique_mac,
)
from irb_wire_common import (
    ASN,
    LEAVES,
    apply,
    check_rd,
    check_rd_is,
    check_state,
    dataplane,
    rd_of,
    setup_wire,
    start_exabgp,
    teardown_wire,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.mgmtd,
    pytest.mark.skip(
        reason="not converted to the model yet: the EVPN files of leaf1, leaf2 and spine, and the run-time text of the modules"
    ),
]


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
# tests
#


def test_evpn_convergence():
    """Both leaves see each other as remote VTEP, take the configuration
    and have ExaBGP as an established neighbor."""
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)
    apply()
    start_exabgp()
    for leaf in LEAVES:
        r = check_rd(leaf)
        assert r is None, r
    # the kernel link-local auto advertises for the unique set
    for leaf in LEAVES:
        lls = tgen.gears[leaf].cmd_raises("ip -6 addr show dev vlan100 scope link")
        assert eui64_ll(unique_mac(leaf, 100)) in lls, lls


def test_router_flag_unset():
    """advertise-router-flag unset: every IRB route as RFC 7432 and RFC
    8365 say, static, the ARP/ND community without R, and the IMET
    routes."""
    _tgen()
    apply()
    check_state()


def test_router_flag_enable():
    """advertise-router-flag enable: the ARP/ND community of the IPv6
    MAC/IP routes has R set (RFC 9047 2), that of the IPv4 ones not."""
    _tgen()
    apply("enable")
    check_state("enable")


def test_router_flag_disable():
    "advertise-router-flag disable: the same routes as unset."
    _tgen()
    apply("disable")
    check_state("disable")


def test_unique_mac_only():
    """advertise routes mac on the unique set: one MAC-only route for its
    MAC, static, the MAC/IP routes withdrawn. The ARP/ND community never
    goes on a route without an IP (RFC 9047 3.1), the anycast routes keep
    it."""
    _tgen()
    apply("enable", unique="mac")
    check_state("enable", unique="mac")
    apply(unique="mac")
    check_state(unique="mac")


def test_anycast_mac_only():
    """advertise routes mac on the anycast sets: one MAC-only route per
    MAC in use (IPv4 and IPv6 MAC of the mode 2 set, the shared MAC of
    the mode 1 set), the unique routes keep their ARP/ND community."""
    _tgen()
    apply("enable", anycast="mac")
    check_state("enable", anycast="mac")
    apply(anycast="mac")
    check_state(anycast="mac")


def test_advertise_none_and_mac_ip():
    """advertise routes none withdraws every route of the set and leaves the
    other set's routes as they are, mac-ip set explicitly is the same as
    unset."""
    _tgen()
    apply("enable", unique="none", anycast="mac-ip")
    check_state("enable", unique="none", anycast="mac-ip")
    apply("enable", unique="mac-ip", anycast="none")
    check_state("enable", unique="mac-ip", anycast="none")


def test_back_to_mac_ip():
    """From MAC-only on every set back to the default: the MAC-only routes
    are withdrawn and every MAC/IP route comes back as before."""
    _tgen()
    apply(unique="mac", anycast="mac")
    check_state(unique="mac", anycast="mac")
    apply()
    check_state()


def test_rd_change():
    """A configured RD on VNI 100 of leaf1 makes bgpd re-originate the
    routes of the VNI from its VNI table (not from zebra) under the new
    RD: every one with the same octets and communities as before, static
    with sequence 0, and the routes under the old RD withdrawn. The RD is
    of type 0, so the NLRI carries the other RD encoding of RFC 4364 4.2.
    Taking the RD away goes back to the auto RD the same way. VNI 200 and
    leaf2 send what they sent before throughout."""
    _tgen()
    apply("enable")
    check_state("enable")
    auto = rd_of("leaf1", 100)
    manual = "%d:999" % ASN
    leaf1 = get_topogen().gears["leaf1"]
    rd_xpath = VPLS.format(bd(100)) + "/domain[name='dc']/evpn/rd"
    as2 = {"as2": {"administrator": ASN, "assigned-number": 999}}
    for rd in (manual, auto, manual, auto):
        if rd == manual:
            set_leaf(leaf1, 100, "domain[name=dc]/evpn/rd", as2)
        else:
            edit_ok(leaf1, "remove", rd_xpath)
        expect(check_rd_is, "leaf1", 100, rd)
        check_state("enable")
