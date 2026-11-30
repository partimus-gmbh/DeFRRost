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
  7.7, 15.2), never the Default Gateway community, the ARP/ND community
  (RFC 9047 2) with only the router flag on IPv6 MAC/IP routes when
  advertise-router-flag is enable, and none otherwise.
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
from lib import evpn_wire as wire
from lib import exabgp6_peer
from lib.topogen import get_topogen
from lib.topolog import logger

from irb_edge_common import (
    LEAF_LO,
    LEAVES,
    ROOT,
    VLL,
    VMAC4,
    VMAC6,
    add_macvlan,
    addr,
    any_mac,
    base_dataplane,
    bd,
    check_vteps,
    config,
    edit_ok,
    eui64_ll,
    expect,
    local_fdb,
    mode1_devices,
    mode2_devices,
    services,
    start,
    unique_ip,
    unique_ip6,
    unique_mac,
    vip,
    vip6,
    vni_rd,
    vpls,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

EXA_IP = "10.20.1.9"
# the leaves' addresses on the segment, where ExaBGP connects to
LEAF_ADDR = {"leaf1": "10.20.1.1", "leaf2": "10.20.1.2"}
ASN = 65000
VNIS = (100, 200)
# the link-local of the mode 1 set, on vlan200 of both leaves
LL200 = "fe80::200:1"

peer = {}


def dataplane(leaf):
    base_dataplane(leaf)
    mode2_devices(leaf, 100)
    addr(leaf, "vlan100", unique_ip6(leaf.name, 100) + "/64")
    add_macvlan(leaf, "gw100v6", "vlan100", VMAC6)
    addr(leaf, "gw100v6", VLL + "/64")
    addr(leaf, "gw100v6", vip6(100) + "/128")
    local_fdb(leaf, VMAC6, 100)
    mode1_devices(leaf, 200)
    # the shared link-local is configured: an EUI-64 one of the shared
    # MAC would fail DAD against the other leaf
    leaf.cmd_raises("ip link set vlan200 addrgenmode none")
    addr(leaf, "vlan200", LL200 + "/64")
    addr(leaf, "vlan200", vip6(200) + "/64")


def irb100(leaf, router_flag=None, unique=None, anycast=None):
    node = {
        "dataplane": {"linux": {"unique-on-interface": "svi"}},
        "unique": {
            "ipv4": {"address": [unique_ip(leaf, 100) + "/24"]},
            "ipv6": {"address": [unique_ip6(leaf, 100) + "/64"]},
        },
        "anycast": [
            {
                "name": "gw",
                "ipv4": [vip(100)],
                "ipv6": {"link-local": VLL, "address": [vip6(100)]},
            }
        ],
    }
    if router_flag:
        node["advertise-router-flag"] = router_flag
    if unique:
        node["unique"]["advertise"] = {"routes": unique}
    if anycast:
        node["anycast"][0]["advertise"] = {"routes": anycast}
    return node


def irb200(router_flag=None, anycast=None):
    node = {
        "unsolicited-neighbor-learning": "enable",
        "anycast": [
            {
                "name": "gw",
                "mac": any_mac(200),
                "ipv4": [vip(200)],
                "ipv6": {"link-local": LL200, "address": [vip6(200)]},
            }
        ],
    }
    if router_flag:
        node["advertise-router-flag"] = router_flag
    if anycast:
        node["anycast"][0]["advertise"] = {"routes": anycast}
    return node


def apply(router_flag=None, unique=None, anycast=None):
    """The whole frr-services configuration of both leaves, in one commit
    each: a leaf left out is unset after it."""
    tgen = get_topogen()
    for leaf in LEAVES:
        edit_ok(
            tgen.gears[leaf],
            "replace",
            ROOT,
            services(
                vpls(100, irb100(leaf, router_flag, unique, anycast)),
                vpls(200, irb200(router_flag, anycast)),
            ),
        )


def setup_module(mod):
    if not exabgp6_peer.installed():
        pytest.skip("ExaBGP 6 is not installed in /opt/exabgp6")
    tgen = start(mod, dataplane)
    spine = tgen.gears["spine"]
    spine.cmd_raises("ip addr add %s/24 dev spine-eth0" % EXA_IP)
    peer["exabgp"] = exabgp6_peer.Peer(
        spine, tgen.logdir, "exabgp6", EXA_IP, [LEAF_ADDR[l] for l in LEAVES]
    )


def teardown_module(_mod):
    if "exabgp" in peer:
        peer["exabgp"].stop()
    get_topogen().stop_topology()


def _tgen():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


#
# what a leaf must send
#


def rd_of(leaf, vni):
    "The leaf's RD for vni, from bgpd: the value is bgpd's choice."
    return vni_rd(get_topogen().gears[leaf], vni)


def ecs(vni, *more):
    "The extended communities every route of vni carries, plus more."
    return [wire.rt_ec(ASN, vni), wire.encap_ec(wire.TUNNEL_VXLAN)] + list(more)


def macip_routes(leaf, router_flag=None, unique=None, anycast=None):
    """[(vni, mac, ip or None)] of the IRB routes leaf must send."""
    umac = unique_mac(leaf, 100)
    routes = []
    if unique in (None, "mac-ip"):
        routes += [
            (100, umac, unique_ip(leaf, 100)),
            (100, umac, unique_ip6(leaf, 100)),
            (100, umac, eui64_ll(umac)),
        ]
    elif unique == "mac":
        routes += [(100, umac, None)]
    if anycast in (None, "mac-ip"):
        routes += [
            (100, VMAC4, vip(100)),
            (100, VMAC6, vip6(100)),
            (100, VMAC6, VLL),
            (200, any_mac(200), vip(200)),
            (200, any_mac(200), vip6(200)),
            (200, any_mac(200), LL200),
        ]
    elif anycast == "mac":
        routes += [(100, VMAC4, None), (100, VMAC6, None), (200, any_mac(200), None)]
    return routes


def expected(leaf, router_flag=None, unique=None, anycast=None):
    """{route key: (NLRI octets, sorted extended communities, PMSI tunnel
    fields or None)} of everything leaf must send."""
    want = {}
    rds = {vni: rd_of(leaf, vni) for vni in VNIS}
    for vni, mac, ip in macip_routes(leaf, router_flag, unique, anycast):
        more = [wire.mm_ec(0, static=True)]
        if router_flag == "enable" and ip and ":" in ip:
            more.append(wire.arp_nd_ec(wire.ND_ROUTER))
        nlri = wire.type2_nlri(rds[vni], mac, ip, label1=vni)
        key = (wire.MACIP, rds[vni], 0, mac, ip)
        want[key] = (nlri, sorted(ecs(vni, *more)), None)
    for vni in VNIS:
        vtep = LEAF_LO[leaf]
        key = (wire.IMET, rds[vni], 0, vtep)
        pmsi = {
            "flags": 0,
            "tunnel_type": wire.PMSI_INGRESS_REPLICATION,
            "label": vni,
            "tunnel_id": vtep,
        }
        want[key] = (wire.type3_nlri(rds[vni], vtep), sorted(ecs(vni)), pmsi)
    return want


#
# checks
#


def check_rd(leaf):
    """RFC 7432 7.9: the RD of each MAC-VRF is type 1, the router ID and a
    number unique on the leaf."""
    nums = set()
    for vni in VNIS:
        rd = rd_of(leaf, vni)
        rtype, text = wire.rd_decode(wire.rd_bytes(rd))
        admin, num = text.split(":")
        if rtype != 1 or admin != LEAF_LO[leaf]:
            return "%s vni %d: RD %s is not type 1 with the router ID" % (leaf, vni, rd)
        nums.add(num)
    if len(nums) != len(VNIS):
        return "%s: RD numbers not unique per VNI: %s" % (leaf, nums)
    return None


def check_attrs(leaf, key, r, want_ecs, want_pmsi):
    "The path attributes of one route against the RFC layout."
    attrs = r["attrs"]
    codes = {wire.ORIGIN, wire.AS_PATH, wire.LOCAL_PREF, wire.MP_REACH}
    codes.add(wire.EXT_COMMUNITIES)
    if want_pmsi:
        codes.add(wire.PMSI_TUNNEL)
    if set(attrs) != codes:
        return "%s %s: attributes %s, expected %s" % (
            leaf,
            key,
            sorted(attrs),
            sorted(codes),
        )
    # flags: well-known transitive, optional non-transitive MP_REACH,
    # optional transitive communities and PMSI tunnel (RFC 4271 4.3,
    # RFC 4760 3, RFC 4360 2, RFC 6514 5)
    kinds = {
        wire.ORIGIN: wire.TRANSITIVE,
        wire.AS_PATH: wire.TRANSITIVE,
        wire.LOCAL_PREF: wire.TRANSITIVE,
        wire.MP_REACH: wire.OPTIONAL,
        wire.EXT_COMMUNITIES: wire.OPTIONAL | wire.TRANSITIVE,
        wire.PMSI_TUNNEL: wire.OPTIONAL | wire.TRANSITIVE,
    }
    for code, (flags, _) in attrs.items():
        if flags & 0xE0 != kinds[code]:
            return "%s %s: attribute %d flags 0x%02x" % (leaf, key, code, flags)
    if attrs[wire.ORIGIN][1] != b"\x00":
        return "%s %s: ORIGIN %s, expected IGP" % (leaf, key, attrs[wire.ORIGIN][1])
    if attrs[wire.AS_PATH][1] != b"":
        return "%s %s: AS_PATH %s of an iBGP route" % (
            leaf,
            key,
            attrs[wire.AS_PATH][1].hex(),
        )
    if len(attrs[wire.LOCAL_PREF][1]) != 4:
        return "%s %s: LOCAL_PREF of %d octets" % (
            leaf,
            key,
            len(attrs[wire.LOCAL_PREF][1]),
        )
    mp = r["mp_reach"]
    if (mp["afi"], mp["safi"], mp["nexthop_len"], mp["reserved"]) != (25, 70, 4, 0):
        return "%s %s: MP_REACH_NLRI %s" % (leaf, key, mp)
    if r["nexthop"] != LEAF_LO[leaf]:
        return "%s %s: next hop %s, expected the VTEP %s" % (
            leaf,
            key,
            r["nexthop"],
            LEAF_LO[leaf],
        )
    got = sorted(wire.ext_communities(attrs[wire.EXT_COMMUNITIES][1]))
    if got != want_ecs:
        return "%s %s: extended communities %s, expected %s" % (
            leaf,
            key,
            [e.hex() for e in got],
            [e.hex() for e in want_ecs],
        )
    if want_pmsi:
        pmsi = wire.pmsi_tunnel(attrs[wire.PMSI_TUNNEL][1])
        if pmsi != want_pmsi:
            return "%s %s: PMSI tunnel %s, expected %s" % (leaf, key, pmsi, want_pmsi)
    return None


def check_exabgp(leaf, key, r):
    """ExaBGP decoded the route the same: the same NLRI octets, RD, MAC, IP
    and Ethernet Tag under the same next hop, the same communities."""
    m = r["exabgp"]
    raw = r["raw"].hex().upper()
    found = [
        (nh, e)
        for nh, e in exabgp6_peer.exabgp_routes(m)
        if e.get("raw", "").upper() == raw
    ]
    if len(found) != 1:
        return "%s %s: ExaBGP has %d routes with the octets %s" % (
            leaf,
            key,
            len(found),
            raw,
        )
    nh, e = found[0]
    if not e.get("parsed") or e.get("code") != r["type"] or nh != r["nexthop"]:
        return "%s %s: ExaBGP decoded %s via %s" % (leaf, key, e, nh)
    if e.get("rd") != r["rd"] or e.get("ethernet-tag") != r.get("etag", 0):
        return "%s %s: ExaBGP decoded %s" % (leaf, key, e)
    if r["type"] == wire.MACIP:
        if e.get("mac", "").lower() != r["mac"] or e.get("ip") != r["ip"]:
            return "%s %s: ExaBGP decoded %s" % (leaf, key, e)
    mine = {
        int.from_bytes(ec, "big")
        for ec in wire.ext_communities(r["attrs"][wire.EXT_COMMUNITIES][1])
    }
    theirs = {c["value"] for c in exabgp6_peer.exabgp_communities(m)}
    if mine != theirs:
        return "%s %s: ExaBGP decoded the communities %s" % (leaf, key, theirs)
    return None


def check_wire(leaf, want):
    """run_and_expect-compatible: what leaf advertises to ExaBGP is exactly
    want, every route as want has it, and bgpd counts as many sent."""
    exa = peer["exabgp"]
    addr_ = LEAF_ADDR[leaf]
    notes = exa.notifications(addr_)
    if notes:
        return "%s: NOTIFICATION %s" % (leaf, notes)
    rib = exa.rib(addr_)
    if set(rib) != set(want):
        return "%s sends %s, expected %s (missing %s, extra %s)" % (
            leaf,
            len(rib),
            len(want),
            sorted(set(want) - set(rib), key=str),
            sorted(set(rib) - set(want), key=str),
        )
    for key, (nlri, want_ecs, want_pmsi) in want.items():
        r = rib[key]
        if r["raw"] != nlri:
            return "%s %s: NLRI %s, expected %s" % (
                leaf,
                key,
                r["raw"].hex(),
                nlri.hex(),
            )
        err = check_attrs(leaf, key, r, want_ecs, want_pmsi) or check_exabgp(
            leaf, key, r
        )
        if err:
            return err
    out = (
        get_topogen()
        .gears[leaf]
        .vtysh_cmd("show bgp l2vpn evpn summary json", isjson=True)
    )
    sent = out.get("peers", {}).get(EXA_IP, {}).get("pfxSnt")
    if sent != len(rib):
        return "%s: bgpd sent %s routes, ExaBGP holds %d" % (leaf, sent, len(rib))
    return None


def check_state(router_flag=None, unique=None, anycast=None):
    "Both leaves send exactly what the configuration asks for."
    for leaf in LEAVES:
        want = expected(leaf, router_flag, unique, anycast)
        expect(check_wire, leaf, want, count=60)
        logger.info(
            "%s sends, as expected: %s",
            leaf,
            ", ".join(str(k[3:]) for k in sorted(want, key=str)),
        )


def check_session(leaf):
    down = peer["exabgp"].running()
    if down:
        return down
    out = (
        get_topogen()
        .gears[leaf]
        .vtysh_cmd("show bgp l2vpn evpn summary json", isjson=True)
    )
    state = out.get("peers", {}).get(EXA_IP, {}).get("state")
    return None if state == "Established" else "%s: ExaBGP is %s" % (leaf, state)


#
# tests
#


def test_evpn_convergence():
    """Both leaves see each other as remote VTEP, take the configuration
    and have ExaBGP as an established neighbor."""
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)
    apply()
    for leaf in LEAVES:
        config(
            tgen.gears[leaf],
            "\n".join(
                [
                    "configure terminal",
                    "router bgp %d" % ASN,
                    " neighbor %s remote-as %d" % (EXA_IP, ASN),
                    " neighbor %s passive" % EXA_IP,
                    " neighbor %s timers 3 10" % EXA_IP,
                    " address-family l2vpn evpn",
                    "  neighbor %s activate" % EXA_IP,
                ]
            ),
        )
    peer["exabgp"].start()
    for leaf in LEAVES:
        expect(check_session, leaf, count=60)
        r = check_rd(leaf)
        assert r is None, r
    # the kernel link-local auto advertises for the unique set
    for leaf in LEAVES:
        lls = tgen.gears[leaf].cmd_raises("ip -6 addr show dev vlan100 scope link")
        assert eui64_ll(unique_mac(leaf, 100)) in lls, lls


def test_router_flag_unset():
    """advertise-router-flag unset: every IRB route as RFC 7432 and RFC
    8365 say, static, no ARP/ND community, and the IMET routes."""
    _tgen()
    apply()
    check_state()


def test_router_flag_enable():
    """advertise-router-flag enable: the IPv6 MAC/IP routes carry the
    ARP/ND community with only the router flag (RFC 9047 2), the IPv4
    ones none."""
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
    MAC, static, the MAC/IP routes withdrawn. The router flag never goes
    on a route without an IP (RFC 9047 3.2), the anycast routes keep it."""
    _tgen()
    apply("enable", unique="mac")
    check_state("enable", unique="mac")
    apply(unique="mac")
    check_state(unique="mac")


def test_anycast_mac_only():
    """advertise routes mac on the anycast sets: one MAC-only route per
    MAC in use (IPv4 and IPv6 MAC of the mode 2 set, the shared MAC of
    the mode 1 set), the unique routes keep the router flag."""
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
