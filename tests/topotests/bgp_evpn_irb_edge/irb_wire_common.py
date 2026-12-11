# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
ExaBGP 6 as the receiver of what the leaves of bgp_evpn_irb_edge send, and
the checks of every route it records against the RFC layout. Used by the
test_irb_wire*.py modules, the layout and the per-route rules are in the
docstring of test_irb_wire.py.
"""

import struct

import pytest

from lib import evpn_wire as wire
from lib import exabgp6_peer
from lib.topogen import get_topogen
from lib.topolog import logger

from irb_edge_common import (
    bgp_merge,
    classic_bgpd,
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
    config,
    edit_ok,
    keep_bgp,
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
            keep_bgp(
                tgen.gears[leaf],
                services(
                    vpls(100, irb100(leaf, router_flag, unique, anycast)),
                    vpls(200, irb200(router_flag, anycast)),
                ),
            ),
        )


def setup_wire(mod, dataplane_fn, start_fn=start):
    """Start the topology with start_fn (the edge suite's by default) and
    dataplane_fn on each leaf, and put ExaBGP's address in the spine's
    namespace. ExaBGP itself starts in start_exabgp()."""
    if not exabgp6_peer.installed():
        pytest.skip("ExaBGP 6 is not installed in /opt/exabgp6")
    tgen = start_fn(mod, dataplane_fn)
    spine = tgen.gears["spine"]
    spine.cmd_raises("ip addr add %s/24 dev spine-eth0" % EXA_IP)
    peer["exabgp"] = exabgp6_peer.Peer(
        spine, tgen.logdir, "exabgp6", EXA_IP, [LEAF_ADDR[l] for l in LEAVES]
    )


def teardown_wire():
    if "exabgp" in peer:
        peer["exabgp"].stop()
    get_topogen().stop_topology()


def start_exabgp():
    """Make ExaBGP a passive iBGP neighbor of both leaves, start it and
    wait until both sessions are up."""
    tgen = get_topogen()
    for leaf in LEAVES:
        if not classic_bgpd():
            neighbor = {
                "address": EXA_IP,
                "remote-as": ASN,
                "transport": {"passive-mode": True},
                "timers": {
                    "keepalive": exabgp6_peer.KEEPALIVE,
                    "holdtime": exabgp6_peer.HOLD,
                },
                "address-family": {"l2vpn-evpn": {"admin-state": "enable"}},
            }
            bgp_merge(tgen.gears[leaf], {"neighbor": [neighbor]})
            continue
        config(
            tgen.gears[leaf],
            "\n".join(
                [
                    "configure terminal",
                    "router bgp %d" % ASN,
                    " neighbor %s remote-as %d" % (EXA_IP, ASN),
                    " neighbor %s passive" % EXA_IP,
                    " neighbor %s timers %d %d"
                    % (EXA_IP, exabgp6_peer.KEEPALIVE, exabgp6_peer.HOLD),
                    " address-family l2vpn evpn",
                    "  neighbor %s activate" % EXA_IP,
                ]
            ),
        )
    peer["exabgp"].start()
    for leaf in LEAVES:
        expect(check_session, leaf, count=60)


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
    """[(vni, mac, ip or None, set)] of the IRB routes leaf must send, set
    is "unique" or "anycast"."""
    umac = unique_mac(leaf, 100)
    routes = []
    if unique in (None, "mac-ip"):
        routes += [
            (100, umac, unique_ip(leaf, 100), "unique"),
            (100, umac, unique_ip6(leaf, 100), "unique"),
            (100, umac, eui64_ll(umac), "unique"),
        ]
    elif unique == "mac":
        routes += [(100, umac, None, "unique")]
    if anycast in (None, "mac-ip"):
        routes += [
            (100, VMAC4, vip(100), "anycast"),
            (100, VMAC6, vip6(100), "anycast"),
            (100, VMAC6, VLL, "anycast"),
            (200, any_mac(200), vip(200), "anycast"),
            (200, any_mac(200), vip6(200), "anycast"),
            (200, any_mac(200), LL200, "anycast"),
        ]
    elif anycast == "mac":
        routes += [
            (100, VMAC4, None, "anycast"),
            (100, VMAC6, None, "anycast"),
            (200, any_mac(200), None, "anycast"),
        ]
    return routes


def macip_want(
    rd,
    vni,
    mac,
    ip,
    static=True,
    seq=0,
    l3=None,
    esi=wire.ZERO_ESI,
    proxy=False,
    nd=None,
):
    """{route key: (NLRI octets, sorted extended communities, None)} of one
    MAC/IP route: one MAC Mobility community when the route is static or
    its sequence number is not 0 (RFC 7432 7.7), one ARP/ND community
    with the flags octet nd (see arp_nd()) unless nd is None, the proxy
    flag added when proxy (draft-rbickhart-evpn-ip-mac-proxy-adv-02 4). A
    proxy route carries one in any case, the only carrier of that flag. l3
    is (L3VNI, Router's MAC) when the route carries the IP-VRF's Label2,
    Route Target and Router's MAC (RFC 9135 5.1, 8.1). esi is the ESI's 10
    octets."""
    more = []
    if static or seq:
        more.append(wire.mm_ec(seq, static=static))
    if nd is not None or proxy:
        more.append(wire.arp_nd_ec((nd or 0) | (wire.ND_PROXY if proxy else 0)))
    label2 = None
    if l3:
        label2 = l3[0]
        more += [wire.rt_ec(ASN, l3[0]), wire.router_mac_ec(l3[1])]
    nlri = wire.type2_nlri(rd, mac, ip, label1=vni, label2=label2, esi=esi)
    return {
        (wire.MACIP, wire.rd_key(rd), 0, mac, ip): (nlri, sorted(ecs(vni, *more)), None)
    }


def arp_nd(ip, kind, mode="always", router=False, override=True):
    """The flags octet of the ARP/ND community (RFC 9047 2) of a MAC/IP
    route of kind (unique, anycast or host) with ip, None when the route
    carries none. mode is evpn/arp-nd-community/send. none: no route
    carries one. gateway-only: the IRB routes. always: the IRB routes and
    a host's IPv6 routes (RFC 9047 3.1 MUST for IPv6, MAY for IPv4). An
    IRB route is a configured binding: I set (3.1), on IPv6 R as router
    and O as override, on IPv4 R and O 0 (3.1 SHOULD). A host's IPv6
    route: R as router (from its NAs), O 1, I 0. A MAC-only route never
    carries one."""
    if not ip or mode == "none":
        return None
    v6 = ":" in ip
    if kind == "host":
        if mode != "always" or not v6:
            return None
        return (wire.ND_ROUTER if router else 0) | wire.ND_OVERRIDE
    flags = wire.ND_IMMUTABLE
    if v6:
        flags |= wire.ND_ROUTER if router else 0
        flags |= wire.ND_OVERRIDE if override else 0
    return flags


def expected(leaf, router_flag=None, unique=None, anycast=None, l3=None):
    """{route key: (NLRI octets, sorted extended communities, PMSI tunnel
    fields or None)} of everything leaf must send. l3(set, ip) is the
    (L3VNI, Router's MAC) of an IRB route of set that carries the IP-VRF's
    attributes, None for one that does not."""
    want = {}
    rds = {vni: rd_of(leaf, vni) for vni in VNIS}
    for vni, mac, ip, kind in macip_routes(leaf, router_flag, unique, anycast):
        nd = arp_nd(ip, kind, router=router_flag == "enable")
        want.update(
            macip_want(rds[vni], vni, mac, ip, nd=nd, l3=l3(kind, ip) if l3 else None)
        )
    for vni in VNIS:
        vtep = LEAF_LO[leaf]
        key = (wire.IMET, wire.rd_key(rds[vni]), 0, vtep)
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


def check_rd_is(leaf, vni, rd):
    "bgpd has rd as leaf's RD of vni."
    got = rd_of(leaf, vni)
    return None if got == rd else "%s vni %d: RD %s, expected %s" % (leaf, vni, got, rd)


def check_rd(leaf, vnis=VNIS, rid=None):
    """RFC 7432 7.9: the RD of each MAC-VRF (and IP-VRF, an L3VNI of vnis)
    is type 1, the router ID (rid, the leaf's address when None) and a
    number unique on the leaf."""
    rid = rid or LEAF_LO[leaf]
    nums = set()
    for vni in vnis:
        rd = rd_of(leaf, vni)
        rtype, text = wire.rd_decode(wire.rd_bytes(rd))
        admin, num = text.split(":")
        if rtype != 1 or admin != rid:
            return "%s vni %d: RD %s is not type 1 with the router ID %s" % (
                leaf,
                vni,
                rd,
                rid,
            )
        nums.add(num)
    if len(nums) != len(vnis):
        return "%s: RD numbers not unique per VNI: %s" % (leaf, nums)
    return None


def check_attrs(leaf, key, r, want_ecs, want_pmsi, want_med=None, want_nh=None):
    """The path attributes of one route against the RFC layout, with a
    MULTI_EXIT_DISC of want_med if it is not None, and the next hop
    want_nh, the leaf's VTEP when None."""
    attrs = r["attrs"]
    codes = {wire.ORIGIN, wire.AS_PATH, wire.LOCAL_PREF, wire.MP_REACH}
    codes.add(wire.EXT_COMMUNITIES)
    if want_pmsi:
        codes.add(wire.PMSI_TUNNEL)
    if want_med is not None:
        codes.add(wire.MED)
    if set(attrs) != codes:
        return "%s %s: attributes %s, expected %s" % (
            leaf,
            key,
            sorted(attrs),
            sorted(codes),
        )
    # flags: well-known transitive, optional non-transitive MP_REACH,
    # optional transitive communities and PMSI tunnel (RFC 4271 4.3,
    # RFC 4760 3, RFC 4360 2, RFC 6514 5). The extended length bit is the
    # sender's choice, the partial bit is clear on the originator's
    # routes, and RFC 4271 4.3 says the four low-order bits MUST be zero
    # when sent.
    kinds = {
        wire.ORIGIN: wire.TRANSITIVE,
        wire.AS_PATH: wire.TRANSITIVE,
        wire.LOCAL_PREF: wire.TRANSITIVE,
        wire.MED: wire.OPTIONAL,
        wire.MP_REACH: wire.OPTIONAL,
        wire.EXT_COMMUNITIES: wire.OPTIONAL | wire.TRANSITIVE,
        wire.PMSI_TUNNEL: wire.OPTIONAL | wire.TRANSITIVE,
    }
    for code, (flags, _) in attrs.items():
        if flags & ~wire.EXTENDED != kinds[code]:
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
    if want_med is not None and attrs[wire.MED][1] != struct.pack("!I", want_med):
        return "%s %s: MULTI_EXIT_DISC %s, expected %d" % (
            leaf,
            key,
            attrs[wire.MED][1].hex(),
            want_med,
        )
    mp = r["mp_reach"]
    if (mp["afi"], mp["safi"], mp["nexthop_len"], mp["reserved"]) != (25, 70, 4, 0):
        return "%s %s: MP_REACH_NLRI %s" % (leaf, key, mp)
    want_nh = want_nh or LEAF_LO[leaf]
    if r["nexthop"] != want_nh:
        return "%s %s: next hop %s, expected %s" % (leaf, key, r["nexthop"], want_nh)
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


def exabgp_labels(e):
    """The raw 24-bit values of the label fields of ExaBGP's decoding of a
    route: [label, raw] each, ExaBGP leaves out a raw value of 0."""
    return [label[1] if len(label) > 1 else 0 for label in e.get("label", [])]


def check_exabgp(leaf, key, r):
    """ExaBGP decoded the route the same: the same NLRI octets, RD, MAC, IP
    or prefix, Ethernet Tag and label fields under the same next hop, the
    same communities."""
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
    # an Ethernet Segment route has no Ethernet Tag, ExaBGP writes the zero
    # ESI as "-"
    if e.get("rd") != r["rd"] or e.get("ethernet-tag") != r.get("etag"):
        return "%s %s: ExaBGP decoded %s" % (leaf, key, e)
    if "esi" in r:
        esi = "-" if r["esi"] == wire.esi_str(wire.ZERO_ESI) else r["esi"]
        if e.get("esi") != esi:
            return "%s %s: ExaBGP decoded the ESI %s" % (leaf, key, e)
    if r["type"] == wire.AD:
        if exabgp_labels(e) != [r["label1"]]:
            return "%s %s: ExaBGP decoded the label %s" % (leaf, key, e)
    if r["type"] == wire.ES and e.get("ip") != r["originator"]:
        return "%s %s: ExaBGP decoded %s" % (leaf, key, e)
    if r["type"] == wire.MACIP:
        if e.get("mac", "").lower() != r["mac"] or e.get("ip") != r["ip"]:
            return "%s %s: ExaBGP decoded %s" % (leaf, key, e)
        labels = [r["label1"]] + ([r["label2"]] if r["label2"] is not None else [])
        if exabgp_labels(e) != labels:
            return "%s %s: ExaBGP decoded the labels %s" % (leaf, key, e)
    if r["type"] == wire.PREFIX:
        prefix = "%s/%s" % (e.get("ip"), e.get("iplen"))
        if prefix != r["prefix"] or e.get("gateway") != r["gateway"]:
            return "%s %s: ExaBGP decoded %s" % (leaf, key, e)
        if exabgp_labels(e) != [r["label1"]]:
            return "%s %s: ExaBGP decoded the labels %s" % (leaf, key, e)
    mine = {
        int.from_bytes(ec, "big")
        for ec in wire.ext_communities(r["attrs"][wire.EXT_COMMUNITIES][1])
    }
    theirs = {c["value"] for c in exabgp6_peer.exabgp_communities(m)}
    if mine != theirs:
        return "%s %s: ExaBGP decoded the communities %s" % (leaf, key, theirs)
    return None


def check_wire(leaf, want, ignore=None):
    """run_and_expect-compatible: what leaf advertises to ExaBGP is exactly
    want, every route as want has it, and bgpd counts as many sent. want
    is {route key: (NLRI octets, sorted extended communities, PMSI tunnel
    fields or None[, MULTI_EXIT_DISC or None[, next hop]])}. A route that
    is not in want and for which ignore(route) is true is left out of the
    comparison (it still counts as sent)."""
    exa = peer["exabgp"]
    addr_ = LEAF_ADDR[leaf]
    notes = exa.notifications(addr_)
    if notes:
        return "%s: NOTIFICATION %s" % (leaf, notes)
    sent_rib = exa.rib(addr_)
    rib = {
        k: r
        for k, r in sent_rib.items()
        if k in want or ignore is None or not ignore(r)
    }
    if set(rib) != set(want):
        return "%s sends %s, expected %s (missing %s, extra %s)" % (
            leaf,
            len(rib),
            len(want),
            sorted(set(want) - set(rib), key=str),
            sorted(set(rib) - set(want), key=str),
        )
    for key, (nlri, want_ecs, want_pmsi, *more) in want.items():
        r = rib[key]
        if r["raw"] != nlri:
            return "%s %s: NLRI %s, expected %s" % (
                leaf,
                key,
                r["raw"].hex(),
                nlri.hex(),
            )
        err = check_attrs(leaf, key, r, want_ecs, want_pmsi, *more) or check_exabgp(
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
    if sent != len(sent_rib):
        return "%s: bgpd sent %s routes, ExaBGP holds %d" % (
            leaf,
            sent,
            len(sent_rib),
        )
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
