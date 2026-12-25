#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The multihoming routes as the leaves put them on the wire, octet by octet
against the RFCs.

The topology of irb_mh_common.py: hm on the all-active Ethernet segment
ESI 03:44:38:39:ff:ff:01:00:00:01 (hostbond1 of both leaves, VLAN 100),
leaf1 with DF preference 50000, leaf2 with none configured. The
single-homed hosts are not on the bridges, so the only host is hm, and hm
does not forward (its IPv6 neighbor advertisements carry no router flag).
The IRB of both VNIs is mode 2 (unique on the SVI, the anycast set on the
macvlans), mode 1 in the last test.

ExaBGP 6 at 10.20.1.9 in the spine's namespace is a passive iBGP neighbor
of both leaves, as in bgp_evpn_irb_edge/test_irb_wire.py, so it gets
exactly what each leaf originates. The checks of every route (path
attributes, next hop the VTEP, ExaBGP decoding the same octets) are those
of bgp_evpn_irb_edge/irb_wire_common.py. What a route must be here:

- Ethernet Segment route (RFC 7432 7.4, 8.1.1): RD type 1 of the router
  ID and a number unique on the leaf, the ESI, the originator's IP length
  32 and the VTEP address. Communities: the BGP Encapsulation community
  (RFC 8365 5.1.3 includes the ES route), the ES-Import Route Target with
  the six high-order octets of the ESI value (RFC 7432 7.6) and one DF
  Election community of the Highest-Preference algorithm with the leaf's
  DF preference, 32767 when none is configured (RFC 9785 3, which says
  that default MUST be used). No other Route Target. DF election itself
  is out of scope.
- Ethernet A-D per ES route (RFC 7432 8.2.1): the ES route's RD, the ESI,
  Ethernet Tag MAX-ET, label 0, one ESI Label community with the
  Single-Active bit, the split-horizon type (RFC 9746 2.2 says 00 for
  VXLAN) and the ESI label all zero (RFC 9746 2.3 allows a zero label
  for VXLAN), the Route Targets of every EVI of the ES (8.2.1.1) and the
  encapsulation community.
- Ethernet A-D per EVI route (RFC 7432 8.4.1, RFC 8365 5.1.3 and 8.2):
  the MAC-VRF's RD, the ESI, Ethernet Tag 0, the VNI as label, the
  MAC-VRF's Route Target and the encapsulation community. Only for the
  VNIs the leaf itself attaches to the ES: another PE's attachment of the
  ES to a VNI is not the leaf's, even where the leaf has that VNI.
- The IRB routes carry ESI 0: their MACs are the bridge's own, on no
  Ethernet segment.
- The IRB routes carry one ARP/ND community (RFC 9047 3.1, arp-nd-community
  send unset is always): I set, O set on IPv6, R 0 (advertise-router-flag
  unset).
- hm's MAC-only and MAC/IP routes carry the ESI and no MAC Mobility
  community (a learnt host, sequence number 0, RFC 7432 7.7). Its IPv6
  routes carry an ARP/ND community with O set and R 0 (hm's neighbor
  advertisements carry no router flag), its IPv4 route none. The leaf
  that has hm only from its peer's route on the same ES advertises it too,
  the MAC/IP routes with the proxy flag in an ARP/ND community, the IPv4
  one with nothing else in it (draft-rbickhart-evpn-ip-mac-proxy-adv-02
  section 4), the MAC-only route without. Outside the host
  tests hm's routes are not compared: when the kernel drops an idle
  neighbor entry is not up to the test, and hm's members sent with their
  own MACs before they joined hm's bond. Only those hosts' MAC-only and
  MAC/IP routes with hm's addresses or the members' link-locals are left
  out, and only under the RD the leaf has now: one under an old RD fails.
- A leaf that loses the segment (member down, bond down) withdraws its ES
  route and its Ethernet A-D per ES route (RFC 7432 8.2, RFC 8365 8.1.2)
  and keeps its Ethernet A-D per EVI route. RFC 7432 8.4 lets a remote PE
  alias only to a PE with both routes, so the per EVI route alone draws no
  traffic. Keeping it is bgpd's choice (ead_evi_adv_for_down_links in
  bgpd/bgp_evpn_mh.c, on, no CLI). With the ES configuration removed the
  per EVI route goes too. Nothing else of what is compared changes on
  either leaf.
- evpn/arp-nd-community/send none or gateway-only: the leaf's hm routes
  carry no ARP/ND community, its proxy routes one with only the proxy
  flag, the only carrier of that flag. none: the IRB routes carry none
  either. The peer's sync entry of hm then has no community to take R
  from and takes the peer's default-router-flag, and with send always the
  peer's proxy routes carry that R.
- A host both leaves have learnt is backed by the ES peer: zebra marks
  the kernel's entry as peer-synced (an extended neighbor flag). zebra
  writes the mark again when the kernel's entry loses it, once, and
  clears it when no ES peer backs the entry any more. The mark is zebra's
  only there: on the entry of a host no ES peer backs it is another
  program's (upstream Linux has the bit as its externally validated
  flag), and zebra leaves it and the entry alone.
- A host's R on its own leaf is what its neighbor advertisements say
  while it is locally active there, whatever R the ES peer's route of it
  carries. A leaf that has the host only from the peer's routes (locally
  inactive) takes the peer's R for its entries and its proxy routes.
- A router ID change of a leaf moves every RD it sends, those of the
  MAC-VRFs and of the ES routes, to the new router ID, and the routes
  under the old RDs are withdrawn.
"""

import errno
import json
import os
import re
import socket
import struct
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)
sys.path.append(os.path.join(CWD, "../bgp_evpn_irb_edge"))

# pylint: disable=C0413
from lib import evpn_wire as wire
from lib import exabgp6_peer, topotest
from lib.evpn_segment import ac_influenced_ok, preference_ok
from lib.topogen import get_topogen
from lib.topolog import logger

from irb_edge_common import (
    config,
    edit_ok,
    eui64_ll,
    holds,
    set_setting,
    unique_mac,
    zebra_neigh,
)
from irb_mh_common import (
    ES_IF,
    ESI,
    HM_BOND,
    HOSTS,
    HM_IP,
    HM_IP6,
    HM_MAC,
    LEAF_LO,
    LEAF_MEMBER,
    LEAVES,
    VLL,
    VNIS,
    access_port,
    base_dataplane,
    check_bgp_up,
    case_config_loads,
    case_convergence,
    check_es,
    check_es_both,
    check_zebra_host,
    configure,
    es_config,
    es_port,
    expect,
    irb_routes,
    leaf_ping,
    mode2_kernel,
    mode_services,
    mode2_to_mode1_kernel,
    peer_of,
    ping,
    put_services,
    set_active,
    start,
    stop,
    vip,
    vip6,
)
from irb_wire_common import (
    ASN,
    EXA_IP,
    LEAF_ADDR,
    arp_nd,
    check_rd,
    check_session,
    check_wire,
    ecs,
    macip_want,
    peer,
    rd_of,
    setup_wire,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

# The instance of the default VRF: the BGP of vrf default.
BGP = "/frr-vrf:vrf[name='default']/frr-bgp:bgp"

ESI_RAW = wire.esi_bytes(ESI)
# RFC 7432 7.6: the six high-order octets of the ESI value
ES_IMPORT_MAC = "44:38:39:ff:ff:01"
# the VNI whose VLAN hostbond1 is in
ES_VNI = 100
DF_PREF = {"leaf1": 50000}
# RFC 9785 3: the DF preference without configuration
DF_PREF_DEFAULT = 32767
HM_LL = eui64_ll(HM_MAC)

# what the leaves are configured to, as the tests go
state = {
    "mode": 2,
    # the leaves that have the ES configured, and those that have it up
    "es_cfg": set(LEAVES),
    "es": set(LEAVES),
    "pref": dict(DF_PREF),
    # the leaves that say AC-DF, all do so without configuration
    "ac_df": set(LEAVES),
    # {leaf: VNIs} the leaf attaches to the ES (hostbond1 in their VLANs)
    "es_vnis": {leaf: (ES_VNI,) for leaf in LEAVES},
    # {leaf: proxy} of the leaves whose hm routes are compared, proxy when
    # the leaf has hm only from its peer's routes
    "hm": {},
    # the MACs hm's bond members had before they joined the bond
    "members": [],
    # {leaf: evpn/arp-nd-community/send} where set
    "send": {},
    # the leaves whose hm routes carry R
    "hm_router": set(),
}


def dataplane(leaf):
    """Bridge, VXLAN device with neigh_suppress, the ES port and the mode 2
    IRB devices. The single-homed hosts' ports stay out of the bridge."""
    base_dataplane(leaf, vnis=VNIS)
    leaf.cmd_raises("bridge link set dev vxlan0 neigh_suppress on")
    es_port(leaf)
    for vni in VNIS:
        mode2_kernel(leaf, vni)


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    setup_wire(mod, dataplane, start_fn=start)
    # hm is a plain host: its neighbor advertisements carry no router flag
    hm = get_topogen().gears["hm"]
    hm.cmd_raises("sysctl -w net.ipv6.conf.all.forwarding=0")
    hm.cmd_raises("sysctl -w net.ipv4.ip_forward=0")
    state["members"] = hm_member_macs()


def teardown_module(_mod):
    if "exabgp" in peer:
        peer["exabgp"].stop()
    stop(get_topogen())


def _tgen():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


def bgp_edit(leaf, data):
    "A merge of data into the BGP of vrf default of leaf."
    edit_ok(get_topogen().gears[leaf], "merge", BGP, {"frr-bgp:bgp": data})


def start_exabgp():
    """Make ExaBGP a passive iBGP neighbor of both leaves, start it and
    wait until both sessions are up."""
    for leaf in LEAVES:
        bgp_edit(
            leaf,
            {
                "neighbor": [
                    {
                        "address": EXA_IP,
                        "remote-as": ASN,
                        "transport": {"passive-mode": True},
                        "timers": {
                            "keepalive": exabgp6_peer.KEEPALIVE,
                            "holdtime": exabgp6_peer.HOLD,
                        },
                        "address-family": {"l2vpn-evpn": {"admin-state": "enable"}},
                    }
                ]
            },
        )
    peer["exabgp"].start()
    for leaf in LEAVES:
        expect(check_session, leaf, count=60)


#
# what a leaf must send
#


def es_rd(leaf):
    "The RD of leaf's ES routes, from bgpd: the value is bgpd's choice."
    out = (
        get_topogen()
        .gears[leaf]
        .vtysh_cmd("show bgp l2vpn evpn es %s json" % ESI, isjson=True)
    )
    return out["rd"]


def check_es_rd(leaf):
    """RFC 7432 8.1.1 and 8.2.1: the ES routes' RD is type 1, the router ID
    and a number that no RD of a MAC-VRF of the leaf has."""
    rd = es_rd(leaf)
    rtype, text = wire.rd_decode(wire.rd_bytes(rd))
    admin, num = text.split(":")
    if rtype != 1 or admin != LEAF_LO[leaf]:
        return "%s: ES RD %s is not type 1 with the router ID" % (leaf, rd)
    vni_nums = {rd_of(leaf, vni).split(":")[1] for vni in VNIS}
    if num in vni_nums:
        return "%s: ES RD %s has the number of a MAC-VRF's RD" % (leaf, rd)
    return None


def es_want(leaf):
    """The ES routes of leaf: an Ethernet A-D per EVI route per VNI the leaf
    attaches to the ES while the ES is configured, the ES route and the
    Ethernet A-D per ES route, with the Route Targets of those VNIs
    (RFC 7432 8.2.1.1), while it is also up."""
    vnis = state["es_vnis"][leaf]
    want = {}
    if leaf in state["es_cfg"]:
        for vni in vnis:
            vni_rd = rd_of(leaf, vni)
            want[(wire.AD, wire.rd_key(vni_rd), ESI, 0)] = (
                wire.type1_nlri(vni_rd, ESI_RAW, 0, vni),
                sorted(ecs(vni)),
                None,
            )
    if leaf not in state["es"]:
        return want
    vtep = LEAF_LO[leaf]
    rd = es_rd(leaf)
    pref = state["pref"].get(leaf, DF_PREF_DEFAULT)
    bitmap = wire.DF_CAP_AC_INFLUENCED if leaf in state["ac_df"] else 0
    es_ecs = [
        wire.encap_ec(wire.TUNNEL_VXLAN),
        wire.es_import_ec(ES_IMPORT_MAC),
        wire.df_election_ec(wire.DF_ALG_HIGHEST_PREFERENCE, pref, bitmap),
    ]
    want[(wire.ES, wire.rd_key(rd), ESI, vtep)] = (
        wire.type4_nlri(rd, ESI_RAW, vtep),
        sorted(es_ecs),
        None,
    )
    rts = [wire.rt_ec(ASN, vni) for vni in vnis[1:]]
    want[(wire.AD, wire.rd_key(rd), ESI, wire.MAX_ET)] = (
        wire.type1_nlri(rd, ESI_RAW, wire.MAX_ET, 0),
        sorted(ecs(vnis[0], wire.esi_label_ec(), *rts)),
        None,
    )
    return want


def hm_want(leaf, proxy):
    """hm's MAC-only and MAC/IP routes of leaf, with the ESI. proxy: the
    MAC/IP routes carry the proxy flag, the MAC-only route does not (the
    flag is of a MAC-IP binding, draft-rbickhart-evpn-ip-mac-proxy-adv-02
    section 4)."""
    rd = rd_of(leaf, ES_VNI)
    mode = state["send"].get(leaf, "always")
    router = leaf in state["hm_router"]
    want = {}
    for ip in (None, HM_IP, HM_IP6, HM_LL):
        want.update(
            macip_want(
                rd,
                ES_VNI,
                HM_MAC,
                ip,
                static=False,
                esi=ESI_RAW,
                proxy=proxy and ip is not None,
                nd=arp_nd(ip, "host", mode, router=router),
            )
        )
    return want


def want_of(leaf):
    """Everything leaf must send in the current state: the IRB routes of
    the mode, the IMET routes, the ES routes while it has the segment and
    hm's routes while a test compares them."""
    want = {}
    rds = {vni: rd_of(leaf, vni) for vni in VNIS}
    mode = state["send"].get(leaf, "always")
    for vni in VNIS:
        for mac, ip in irb_routes(state["mode"], leaf, vni):
            kind = "unique" if mac == unique_mac(leaf, vni) else "anycast"
            nd = arp_nd(ip, kind, mode)
            want.update(macip_want(rds[vni], vni, mac, ip, nd=nd))
        vtep = LEAF_LO[leaf]
        pmsi = {
            "flags": 0,
            "tunnel_type": wire.PMSI_INGRESS_REPLICATION,
            "label": vni,
            "tunnel_id": vtep,
        }
        want[(wire.IMET, wire.rd_key(rds[vni]), 0, vtep)] = (
            wire.type3_nlri(rds[vni], vtep),
            sorted(ecs(vni)),
            pmsi,
        )
    want.update(es_want(leaf))
    if leaf in state["hm"]:
        want.update(hm_want(leaf, state["hm"][leaf]))
    return want


def hm_member_macs():
    """The MACs hm's bond members had before they joined the bond (their
    permanent addresses): they sent with them at start."""
    out = get_topogen().gears["hm"].cmd_raises("cat /proc/net/bonding/%s" % HM_BOND)
    macs = re.findall(r"Permanent HW addr: ([0-9a-f:]{17})", out)
    assert len(macs) == 2, out
    return macs


def background_hosts():
    """(MAC, IP or None) of the routes of hm that a test does not compare
    outside the host test: when the kernel drops an idle entry is not up to
    the test. hm's MAC with each of its addresses, and its members' MACs
    with hm's addresses and their own link-locals."""
    entries = set()
    for mac in [HM_MAC] + state["members"]:
        for ip in (None, HM_IP, HM_IP6, HM_LL, eui64_ll(mac)):
            entries.add((mac, ip))
    return entries


def not_compared(leaf):
    """ignore() of check_wire for leaf: a route of background_hosts(), on
    the segment, under the RD the leaf's MAC-VRF of the segment's VNI has
    now. Any other route, also one of these hosts under another RD, is
    compared and fails as extra."""
    rd = wire.rd_key(rd_of(leaf, ES_VNI))
    entries = background_hosts()

    def ignore(route):
        return (
            route["type"] == wire.MACIP
            and route["esi"] == ESI
            and (route["rd_type"], route["rd"]) == rd
            and route["etag"] == 0
            and (route["mac"], route["ip"]) in entries
        )

    return ignore


def check_state():
    "Both leaves send exactly what the current state asks for."
    for leaf in LEAVES:
        want = want_of(leaf)
        expect(check_wire, leaf, want, ignore=not_compared(leaf), count=60)
        logger.info(
            "%s sends, as expected: %s",
            leaf,
            ", ".join(str(k) for k in sorted(want, key=str)),
        )


#
# tests
#


def test_the_configuration_loads():
    "frr.conf of every router, the YANG section included, loaded without a refusal."
    case_config_loads(_tgen())


def test_evpn_convergence():
    """Both leaves have the ES up with the other as ES VTEP, take mode 2,
    ExaBGP has both sessions, and every RD is type 1 of the router ID with
    a number unique on the leaf."""
    tgen = _tgen()
    case_convergence(tgen)
    configure(tgen, 2)
    start_exabgp()
    for leaf in LEAVES:
        expect(check_rd, leaf)
        expect(check_es_rd, leaf)
    # the segment's routes carry two different RDs, so the route reflector
    # keeps both leaves' Ethernet A-D per ES routes
    assert es_rd("leaf1") != es_rd("leaf2")


def test_es_routes():
    """Each leaf sends its ES route and Ethernet A-D routes per ES and per
    EVI as RFC 7432 and RFC 8365 lay them out, the IRB routes with ESI 0."""
    _tgen()
    check_state()


def test_df_preference():
    """The DF Election community carries the DF preference: a value set on
    leaf2 replaces the default 32767, removing it brings the default back.
    leaf1 keeps its 50000 throughout."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    preference_ok(leaf2, ES_IF, 60000)
    state["pref"]["leaf2"] = 60000
    check_state()
    preference_ok(leaf2, ES_IF, None)
    del state["pref"]["leaf2"]
    check_state()


def test_ac_influenced():
    """The DF Election community says AC-DF (RFC 8584 section 2.2) without
    configuration and with ac-influenced true, and not with false. The other leaf's
    community stays as it is."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    for value in (False, True, False, None):
        ac_influenced_ok(leaf2, ES_IF, value)
        if value is False:
            state["ac_df"].discard("leaf2")
        else:
            state["ac_df"].add("leaf2")
        check_state()


def hm_speaks(tgen, via):
    """hm sends towards via: it pings the gateway addresses, and via pings
    hm's addresses, so via has hm's MAC and neighbor entries as learnt."""
    set_active(tgen, via)
    hm = tgen.gears["hm"]
    hm.run("ip neigh flush dev %s" % HM_BOND)
    for gw in (vip(ES_VNI), vip6(ES_VNI), "%s%%%s" % (VLL, HM_BOND)):
        expect(ping, hm, gw)
    leaf = tgen.gears[via]
    for ip in (HM_IP, HM_IP6):
        expect(leaf_ping, leaf, ip)
    leaf.run("ping -6 -c 1 -W 1 %s%%vlan%d" % (HM_LL, ES_VNI))
    for ip in (HM_IP, HM_IP6, HM_LL):
        expect(check_zebra_host, leaf, ES_VNI, ip, active=True)


def test_host_routes():
    """hm learnt by leaf1: leaf1 advertises hm with the ESI, leaf2 has hm
    only from leaf1's routes and advertises it with the proxy flag. hm then
    sends towards leaf2: leaf2 learns hm itself and drops the proxy flag,
    no route gets a MAC Mobility community (a move inside one segment is
    no move, RFC 7432 15)."""
    tgen = _tgen()
    leaves = [tgen.gears[n] for n in ("leaf1", "leaf2")]
    dev = "vlan%d" % ES_VNI
    # A check can take a minute on a loaded machine, longer than an entry
    # stays REACHABLE (15-45 s, neigh_reachable_time): the entries of hm
    # each leaf learnt stay REACHABLE for this test. The next test makes
    # leaf2's go STALE itself.
    for leaf in leaves:
        topotest.neigh_reachable_time(leaf, ms=600000, devs=[dev])
    try:
        hm_speaks(tgen, "leaf1")
        state["hm"] = {"leaf1": False, "leaf2": True}
        check_state()
        hm_speaks(tgen, "leaf2")
        state["hm"]["leaf2"] = False
        check_state()
        state["hm"] = {}
    finally:
        for leaf in leaves:
            topotest.neigh_reachable_time(leaf, devs=[dev])


SEND = "arp-nd-community/send"
DEFAULT_R = "arp-nd-community/default-router-flag"


def check_hm_router(leaf, router, community):
    """zebra's entry of hm's IPv6 address on leaf: routerFlag router,
    arpNdCommunity whether the peer's route carried one."""
    n = zebra_neigh(leaf, ES_VNI, HM_IP6)
    if (
        not n
        or n.get("routerFlag") is not router
        or n.get("arpNdCommunity") is not community
    ):
        return "%s %s: %s, expected routerFlag %s arpNdCommunity %s" % (
            leaf.name,
            HM_IP6,
            n,
            router,
            community,
        )
    return None


def hm_check(tgen):
    """hm speaks again towards leaf1 (the kernel drops a neighbor nobody
    used for 60 s when the machine holds many), then check_state()."""
    hm_speaks(tgen, "leaf1")
    check_state()


def test_host_routes_arp_nd_settings():
    """hm learnt by leaf1, leaf2 has it from leaf1's routes (sync entries,
    proxy routes). leaf1 sends no ARP/ND community: leaf1's IRB and hm
    routes carry none, leaf2's sync entry of hm has no community and takes
    leaf2's default R (host), its proxy routes R 0. default-router-flag
    router on leaf2: the sync entry becomes a router and leaf2 sends its
    proxy routes again with R. leaf2 sends none, then gateway-only: its
    proxy routes keep one ARP/ND community with only the proxy flag. Each
    setting taken away brings back what was before."""
    tgen = _tgen()
    leaf1, leaf2 = tgen.gears["leaf1"], tgen.gears["leaf2"]
    dev = "vlan%d" % ES_VNI
    # A check can take a minute on a loaded machine, longer than an entry
    # stays REACHABLE (15-45 s, neigh_reachable_time): leaf1's entries of
    # hm, confirmed again by each hm_speaks(), stay REACHABLE for this test.
    topotest.neigh_reachable_time(leaf1, ms=600000, devs=[dev])
    try:
        _host_routes_arp_nd_settings(tgen, leaf1, leaf2, dev)
    finally:
        topotest.neigh_reachable_time(leaf1, devs=[dev])


def _host_routes_arp_nd_settings(tgen, leaf1, leaf2, dev):
    hm_speaks(tgen, "leaf1")
    # leaf2 learnt hm itself in test_host_routes: its entries go STALE
    # now, as they would once their reachable time ran out, and zebra
    # takes them for the ES peer's only
    for ip in (HM_IP, HM_IP6, HM_LL):
        leaf2.cmd_raises("ip neigh change %s dev %s nud stale" % (ip, dev))
        expect(check_zebra_host, leaf2, ES_VNI, ip, active=False, count=60)
    state["hm"] = {"leaf1": False, "leaf2": True}
    hm_check(tgen)
    expect(check_hm_router, leaf2, False, True)

    set_setting(leaf1, SEND, "none", "global")
    state["send"]["leaf1"] = "none"
    hm_check(tgen)
    expect(check_hm_router, leaf2, False, False)

    set_setting(leaf2, DEFAULT_R, "router", "global")
    state["hm_router"].add("leaf2")
    expect(check_hm_router, leaf2, True, False)
    hm_check(tgen)

    for mode in ("none", "gateway-only"):
        set_setting(leaf2, SEND, mode, "global")
        state["send"]["leaf2"] = mode
        hm_check(tgen)

    set_setting(leaf2, SEND, None, "global")
    del state["send"]["leaf2"]
    hm_check(tgen)
    set_setting(leaf2, DEFAULT_R, None, "global")
    state["hm_router"].discard("leaf2")
    expect(check_hm_router, leaf2, False, False)
    hm_check(tgen)
    set_setting(leaf1, SEND, None, "global")
    del state["send"]["leaf1"]
    expect(check_hm_router, leaf2, False, True)
    hm_check(tgen)
    state["hm"] = {}


def kernel_router(leaf, ip):
    """The router flag of leaf's kernel entry of ip on the segment's SVI,
    None without an entry."""
    out = leaf.cmd_raises("ip -j neigh show %s dev vlan%d" % (ip, ES_VNI))
    entries = json.loads(out) if out.strip() else []
    if not entries:
        return None
    return "router" in entries[0]


def check_hm_routers(leaf, router):
    """zebra's and the kernel's entries of hm's IPv6 addresses on leaf have
    the router flag router."""
    for ip in (HM_IP6, HM_LL):
        n = zebra_neigh(leaf, ES_VNI, ip)
        if not n or n.get("routerFlag") is not router:
            return "%s %s: zebra %s, expected routerFlag %s" % (
                leaf.name,
                ip,
                n,
                router,
            )
        got = kernel_router(leaf, ip)
        if got is not router:
            return "%s %s: kernel router flag %s, expected %s" % (
                leaf.name,
                ip,
                got,
                router,
            )
    return None


def two_sources(tgen, body):
    """hm learnt by both leaves, as a host by leaf1 and as a router by leaf2
    (IPv6 forwarding on its bond while leaf2 asks), then body(tgen, leaf1,
    leaf2, dev). Both leaves learn hm as a host again afterwards."""
    leaf1, leaf2 = tgen.gears["leaf1"], tgen.gears["leaf2"]
    hm = tgen.gears["hm"]
    dev = "vlan%d" % ES_VNI
    # the leaves' entries of hm must stay REACHABLE until the test makes
    # them stale (see test_host_routes_arp_nd_settings)
    for leaf in (leaf1, leaf2):
        topotest.neigh_reachable_time(leaf, ms=600000, devs=[dev])
    try:
        hm_speaks(tgen, "leaf1")
        expect(check_hm_routers, leaf1, False)
        hm.cmd_raises("sysctl -w net.ipv6.conf.%s.forwarding=1" % HM_BOND)
        # leaf2's entries may be reachable from an earlier test: stale ones
        # are probed on the next ping, and hm's answers carry R now
        for ip in (HM_IP6, HM_LL):
            leaf2.run("ip neigh change %s dev %s nud stale" % (ip, dev))
        hm_speaks(tgen, "leaf2")
        # both leaves have hm locally active, each from the NAs it got
        for ip in (HM_IP, HM_IP6, HM_LL):
            expect(check_zebra_host, leaf1, ES_VNI, ip, active=True)
        expect(check_hm_routers, leaf2, True)
        expect(check_hm_routers, leaf1, False)
        state["hm"] = {"leaf1": False, "leaf2": False}
        state["hm_router"] = {"leaf2"}
        check_state()
        # the other leaf's route did not move either in the meantime
        assert check_hm_routers(leaf1, False) is None
        assert check_hm_routers(leaf2, True) is None
        body(tgen, leaf1, leaf2, dev)
    finally:
        hm.cmd_raises("sysctl -w net.ipv6.conf.%s.forwarding=0" % HM_BOND)
        for leaf in (leaf1, leaf2):
            topotest.neigh_reachable_time(leaf, devs=[dev])
        state["hm"] = {}
        state["hm_router"] = set()
    # both leaves learn hm as a host again: a stale entry is probed on the
    # next ping, and hm's answer carries R 0
    for name in ("leaf2", "leaf1"):
        leaf = tgen.gears[name]
        for ip in (HM_IP6, HM_LL):
            leaf.cmd_raises("ip neigh change %s dev %s nud stale" % (ip, dev))
        hm_speaks(tgen, name)
        expect(check_hm_routers, leaf, False)


def test_host_router_flag_of_two_sources():
    """A locally active host's R is its own, whatever the ES peer's route
    says. hm is learnt by both leaves, and towards leaf2 it answers as a
    router, so leaf2's routes carry R and leaf1's do not. Each leaf gets
    the other's routes as sync routes: leaf1's kernel entries, its zebra
    entries and its own (not proxy) routes keep R 0, leaf2's keep R 1.
    leaf1's entries then go locally inactive: leaf1 has hm only from
    leaf2's routes, takes leaf2's R for zebra and the kernel and sends its
    proxy routes with it."""
    two_sources(_tgen(), _host_router_flag_of_two_sources)


def _host_router_flag_of_two_sources(tgen, leaf1, leaf2, dev):
    # leaf1's entries go stale: leaf1 has hm only from leaf2's routes now
    for ip in (HM_IP, HM_IP6, HM_LL):
        leaf1.cmd_raises("ip neigh change %s dev %s nud stale" % (ip, dev))
        expect(check_zebra_host, leaf1, ES_VNI, ip, active=False, count=60)
    expect(check_hm_routers, leaf1, True)
    state["hm"] = {"leaf1": True, "leaf2": False}
    state["hm_router"] = {"leaf1", "leaf2"}
    check_state()


def first_hm_announcements(leaf, since):
    """{IP: ARP/ND flags} of the first announcement of each of hm's IPv6
    MAC/IP routes leaf sent after the mark since, None for a route without
    an ARP/ND community."""
    first = {}
    for u, _ in peer["exabgp"].updates(LEAF_ADDR[leaf], since):
        if not u["announce"]:
            continue
        nds = [
            ec[2]
            for ec in wire.ext_communities(u["attrs"][wire.EXT_COMMUNITIES][1])
            if ec[:2] == bytes([0x06, 0x08])
        ]
        for r in u["announce"]:
            if r["type"] != wire.MACIP or r["mac"] != HM_MAC:
                continue
            if r["ip"] in (HM_IP6, HM_LL) and r["ip"] not in first:
                first[r["ip"]] = nds[0] if nds else None
    return first


def check_first_proxy_routes(leaf, since, flags):
    """leaf's first announcements of hm's IPv6 routes after the mark since
    carry the ARP/ND flags flags."""
    first = first_hm_announcements(leaf, since)
    if set(first) != {HM_IP6, HM_LL}:
        return "%s announced only %s of hm's IPv6 routes since the mark" % (
            leaf,
            first,
        )
    bad = {ip: f for ip, f in first.items() if f != flags}
    if bad:
        return "%s's first announcements carry the ARP/ND flags %s, expected %s" % (
            leaf,
            bad,
            flags,
        )
    return None


# ZEBRA_MACIP_ARP_ND_ROUTER of lib/zclient.h, the R zebra hands bgpd
ZAPI_ARP_ND_ROUTER = 0x02


def zebra_log(leaf):
    return leaf.run("cat %s/zebra.log" % leaf.gearlogdir).splitlines()


def check_first_sends(leaf, since, router):
    """The first MAC/IP route of each of hm's IPv6 addresses that leaf's
    zebra hands its bgpd after the log line since carries R router (debug
    zebra vxlan logs each as "Send MACIP Add")."""
    first = {}
    for line in zebra_log(leaf)[since:]:
        m = re.search(
            r"Send MACIP Add .*arp-nd (0x[0-9a-f]+) .*MAC (\S+) IP (\S+) ", line
        )
        if m and m.group(2) == HM_MAC and m.group(3) in (HM_IP6, HM_LL):
            first.setdefault(m.group(3), int(m.group(1), 16))
    if set(first) != {HM_IP6, HM_LL}:
        return "%s's zebra sent only %s of hm's IPv6 routes" % (leaf.name, first)
    bad = {
        ip: hex(nd)
        for ip, nd in first.items()
        if bool(nd & ZAPI_ARP_ND_ROUTER) != router
    }
    if bad:
        return "%s's zebra first sent %s, expected R %s" % (leaf.name, bad, router)
    return None


def test_host_router_flag_after_kernel_delete():
    """The same two sources, and the kernel deletes leaf1's entries of hm:
    leaf1 has hm only from leaf2's routes then, so the first proxy routes
    it sends already carry leaf2's R, and so do the entries zebra writes
    back to the kernel. A kernel change of only R on a stale entry is
    repaired by zebra: the R of the entry is the ES peer's while leaf1 has
    hm only from the peer's routes."""
    two_sources(_tgen(), _host_router_flag_after_kernel_delete)


def _host_router_flag_after_kernel_delete(tgen, leaf1, leaf2, dev):
    since = peer["exabgp"].mark(LEAF_ADDR["leaf1"])
    log_since = len(zebra_log(leaf1))
    for ip in (HM_IP, HM_IP6, HM_LL):
        leaf1.cmd_raises("ip neigh del %s dev %s" % (ip, dev))
    for ip in (HM_IP, HM_IP6, HM_LL):
        expect(check_zebra_host, leaf1, ES_VNI, ip, active=False, count=60)
    # zebra's first proxy route already has the peer's R, so has the wire's
    expect(check_first_sends, leaf1, log_since, True)
    proxy_r = wire.ND_ROUTER | wire.ND_OVERRIDE | wire.ND_PROXY
    expect(check_first_proxy_routes, "leaf1", since, proxy_r)
    # a new session would announce every route again: its first is no first
    kept = peer["exabgp"].check_session_kept(LEAF_ADDR["leaf1"], since)
    assert kept is None, kept
    expect(check_hm_routers, leaf1, True)
    state["hm"] = {"leaf1": True, "leaf2": False}
    state["hm_router"] = {"leaf1", "leaf2"}
    check_state()

    # only the kernel's R changes, the entries stay stale
    for ip in (HM_IP6, HM_LL):
        leaf1.cmd_raises(
            "ip neigh change %s dev %s lladdr %s nud stale" % (ip, dev, HM_MAC)
        )
    for ip in (HM_IP6, HM_LL):
        expect(check_zebra_host, leaf1, ES_VNI, ip, active=False)
    expect(check_hm_routers, leaf1, True)
    check_state()


# The extended flags (attribute 15, NDA_FLAGS_EXT) of the kernel's neighbor
# entry of an address on a device: neigh_ext.py <device> <address>. The
# iproute2 of the test image does not print them. The reading of the dump
# is a part of its own, so that a test can give it a dump.
NEIGH_EXT_PARSE = """
import struct

SEQ = 1


def neigh_ext_flags(buffers, ifindex, want):
    "The extended flags of the entry of the packed address want on the"
    "device ifindex in the datagrams of a netlink neighbor dump, None"
    "without an entry. Only a dump read whole says either: every byte up"
    "to the end of the dump belongs to a message of this request, each is"
    "a neighbor or the end, none is marked interrupted, the end carries"
    "the status 0 and nothing else, and it is the last message of its"
    "datagram. Everything else ends the program."

    def fail(what):
        raise SystemExit("neighbor dump: " + what)

    ext = None
    for data in buffers:
        if not data:
            fail("empty datagram")
        off = 0
        while off < len(data):
            left = len(data) - off
            if left < 16:
                fail("%d bytes where a netlink header starts" % left)
            length, mtype, flags, seq = struct.unpack_from("=IHHI", data, off)
            if length < 16 or length > left:
                fail("message of length %d in %d bytes" % (length, left))
            if seq != SEQ:
                fail("message of sequence %d" % seq)
            if flags & 0x10:
                fail("interrupted (NLM_F_DUMP_INTR)")
            end = off + length
            if mtype == 3:
                if length < 20:
                    fail("end of the dump without a status")
                if length > 20:
                    fail("end of the dump of length %d" % length)
                status = struct.unpack_from("=i", data, off + 16)[0]
                if status:
                    fail("end of the dump with status %d" % status)
                if end != len(data):
                    fail("%d bytes after the end of the dump" % (len(data) - end))
                return ext
            if mtype == 2 and length >= 20:
                fail("netlink error %d" % struct.unpack_from("=i", data, off + 16))
            if mtype != 28:
                fail("message of type %d" % mtype)
            if length < 28:
                fail("neighbor message of length %d" % length)
            ifi = struct.unpack_from("=i", data, off + 20)[0]
            pos, dst, found = off + 28, None, 0
            while pos < end:
                if end - pos < 4:
                    fail("%d bytes where an attribute starts" % (end - pos))
                alen, atype = struct.unpack_from("=HH", data, pos)
                if alen < 4 or alen > end - pos:
                    fail("attribute of length %d in %d bytes" % (alen, end - pos))
                if atype & 0x3FFF == 1:
                    dst = data[pos + 4 : pos + alen]
                elif atype & 0x3FFF == 15:
                    if alen != 8:
                        fail("extended flags of length %d" % alen)
                    found = struct.unpack_from("=I", data, pos + 4)[0]
                pos += (alen + 3) & ~3
            if ifi == ifindex and dst == want:
                ext = found
            off += (length + 3) & ~3
    fail("no end of the dump")
"""

NEIGH_EXT = (
    NEIGH_EXT_PARSE
    + """
import socket, sys
dev, addr = sys.argv[1:3]
fam = socket.AF_INET6 if ":" in addr else socket.AF_INET
s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
# a read waits this long for the kernel, then the script ends in an error
s.settimeout(10)
s.bind((0, 0))


def datagrams():
    while True:
        data, _, flags, _ = s.recvmsg(65536)
        if flags & socket.MSG_TRUNC:
            raise SystemExit("neighbor dump: datagram cut to the read size")
        yield data


# RTM_GETNEIGH, NLM_F_REQUEST | NLM_F_DUMP, struct ndmsg of the family
s.send(struct.pack("=IHHII", 28, 30, 0x301, SEQ, 0) + struct.pack("=BxxxiHBB", fam, 0, 0, 0, 0))
ext = neigh_ext_flags(datagrams(), socket.if_nametoindex(dev), socket.inet_pton(fam, addr))
print("none" if ext is None else ext)
"""
)

# the extended flag zebra sets on the kernel's entry of a neighbor the ES
# peer backs (NTF_E_MH_PEER_SYNC of include/linux/neighbour.h)
NEIGH_EXT_PEER_SYNC = 0x04

# Write a kernel neighbor entry as a program other than zebra would
# (RTM_NEWNEIGH, create or replace): neigh_write.py <device> <address>
# <MAC> <NUD state> <flags> <extended flags>. Prints the kernel's answer,
# 0 or a negative errno.
NEIGH_WRITE = """
import socket, struct, sys
dev, addr, lladdr = sys.argv[1:4]
state, flags, ext = (int(v, 0) for v in sys.argv[4:7])
fam = socket.AF_INET6 if ":" in addr else socket.AF_INET


def attr(kind, data):
    return struct.pack("=HH", 4 + len(data), kind) + data + bytes(-len(data) % 4)


body = struct.pack("=BxxxiHBB", fam, socket.if_nametoindex(dev), state, flags, 0)
body += attr(1, socket.inet_pton(fam, addr))
body += attr(2, bytes.fromhex(lladdr.replace(":", "")))
body += attr(15, struct.pack("=I", ext))
s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
# a read waits this long for the kernel, then the script ends in an error
s.settimeout(10)
s.bind((0, 0))
# RTM_NEWNEIGH, NLM_F_REQUEST | NLM_F_ACK | NLM_F_REPLACE | NLM_F_CREATE
s.send(struct.pack("=IHHII", 16 + len(body), 28, 0x505, 1, 0) + body)
data = s.recv(65536)
mtype = struct.unpack_from("=H", data, 4)[0]
print(struct.unpack_from("=i", data, 16)[0] if mtype == 2 else "type %d" % mtype)
"""

NUD = {"reachable": 0x02, "stale": 0x04, "permanent": 0x80}
NTF_ROUTER = 0x80

# an entry of the probe's own in hm's namespace, where no zebra reads it
PROBE_IP = "192.0.2.1"
PROBE_MAC = "02:00:00:00:02:01"

probe = {}


def node_script(tgen, node, name, text, args):
    "The output of the script text, kept as name in the log directory, on node."
    script = os.path.join(tgen.logdir, name)
    if not os.path.exists(script):
        with open(script, "w") as f:
            f.write(text)
    return node.cmd_raises("python3 %s %s" % (script, args)).strip()


def neigh_write(tgen, node, dev, ip, mac, nud, router=False, mark=False):
    """Write node's kernel entry of ip on dev with mac in the state nud,
    with the extended flag when mark. The kernel's answer, 0 or -errno."""
    return int(
        node_script(
            tgen,
            node,
            "neigh_write.py",
            NEIGH_WRITE,
            "%s %s %s %d %d %d"
            % (
                dev,
                ip,
                mac,
                NUD[nud],
                NTF_ROUTER if router else 0,
                NEIGH_EXT_PEER_SYNC if mark else 0,
            ),
        )
    )


def kernel_mark_probe(plain, marked, flag):
    """Whether the kernel stores the extended flag, from what a probe saw:
    the kernel's answers to the write of an entry without the flag and
    with it (0 or -errno), and the flag as read back (None without an
    entry). False only for a kernel that says so itself: it refused the
    flag as unknown (EINVAL, after it took the same entry without the
    flag), or it took the write and kept the entry without the flag.
    Every other outcome is a probe that failed and raises. It says
    nothing about the kernel, so it is no reason to skip."""
    if plain != 0:
        raise AssertionError(
            "neighbor flag probe: the write without the flag answered %d" % plain
        )
    if marked == -errno.EINVAL:
        return False
    if marked != 0:
        raise AssertionError(
            "neighbor flag probe: the write with the flag answered %d" % marked
        )
    if flag is None:
        raise AssertionError(
            "neighbor flag probe: no entry after a write the kernel took"
        )
    return flag


def kernel_mark_stored(cache, observe):
    """Whether the kernel stores the extended flag, probed once per cache:
    observe() gives what kernel_mark_probe() takes. Only a verdict is
    kept. A probe that fails raises and leaves the cache empty, so every
    test that asks fails with it."""
    if "stored" not in cache:
        plain, marked, flag = observe()
        stored = kernel_mark_probe(plain, marked, flag)
        cache.update(stored=stored, answer=marked)
    return cache["stored"]


def need_kernel_mark(tgen):
    """Skip unless the kernel keeps the extended flag on a neighbor entry.
    Upstream Linux has the bit since 6.17 (there it is the externally
    validated flag), refuses it as an unknown extended flag from 5.16 to
    6.16 and has no extended flags before. Probed on an entry of its own:
    written without the flag, written with it and read back. A probe that
    fails (kernel_mark_probe()) fails the test, and so does a read that
    fails: neigh_ext.py ends with an error on a dump it did not read
    whole."""

    def observe():
        hm = tgen.gears["hm"]
        try:
            plain = neigh_write(tgen, hm, HM_BOND, PROBE_IP, PROBE_MAC, "permanent")
            marked = neigh_write(
                tgen, hm, HM_BOND, PROBE_IP, PROBE_MAC, "permanent", mark=True
            )
            flag = kernel_peer_sync(tgen, hm, HM_BOND, PROBE_IP)
        finally:
            hm.run("ip neigh del %s dev %s" % (PROBE_IP, HM_BOND))
        logger.info(
            "neighbor flag probe: answers %d and %d, flag read back %s",
            plain,
            marked,
            flag,
        )
        return plain, marked, flag

    if not kernel_mark_stored(probe, observe):
        pytest.skip(
            "the kernel does not store neighbor extended flag 0x%02x (answer %d)"
            % (NEIGH_EXT_PEER_SYNC, probe["answer"])
        )


def kernel_peer_sync(tgen, leaf, dev, ip):
    """Whether leaf's kernel entry of ip on dev has the peer-sync flag, None
    without an entry."""
    out = node_script(tgen, leaf, "neigh_ext.py", NEIGH_EXT, "%s %s" % (dev, ip))
    return None if out == "none" else bool(int(out) & NEIGH_EXT_PEER_SYNC)


def check_peer_sync(tgen, leaf, dev, ip):
    got = kernel_peer_sync(tgen, leaf, dev, ip)
    if got is not True:
        return "%s %s %s: kernel peer-sync flag %s, expected True" % (
            leaf.name,
            dev,
            ip,
            got,
        )
    return None


def sync_installs(leaf, since, ip):
    """How often leaf's zebra had the kernel's entry of ip set after the log
    line since, whatever it wanted there (debug zebra evpn mh neigh logs
    each as "neighbor row of")."""
    return len(
        [
            line
            for line in zebra_log(leaf)[since:]
            if "neighbor row of %s on " % ip in line
        ]
    )


def check_sync_installs(leaf, since, ips, count):
    got = {ip: sync_installs(leaf, since, ip) for ip in ips}
    if any(n != count for n in got.values()):
        return "%s: zebra wrote the entries %s times, expected %d" % (
            leaf.name,
            got,
            count,
        )
    return None


def test_kernel_mark_probe_outcomes():
    """The probe that decides whether the flag tests run, on each outcome,
    without a kernel. Only a kernel that refuses the flag as unknown or
    keeps the entry without it lacks the flag. A write refused for another
    reason, a missing entry and a dump that was not read whole are failed
    probes: they must fail the tests, not skip them, and leave no verdict
    behind."""
    assert kernel_mark_probe(0, 0, True) is True
    assert kernel_mark_probe(0, -errno.EINVAL, False) is False
    assert kernel_mark_probe(0, 0, False) is False
    for plain, marked, flag in (
        (-errno.EPERM, -errno.EPERM, None),
        (-errno.EINVAL, -errno.EINVAL, None),
        (0, -errno.EPERM, False),
        (0, 0, None),
    ):
        with pytest.raises(AssertionError):
            kernel_mark_probe(plain, marked, flag)
        cache = {}
        with pytest.raises(AssertionError):
            kernel_mark_stored(cache, lambda: (plain, marked, flag))
        assert cache == {}

    # a verdict is kept, and the kernel is not asked again
    cache = {}
    assert kernel_mark_stored(cache, lambda: (0, -errno.EINVAL, False)) is False
    assert kernel_mark_stored(cache, None) is False
    assert cache == {"stored": False, "answer": -errno.EINVAL}

    # the read of neigh_ext.py on dumps built here, for device 7 and the
    # probe's address
    scope = {}
    exec(NEIGH_EXT_PARSE, scope)  # pylint: disable=W0122
    read = scope["neigh_ext_flags"]

    def attr(kind, data):
        return struct.pack("=HH", 4 + len(data), kind) + data

    def message(kind, payload, flags=0, seq=1):
        return struct.pack("=IHHII", 16 + len(payload), kind, flags, seq, 0) + payload

    def neighbor(ext, flags=0, tail=b""):
        body = struct.pack("=BxxxiHBB", socket.AF_INET, 7, NUD["permanent"], 0, 0)
        body += attr(1, dst)
        if ext is not None:
            body += attr(15, struct.pack("=I", ext))
        return message(28, body + tail, flags)

    def done(status=0, flags=0):
        return message(3, struct.pack("=i", status), flags)

    dst = socket.inet_aton(PROBE_IP)
    with_flag, without = neighbor(NEIGH_EXT_PEER_SYNC), neighbor(None)
    assert read([with_flag + done()], 7, dst) == NEIGH_EXT_PEER_SYNC
    assert read([with_flag, done()], 7, dst) == NEIGH_EXT_PEER_SYNC
    assert read([without + done()], 7, dst) == 0
    assert read([neighbor(0), done()], 7, dst) == 0
    assert read([with_flag + done()], 8, dst) is None
    assert read([done()], 7, dst) is None

    # Each of these has the entry without the flag and is no whole dump.
    # Read as "the kernel kept the entry without the flag", it would skip
    # the flag tests.
    broken = {
        "end with an error status": [without, done(-errno.EINTR)],
        "interrupted, with_flag on the entry": [neighbor(None, flags=0x10), done()],
        "interrupted, with_flag on the end": [without, done(flags=0x10)],
        "datagram shorter than a header": [without, b"\0" * 8, done()],
        "bytes after the last message": [without + b"\0" * 8, done()],
        "empty datagram": [without, b"", done()],
        "no end": [without],
        "end without a status": [without, message(3, b"")],
        "netlink error": [without, message(2, struct.pack("=i", -errno.EPERM))],
        "netlink error first": [message(2, struct.pack("=i", -errno.EPERM))],
        "message longer than its datagram": [without[:20], done()],
        "message shorter than a header": [struct.pack("=IHHII", 8, 28, 0, 1, 0)],
        "neighbor without its fixed part": [message(28, b"\0" * 8), done()],
        "attribute longer than its message": [
            neighbor(None, tail=struct.pack("=HH", 12, 15)),
            done(),
        ],
        "attribute shorter than its header": [
            neighbor(None, tail=struct.pack("=HH", 2, 15)),
            done(),
        ],
        "bytes after the last attribute": [neighbor(None, tail=b"\0\0"), done()],
        "extended flags of another size": [
            neighbor(None, tail=attr(15, b"\4\0")),
            done(),
        ],
        "another message type": [without, message(16, b"\0" * 16), done()],
        "another request's answer": [without, message(3, struct.pack("=i", 0), seq=2)],
        "bytes inside the end": [without, message(3, struct.pack("=ii", 0, 0))],
        "bytes after the end": [without, done() + b"\0" * 4],
        "a message after the end": [without, done() + with_flag],
    }
    for name, dump in broken.items():
        cache = {}
        with pytest.raises(SystemExit):
            kernel_mark_stored(
                cache,
                lambda: (0, 0, bool(read(dump, 7, dst) & NEIGH_EXT_PEER_SYNC)),
            )
            pytest.fail("a dump with %s gave a verdict" % name)
        assert cache == {}, name


def test_kernel_peer_sync_flag_repaired():
    """Both leaves have hm locally active, so leaf1's entries of hm are
    backed by the ES peer and its kernel entries carry the peer-sync flag.
    The kernel's entries lose only that flag (the same MAC, state and R
    written again without it): zebra writes each entry again with the
    flag, once, and the kernel's notification of that write changes
    nothing more. Skipped on a kernel that cannot store the flag."""
    tgen = _tgen()
    need_kernel_mark(tgen)
    two_sources(tgen, _kernel_peer_sync_flag_repaired)


def _kernel_peer_sync_flag_repaired(tgen, leaf1, leaf2, dev):
    ips = (HM_IP, HM_IP6)
    for ip in ips:
        expect(check_peer_sync, tgen, leaf1, dev, ip)
    since = len(zebra_log(leaf1))
    for ip in ips:
        entry = json.loads(leaf1.cmd_raises("ip -j neigh show %s dev %s" % (ip, dev)))
        nud = entry[0]["state"][0].lower()
        leaf1.cmd_raises(
            "ip neigh change %s dev %s lladdr %s nud %s" % (ip, dev, HM_MAC, nud)
        )
        assert kernel_router(leaf1, ip) is False
    for ip in ips:
        expect(check_peer_sync, tgen, leaf1, dev, ip)
    # one write per entry repaired it, and the kernel's echo starts no other
    holds(check_sync_installs, leaf1, since, ips, 1, seconds=3)
    for ip in ips:
        assert check_peer_sync(tgen, leaf1, dev, ip) is None
        assert check_zebra_host(leaf1, ES_VNI, ip, active=True) is None
    check_state()


def check_marks(tgen, leaf, dev, ips, mark, since, writes):
    """leaf's kernel entries of ips on dev have the extended flag as mark
    says, and zebra wrote each entry writes times after the log line
    since."""
    for ip in ips:
        got = kernel_peer_sync(tgen, leaf, dev, ip)
        if got is not mark:
            return "%s %s %s: kernel flag %s, expected %s" % (
                leaf.name,
                dev,
                ip,
                got,
                mark,
            )
    return check_sync_installs(leaf, since, ips, writes)


def check_marks_read(leaf, since, ips):
    """leaf's zebra read a kernel entry with the extended flag for each of
    ips after the log line since (debug zebra vxlan logs the flag of each
    entry it reads as "peer_sync")."""
    log = zebra_log(leaf)[since:]
    for ip in ips:
        seen = r"neighbor %s on \S+, L2-VNI \d+: MAC .* peer_sync" % re.escape(ip)
        if not any(re.search(seen, line) for line in log):
            return "%s: zebra has not read a marked entry of %s" % (leaf.name, ip)
    return None


def rr_session(leaf, up):
    """leaf's session to the route reflector shut down, or not (up: the
    neighbor's admin-state unset, enable)."""
    rr = LEAF_LO["spine"]
    if up:
        edit_ok(leaf, "remove", BGP + "/neighbor[address='%s']/admin-state" % rr)
    else:
        bgp_edit(leaf.name, {"neighbor": [{"address": rr, "admin-state": "disable"}]})


def test_kernel_peer_sync_flag_cleared_without_peer():
    """The same entries of leaf1, and leaf2's routes are withdrawn (its
    session to the route reflector is shut down): no ES peer backs leaf1's
    entries any more. Once the hold time of a peer's entry is over, zebra
    writes each of the kernel's entries without its mark, once, and they
    stay hm's, locally active. Skipped on a kernel that cannot store the
    flag."""
    tgen = _tgen()
    need_kernel_mark(tgen)
    two_sources(tgen, _kernel_peer_sync_flag_cleared)


def _kernel_peer_sync_flag_cleared(tgen, leaf1, leaf2, dev):
    ips = (HM_IP, HM_IP6)
    for ip in ips:
        expect(check_peer_sync, tgen, leaf1, dev, ip)
    # an entry the peer no longer backs is held 1 s, not 18 minutes
    config(leaf1, "configure terminal\nevpn mh neigh-holdtime 1\n")
    try:
        since = len(zebra_log(leaf1))
        rr_session(leaf2, False)
        for ip in ips:
            expect(check_marks, tgen, leaf1, dev, (ip,), False, since, 1, count=60)
        for ip in ips:
            assert check_zebra_host(leaf1, ES_VNI, ip, active=True) is None
        # the kernel's echo of the write without the mark starts no other
        holds(check_marks, tgen, leaf1, dev, ips, False, since, 1, seconds=3)
    finally:
        rr_session(leaf2, True)
        config(leaf1, "configure terminal\nno evpn mh neigh-holdtime 1\n")
    expect(check_bgp_up, tgen, count=60)
    expect(check_es_both, tgen, count=60)


def test_kernel_mark_of_another_writer_kept():
    """h1 is single-homed on leaf1 in VLAN 200: no ES peer backs leaf1's
    entries of it, so zebra keeps no mark on them. Another program marks
    the kernel's entries (the same MAC, state and R written again with the
    extended flag): zebra reads the marked entries, the mark stays and
    zebra writes neither entry. The entries then go stale with the mark, a
    change of the neighbor that zebra takes up: the mark stays and zebra
    still writes neither. h1's port leaves the bridge again afterwards.
    Skipped on a kernel that cannot store the flag."""
    tgen = _tgen()
    need_kernel_mark(tgen)
    leaf1, h1 = tgen.gears["leaf1"], tgen.gears["h1"]
    host = HOSTS["h1"]
    vni = host["vni"]
    dev = "vlan%d" % vni
    ips = (host["ip"], host["ip6"])
    mac = h1.cmd_raises("cat /sys/class/net/h1-eth0/address").strip()
    # the entries stay REACHABLE until the test makes them stale
    topotest.neigh_reachable_time(leaf1, ms=600000, devs=[dev])
    access_port(leaf1, host["port"], vni)
    try:
        for gw in (vip(vni), vip6(vni)):
            expect(ping, h1, gw)
        for ip in ips:
            expect(leaf_ping, leaf1, ip)
            expect(check_zebra_host, leaf1, vni, ip, mac=mac, active=True)
        since = len(zebra_log(leaf1))
        assert check_marks(tgen, leaf1, dev, ips, False, since, 0) is None
        for nud, active in (("reachable", True), ("stale", False)):
            read_since = len(zebra_log(leaf1))
            for ip in ips:
                out = leaf1.cmd_raises("ip -j neigh show %s dev %s" % (ip, dev))
                router = "router" in json.loads(out)[0]
                answer = neigh_write(
                    tgen, leaf1, dev, ip, mac, nud, router=router, mark=True
                )
                assert answer == 0, "%s %s: the kernel answers %d" % (dev, ip, answer)
            expect(check_marks_read, leaf1, read_since, ips)
            for ip in ips:
                expect(check_zebra_host, leaf1, vni, ip, mac=mac, active=active)
            holds(check_marks, tgen, leaf1, dev, ips, True, since, 0, seconds=3)
    finally:
        leaf1.cmd_raises("ip link set %s nomaster" % host["port"])
        for ip in ips:
            leaf1.run("ip neigh del %s dev %s" % (ip, dev))
        topotest.neigh_reachable_time(leaf1, devs=[dev])
    # h1's routes are withdrawn: the leaves send what they sent before
    check_state()


def segment_lost(tgen, leaf, unconfigured=False):
    """leaf has lost the segment (its ES configuration too when
    unconfigured), the peer has it with no ES peer."""
    state["es"].discard(leaf)
    if unconfigured:
        state["es_cfg"].discard(leaf)
    expect(check_es, tgen.gears[peer_of(leaf)], peer=False, count=60)
    check_state()


def segment_back(tgen, leaf):
    "leaf has the segment back, and so is everything it sends."
    state["es"].add(leaf)
    state["es_cfg"].add(leaf)
    expect(check_es_both, tgen, count=60)
    expect(check_es_rd, leaf)
    check_state()


def test_member_down():
    """leaf1's ES member goes down: leaf1 withdraws its ES route and its
    Ethernet A-D per ES route and keeps the per EVI route, nothing else
    changes. The member back up brings them back."""
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]
    leaf1.cmd_raises("ip link set %s down" % LEAF_MEMBER["leaf1"])
    segment_lost(tgen, "leaf1")
    leaf1.cmd_raises("ip link set %s up" % LEAF_MEMBER["leaf1"])
    segment_back(tgen, "leaf1")


def test_bond_down():
    "The same with leaf2's ES bond down, its member up."
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    leaf2.cmd_raises("ip link set %s down" % ES_IF)
    segment_lost(tgen, "leaf2")
    leaf2.cmd_raises("ip link set %s up" % ES_IF)
    segment_back(tgen, "leaf2")


def test_es_config_removed():
    """leaf1's ES configuration is removed: leaf1 withdraws its ES route
    and both Ethernet A-D routes. Configured again, it sends them again
    with an RD that follows RFC 7432 8.1.1."""
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]
    es_config(leaf1, False)
    segment_lost(tgen, "leaf1", unconfigured=True)
    es_config(leaf1, True)
    segment_back(tgen, "leaf1")


def test_irb_mode1():
    """Both VNIs re-laid out to mode 1 (the anycast set on the SVI): the
    IRB routes are those of mode 1, with ESI 0, the ES routes are
    unchanged."""
    tgen = _tgen()
    for leaf in LEAVES:
        put_services(tgen.gears[leaf], mode_services(1, leaf))
    for leaf in LEAVES:
        for vni in VNIS:
            mode2_to_mode1_kernel(tgen.gears[leaf], vni)
    state["mode"] = 1
    check_state()


NEW_RID = "10.10.10.11"


def check_rds_follow(leaf, rid):
    """Every auto RD of leaf, those of its MAC-VRFs and of its ES routes,
    is type 1 of the router ID rid."""
    rds = [("vni %d" % vni, rd_of(leaf, vni)) for vni in VNIS]
    rds.append(("ES", es_rd(leaf)))
    for what, rd in rds:
        if not rd.startswith(rid + ":"):
            return "%s: %s RD %s is not of the router ID %s" % (leaf, what, rd, rid)
    return None


def test_router_id_change():
    """leaf1's router ID changes to 10.10.10.11: every RD leaf1 sends, those
    of the MAC-VRFs and of the ES routes, takes it (RFC 7432 7.9, 8.1.1 and
    8.2.1, with the router ID the fork puts in every EVPN auto RD), and
    leaf1 sends exactly its routes under the new RDs. The old router ID
    back brings the old RDs back. The wire is checked first: leaf1 sends
    exactly its routes under the RDs bgpd holds, the old ones withdrawn."""
    _tgen()
    for rid in (NEW_RID, LEAF_LO["leaf1"]):
        bgp_edit("leaf1", {"router-id": rid})
        expect(check_session, "leaf1", count=60)
        check_state()
        expect(check_rds_follow, "leaf1", rid)


def check_attachment(leaf, vni, kinds):
    """bgpd of leaf has the ES in vni as an ES-EVI of exactly kinds
    (["local"], ["remote"] or both)."""
    out = (
        get_topogen()
        .gears[leaf]
        .vtysh_cmd("show bgp l2vpn evpn es-evi vni %d json" % vni, isjson=True)
    )
    entries = [e for e in out if e.get("esi") == ESI] if isinstance(out, list) else []
    if len(entries) != 1 or sorted(entries[0].get("type", [])) != sorted(kinds):
        return "%s vni %d: ES-EVIs %s, expected %s" % (leaf, vni, out, kinds)
    return None


def test_router_id_change_with_a_peer_only_attachment():
    """leaf2 attaches the segment to VNI 200 as well (hostbond1 also in
    VLAN 200, tagged), leaf1 does not: leaf2 sends a per EVI route for VNI
    200 and VNI 200's Route Target on its per ES route, and leaf1 has VNI
    200's attachment as remote only. A router ID change of leaf1 makes it
    originate all its routes again: it still sends a per EVI route for VNI
    100 only. leaf2's attachment is not leaf1's, a per EVI route of leaf1
    for VNI 200 would draw VNI 200's traffic for the segment to a PE that
    cannot deliver it there (RFC 7432 8.4). The old router ID back, and
    leaf2's VLAN 200 off the segment again."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    leaf2.cmd_raises("bridge vlan add vid 200 dev %s" % ES_IF)
    state["es_vnis"]["leaf2"] = (ES_VNI, 200)
    expect(check_attachment, "leaf2", 200, ["local"])
    expect(check_attachment, "leaf1", 200, ["remote"])
    check_state()
    for rid in (NEW_RID, LEAF_LO["leaf1"]):
        bgp_edit("leaf1", {"router-id": rid})
        expect(check_session, "leaf1", count=60)
        check_state()
        expect(check_rds_follow, "leaf1", rid)
    leaf2.cmd_raises("bridge vlan del vid 200 dev %s" % ES_IF)
    state["es_vnis"]["leaf2"] = (ES_VNI,)
    check_state()


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
