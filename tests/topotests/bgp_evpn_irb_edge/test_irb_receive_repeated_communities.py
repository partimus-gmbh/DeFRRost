#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
EVPN extended communities a route carries once, received several times on
one route.

Layout and injector as in irb_receive_common.py: ExaBGP 6 at 10.20.1.9 in
the spine's namespace, an iBGP neighbor of leaf2 only, sends hand-built
routes, the communities of a list in the order given.

- DF Election (RFC 8584 2.2): "Only one DF Election Extended Community
  can be sent along with an ES route", and "the presence of multiple DF
  Election Extended Communities (in the same route) MUST be interpreted
  by a receiving PE as an indication of the default DF election algorithm
  on the sending PE -- that is, DF Alg 0 and no DF election
  capabilities." Two equal ones are several too. The route itself keeps
  the communities as received, and a route reflector sends them on as
  received: leaf1 and the spine reflect the injector's ES route to
  leaf2. A reflector that merges two paths of the route into one
  attribute (bgp bestpath as-path multipath-relax as-set) sends the
  selected path's DF Election communities with their number. leaf2's ES
  1 (es_bond()) gets an ES peer at 10.20.1.9 from an injected ES route.
  zebra implements only the preference algorithm, so an ES peer on
  algorithm 0 makes leaf2 non-DF on the segment, as a peer without any
  DF Election community does.
- MAC Mobility (RFC 7432 7.7 and 15): the RFC says nothing about several
  on one route. The first on the wire counts, as RFC 9047 3.2 and RFC
  9135 8.1 say for their communities, and the others are neither stored
  nor propagated. bgpd warns, once per
  UPDATE with the peer and the UPDATE's prefixes, at most once a minute
  per peer, and the next warning says how many such UPDATEs it left out.
- ARP/ND (RFC 9047 3.2): a receiver reads the first one on the wire. A
  reflector that merges two paths of a MAC/IP route into one attribute
  sends the selected path's ARP/ND community alone: with the other
  path's next to it the downstream PE would read whichever sorts first.
"""

import re
import time

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import evpn_wire as wire
from lib import exabgp6_peer, topotest
from lib.topogen import get_topogen

from irb_edge_common import (
    ROOT,
    check_vteps,
    config,
    edit_ok,
    expect,
    holds,
    start,
    std_services,
    stop_checked,
    zebra_mac,
    zebra_neigh,
)
from irb_receive_common import (
    ESI,
    EXABGP6,
    INJ_IP,
    INJ_RD,
    check_fdb_remote,
    check_injected,
    dataplane,
    ensure_es,
    inject,
    reload_injector,
    route,
    stop_injector,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.mgmtd,
    pytest.mark.skip(
        reason="not converted to the model yet: the EVPN files of leaf1, leaf2 and spine, and the run-time text of the modules"
    ),
]

# RFC 8584 3: DF Election algorithms
DF_ALG_DEFAULT = 0
DF_ALG_PREF = 2
# RFC 7432 7.6: the six high-order octets of ES 1's ESI value
ES1_IMPORT = "44:38:39:ff:ff:01"
# leaf1's address on the injector's subnet
LEAF1_IP = "10.20.1.1"
# a second ExaBGP in the spine's namespace that records what leaf1
# reflects
RECORDER_IP = "10.20.1.8"
# next hop and ES peer of the reflected routes: an address of no node, the
# spine drops a route whose next hop is its own (the injector's is)
RR_VTEP = "10.20.1.10"


# its run-time configuration is classic BGP text
CLASSIC_BGPD = True


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    if not os.path.exists(EXABGP6):
        pytest.skip("ExaBGP 6 is not installed in /opt/exabgp6")
    tgen = start(mod, dataplane)
    tgen.gears["spine"].cmd_raises("ip addr add %s/24 dev spine-eth0" % INJ_IP)


def teardown_module(_mod):
    stop_injector()
    stop_checked(get_topogen())


def _tgen():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


def es_route(dfs, vtep=INJ_IP):
    """The injector's ES route of ES 1 with DF Election communities dfs,
    of the ES peer vtep."""
    return {
        "type": 4,
        "rd": INJ_RD % 5,
        "esi": ESI[1],
        "ip": vtep,
        "es_import": ES1_IMPORT,
        "df": dfs,
        "nexthop": vtep,
    }


def ead_routes(vtep=INJ_IP):
    """The injector's Ethernet A-D routes of ES 1, per ES and per EVI in
    VNI 100: bgpd hands an ES peer to zebra only with both
    (bgp_evpn_es_vtep_re_eval_active(), BGP_EVPN_EVI_VTEP_EAD)."""
    return [
        {
            "type": 1,
            "rd": INJ_RD % 5,
            "esi": ESI[1],
            "etag": 4294967295,
            "vni": 0,
            "rt": "65000:100",
            "nexthop": vtep,
        },
        {
            "type": 1,
            "rd": INJ_RD % 100,
            "esi": ESI[1],
            "etag": 0,
            "vni": 100,
            "rt": "65000:100",
            "nexthop": vtep,
        },
    ]


def es_vtep(out, key, vtep):
    "The entry of vtep in the vteps of an ES's json, or None."
    for v in out.get("vteps", []):
        if v.get(key) == vtep:
            return v
    return None


def check_es_peer(leaf, alg, pref, vtep=INJ_IP):
    """leaf's bgpd and zebra have the injector (ES peer vtep) as ES peer of
    ES 1 with its ES route, DF algorithm alg and preference pref."""
    want = {"dfAlgorithm": alg, "dfPreference": pref}
    out = leaf.vtysh_cmd("show bgp l2vpn evpn es %s json" % ESI[1], isjson=True)
    v = es_vtep(out, "vtep_ip", vtep)
    if not v or "esr" not in v.get("flags", []):
        return "%s bgpd ES 1: no ES route of %s: %s" % (leaf.name, vtep, out)
    have = {k: v.get(k) for k in want}
    if have != want:
        return "%s bgpd ES 1 peer %s: %s, expected %s" % (
            leaf.name,
            vtep,
            have,
            want,
        )
    out = leaf.vtysh_cmd("show evpn es %s json" % ESI[1], isjson=True)
    v = es_vtep(out, "vtep", vtep)
    have = {k: (v or {}).get(k) for k in want}
    if have != want:
        return "%s zebra ES 1 peer %s: %s, expected %s" % (
            leaf.name,
            vtep,
            have,
            want,
        )
    return None


def check_es_peer_without_es_route(leaf):
    """leaf's bgpd and zebra have the injector as ES peer of ES 1 from its
    Ethernet A-D routes alone: no ES route, so no DF algorithm in zebra."""
    out = leaf.vtysh_cmd("show bgp l2vpn evpn es %s json" % ESI[1], isjson=True)
    v = es_vtep(out, "vtep_ip", INJ_IP)
    if not v or "active" not in v.get("flags", []) or "esr" in v.get("flags", []):
        return "%s bgpd ES 1: expected %s active without ES route: %s" % (
            leaf.name,
            INJ_IP,
            out,
        )
    out = leaf.vtysh_cmd("show evpn es %s json" % ESI[1], isjson=True)
    v = es_vtep(out, "vtep", INJ_IP)
    if not v or "dfAlgorithm" in v:
        return "%s zebra ES 1: expected %s without ES route: %s" % (
            leaf.name,
            INJ_IP,
            out,
        )
    return None


def check_df(leaf, df):
    "zebra on leaf is DF of ES 1 when df, else non-DF."
    out = leaf.vtysh_cmd("show evpn es %s json" % ESI[1], isjson=True)
    flags = out.get("flags", [])
    if ("df" in flags) != df or ("nonDF" in flags) == df:
        return "%s ES 1 flags %s, expected %s" % (
            leaf.name,
            flags,
            "df" if df else "nonDF",
        )
    return None


def check_path_dfs(leaf, n):
    "leaf's path of the injected ES route carries n DF Election communities."
    rd = INJ_RD % 5
    out = leaf.vtysh_cmd("show bgp l2vpn evpn route rd %s json" % rd, isjson=True)
    table = out.get(rd, out)
    for prefix, r in table.items():
        if not isinstance(r, dict) or not prefix.startswith("[4]"):
            continue
        for path in r.get("paths", []):
            path = path[0] if isinstance(path, list) else path
            ecs = path.get("extendedCommunity", {}).get("string", "")
            if ecs.count("DF: ") != n:
                return "%s: ES route carries %d DF Election communities: %s" % (
                    leaf.name,
                    ecs.count("DF: "),
                    ecs,
                )
            return None
    return "%s: no ES route under %s" % (leaf.name, rd)


#
# tests
#


def test_evpn_convergence():
    """Both leaves see each other as remote VTEP and take the standard
    sets, leaf2 has ES 1 local and ready."""
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)
    for name in ("leaf1", "leaf2"):
        edit_ok(tgen.gears[name], "merge", ROOT, std_services(name))
    ensure_es(tgen)


def test_one_df_election():
    """One DF Election community: the ES peer uses the preference algorithm
    with its preference 100, below leaf2's 32767, so leaf2 stays DF.
    Precondition of the tests below, the same on either reading of
    several."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    inject(tgen, ead_routes() + [es_route([[DF_ALG_PREF, 100]])])
    expect(check_es_peer, leaf2, "preference", 100, count=60)
    expect(check_df, leaf2, True, count=60)


def test_several_df_elections():
    """Two DF Election communities, the first with preference 200 and the
    second with 100: algorithm 0 without preference (RFC 8584 2.2), the
    route keeps both communities, and leaf2 is non-DF (no algorithm 0 in
    zebra)."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    inject(tgen, ead_routes() + [es_route([[DF_ALG_PREF, 200], [DF_ALG_PREF, 100]])])
    expect(check_path_dfs, leaf2, 2)
    expect(check_es_peer, leaf2, "service-carving", 0, count=60)
    expect(check_df, leaf2, False, count=60)


def test_equal_df_elections():
    """The same DF Election community twice is several too: algorithm 0
    without preference, leaf2 non-DF. One community again: preference
    100, leaf2 DF."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    inject(tgen, ead_routes() + [es_route([[DF_ALG_PREF, 300], [DF_ALG_PREF, 300]])])
    expect(check_es_peer, leaf2, "service-carving", 0, count=60)
    expect(check_df, leaf2, False, count=60)

    inject(tgen, ead_routes() + [es_route([[DF_ALG_PREF, 100]])])
    expect(check_es_peer, leaf2, "preference", 100, count=60)
    expect(check_df, leaf2, True, count=60)


def reflector_peers(tgen, injectors=(INJ_IP,), tag="rr"):
    """Injectors at the addresses injectors and the recorder at
    RECORDER_IP as route reflector clients of leaf1, each an ExaBGP in the
    spine's namespace, their files named after tag. The injectors
    announce routes to leaf1 only. leaf1 reflects them to the recorder and
    to the spine, the spine to leaf2."""
    spine, leaf1 = tgen.gears["spine"], tgen.gears["leaf1"]
    for ip in injectors + (RECORDER_IP,):
        if ip != INJ_IP:
            spine.cmd_raises("ip addr replace %s/24 dev spine-eth0" % ip)
    lines = ["configure terminal", "router bgp 65000"]
    for ip in injectors + (RECORDER_IP,):
        lines += [
            " neighbor %s remote-as 65000" % ip,
            " neighbor %s passive" % ip,
            " neighbor %s timers %d %d"
            % (ip, exabgp6_peer.KEEPALIVE, exabgp6_peer.HOLD),
        ]
    lines.append(" address-family l2vpn evpn")
    for ip in injectors + (RECORDER_IP,):
        lines += [
            "  neighbor %s activate" % ip,
            "  neighbor %s route-reflector-client" % ip,
        ]
    config(leaf1, "\n".join(lines))
    peers = [
        exabgp6_peer.Peer(
            spine, tgen.logdir, "exabgp6-%s-inject%d" % (tag, i), ip, [LEAF1_IP]
        )
        for i, ip in enumerate(injectors)
    ]
    recorder = exabgp6_peer.Peer(
        spine, tgen.logdir, "exabgp6-%s-record" % tag, RECORDER_IP, [LEAF1_IP]
    )
    return peers, recorder


def check_reflected_dfs(recorder, n):
    """leaf1 reflects the injector's ES route of ES 1 to the recorder with
    n DF Election communities on the wire."""
    err = recorder.running()
    if err:
        return err
    found = [
        r
        for r in recorder.rib(LEAF1_IP).values()
        if r["type"] == wire.ES and r["esi"] == ESI[1] and r["originator"] == RR_VTEP
    ]
    if not found:
        return "leaf1 reflects no ES route of %s" % RR_VTEP
    ecs = wire.ext_communities(found[0]["attrs"][wire.EXT_COMMUNITIES][1])
    dfs = [ec.hex() for ec in ecs if wire.ec_kind(ec) == wire.DF_ELECTION]
    if len(dfs) != n:
        return "leaf1 reflects the ES route with DF Election %s, expected %d" % (
            dfs,
            n,
        )
    return None


def test_equal_df_elections_reflected():
    """The same DF Election community twice, through two route
    reflectors, leaf1 (the injector its client) and the spine: leaf1
    sends the ES route on with both (RFC 8584 2.2 gives the number a
    meaning, so a reflector must keep it), leaf2 has it from the spine
    with both, reads algorithm 0 without preference and is non-DF. One
    community again: leaf1 sends one, leaf2 reads preference 100 and is
    DF."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    stop_injector()
    (injector,), recorder = reflector_peers(tgen)
    try:
        recorder.start()
        injector.start(
            ead_routes(RR_VTEP)
            + [es_route([[DF_ALG_PREF, 300], [DF_ALG_PREF, 300]], RR_VTEP)]
        )
        expect(check_reflected_dfs, recorder, 2, count=60)
        expect(check_path_dfs, leaf2, 2, count=60)
        expect(check_es_peer, leaf2, "service-carving", 0, RR_VTEP, count=60)
        expect(check_df, leaf2, False, count=60)

        injector.start(ead_routes(RR_VTEP) + [es_route([[DF_ALG_PREF, 100]], RR_VTEP)])
        expect(check_reflected_dfs, recorder, 1, count=60)
        expect(check_path_dfs, leaf2, 1, count=60)
        expect(check_es_peer, leaf2, "preference", 100, RR_VTEP, count=60)
        expect(check_df, leaf2, True, count=60)
    finally:
        injector.stop()
        recorder.stop()


# a second injector, a route reflector client of leaf1 like the first
INJ2_IP = "10.20.1.7"


def check_es_multipath(leaf, n):
    """leaf has two paths of the reflected ES route of ES 1, one selected
    and the other a multipath, each with n DF Election communities."""
    rd = INJ_RD % 5
    out = leaf.vtysh_cmd("show bgp l2vpn evpn route rd %s json" % rd, isjson=True)
    table = out.get(rd, out)
    for prefix, r in table.items():
        if not isinstance(r, dict) or not prefix.startswith("[4]"):
            continue
        paths = [p[0] if isinstance(p, list) else p for p in r.get("paths", [])]
        kinds = sorted(
            "best" if p.get("bestpath") else "multipath" if p.get("multipath") else "-"
            for p in paths
        )
        dfs = [
            p.get("extendedCommunity", {}).get("string", "").count("DF: ")
            for p in paths
        ]
        if kinds != ["best", "multipath"] or dfs != [n, n]:
            return "%s: ES route paths %s with DF Election counts %s" % (
                leaf.name,
                kinds,
                dfs,
            )
        return None
    return "%s: no ES route under %s" % (leaf.name, rd)


def test_equal_df_elections_multipath():
    """bgp bestpath as-path multipath-relax as-set on leaf1 and two
    injectors that send the same ES route: leaf1 selects one path and
    takes the other as multipath, and reflects the attribute it builds of
    both. The DF Election communities in it are those of the selected
    path with their number: two equal ones on both paths go out as two,
    leaf2 reads algorithm 0 without preference and is non-DF. One on each
    path (preference 100) goes out as one, not as two summed across the
    paths: leaf2 reads preference 100 and is DF."""
    tgen = _tgen()
    leaf1, leaf2 = tgen.gears["leaf1"], tgen.gears["leaf2"]
    stop_injector()
    config(
        leaf1,
        "configure terminal\nrouter bgp 65000\n"
        " bgp bestpath as-path multipath-relax as-set",
    )
    injectors, recorder = reflector_peers(tgen, (INJ_IP, INJ2_IP), "mp")
    try:
        recorder.start()
        cases = (
            ([[DF_ALG_PREF, 300], [DF_ALG_PREF, 300]], "service-carving", 0, False),
            ([[DF_ALG_PREF, 100]], "preference", 100, True),
        )
        for dfs, alg, pref, df in cases:
            for injector in injectors:
                injector.start(ead_routes(RR_VTEP) + [es_route(dfs, RR_VTEP)])
            expect(check_es_multipath, leaf1, len(dfs), count=60)
            expect(check_reflected_dfs, recorder, len(dfs), count=60)
            expect(check_path_dfs, leaf2, len(dfs), count=60)
            expect(check_es_peer, leaf2, alg, pref, RR_VTEP, count=60)
            expect(check_df, leaf2, df, count=60)
    finally:
        for peer_ in injectors + [recorder]:
            peer_.stop()
        config(
            leaf1,
            "configure terminal\nrouter bgp 65000\n"
            " no bgp bestpath as-path multipath-relax",
        )


# the MAC/IP route both injectors send, in bridge domain 200
MP_MAC, MP_IP = "02:aa:00:00:08:01", "2001:db8:200::a1"


def nd_route(flags):
    "The injectors' MAC/IP route with one ARP/ND community of flags."
    r = route(MP_MAC, MP_IP, vni=200, static=False)
    r["nexthop"] = RR_VTEP
    r["arp_nd"] = [flags]
    return r


def check_nd_multipath(leaf, selected):
    """leaf has two paths of the injectors' MAC/IP route, one selected and
    the other a multipath. selected (a list) gets the selected path's
    peer."""
    rd = INJ_RD % 200
    out = leaf.vtysh_cmd("show bgp l2vpn evpn route rd %s json" % rd, isjson=True)
    table = out.get(rd, out)
    for prefix, r in table.items():
        if not isinstance(r, dict) or MP_MAC not in prefix or MP_IP not in prefix:
            continue
        paths = [p[0] if isinstance(p, list) else p for p in r.get("paths", [])]
        kinds = sorted(
            "best" if p.get("bestpath") else "multipath" if p.get("multipath") else "-"
            for p in paths
        )
        if kinds != ["best", "multipath"]:
            return "%s: MAC/IP route paths %s" % (leaf.name, kinds)
        best = [p for p in paths if p.get("bestpath")][0]
        selected[:] = [best.get("peer", {}).get("peerId")]
        return None
    return "%s: no route of %s %s under %s" % (leaf.name, MP_MAC, MP_IP, rd)


def check_reflected_nd(recorder, flags):
    """leaf1 reflects the injectors' MAC/IP route to the recorder with
    exactly one ARP/ND community on the wire, of flags."""
    err = recorder.running()
    if err:
        return err
    found = [
        r
        for r in recorder.rib(LEAF1_IP).values()
        if r["type"] == wire.MACIP and r["mac"] == MP_MAC and r.get("ip") == MP_IP
    ]
    if not found:
        return "leaf1 reflects no route of %s %s" % (MP_MAC, MP_IP)
    ecs = wire.ext_communities(found[0]["attrs"][wire.EXT_COMMUNITIES][1])
    nds = [ec[2] for ec in ecs if ec[:2] == bytes([0x06, 0x08])]
    if nds != [flags]:
        return "leaf1 reflects the route with the ARP/ND flags %s, expected %s" % (
            [hex(f) for f in nds],
            [hex(flags)],
        )
    return None


def check_peer_router(leaf, router):
    "zebra on leaf has the peer's binding of MP_IP, a router when router."
    n = zebra_neigh(leaf, 200, MP_IP) or {}
    if (
        n.get("type") != "remote"
        or n.get("mac") != MP_MAC
        or bool(n.get("routerFlag")) != router
    ):
        return "%s vni 200 %s: %s, expected the peer's with routerFlag %s" % (
            leaf.name,
            MP_IP,
            n,
            router,
        )
    return None


def test_opposing_arp_nd_multipath():
    """The multipath reflector of test_equal_df_elections_multipath, and
    two injectors that send the same IPv6 MAC/IP route, each with one
    ARP/ND community: one with R and O, the other with O alone. leaf1
    reflects the route with one ARP/ND community, the selected path's,
    and leaf2 reads the selected path's R for its neighbor. Then the
    injectors swap their communities, so whichever path leaf1 selects,
    its community is once the one that sorts last."""
    tgen = _tgen()
    leaf1, leaf2 = tgen.gears["leaf1"], tgen.gears["leaf2"]
    stop_injector()
    config(
        leaf1,
        "configure terminal\nrouter bgp 65000\n"
        " bgp bestpath as-path multipath-relax as-set",
    )
    addrs = (INJ_IP, INJ2_IP)
    injectors, recorder = reflector_peers(tgen, addrs, "nd")
    router, host = wire.ND_ROUTER | wire.ND_OVERRIDE, wire.ND_OVERRIDE
    try:
        recorder.start()
        for flags in ((router, host), (host, router)):
            for injector, f in zip(injectors, flags):
                injector.start([nd_route(f)])
            selected = []
            expect(check_nd_multipath, leaf1, selected, count=60)
            assert selected[0] in addrs, "leaf1 selected the path of %s" % selected
            want = flags[addrs.index(selected[0])]
            expect(check_reflected_nd, recorder, want, count=60)
            expect(check_peer_router, leaf2, want == router, count=60)
    finally:
        for peer_ in injectors + [recorder]:
            peer_.stop()
        config(
            leaf1,
            "configure terminal\nrouter bgp 65000\n"
            " no bgp bestpath as-path multipath-relax",
        )


def test_es_route_after_ead_routes():
    """The ES route arrives after the Ethernet A-D routes made the injector
    an active ES peer, without DF Election community: algorithm 0 and
    preference 0, as an active peer without ES route has in bgpd. zebra
    still learns that the ES route arrived and makes leaf2 non-DF."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    inject(tgen, ead_routes())
    expect(check_es_peer_without_es_route, leaf2, count=60)
    expect(check_df, leaf2, True, count=60)

    reload_injector(tgen, ead_routes() + [es_route([])])
    expect(check_injected, leaf2, 3, count=60)
    expect(check_es_peer, leaf2, "service-carving", 0, count=60)
    expect(check_df, leaf2, False, count=60)


def test_es_route_withdrawn():
    """The ES route without DF Election community first, the Ethernet A-D
    routes after it: zebra has the peer on algorithm 0. Withdrawn while the
    Ethernet A-D routes stay, zebra learns that the ES route is gone and
    leaf2 is DF again."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    inject(tgen, [es_route([])])
    reload_injector(tgen, [es_route([])] + ead_routes())
    expect(check_injected, leaf2, 3, count=60)
    expect(check_es_peer, leaf2, "service-carving", 0, count=60)
    expect(check_df, leaf2, False, count=60)

    reload_injector(tgen, ead_routes())
    expect(check_injected, leaf2, 2, count=60)
    expect(check_es_peer_without_es_route, leaf2, count=60)
    expect(check_df, leaf2, True, count=60)


def test_no_df_election_after_injector():
    "The injector gone: ES 1 has no ES peer left and leaf2 is DF."
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    stop_injector()

    def gone():
        out = leaf2.vtysh_cmd("show evpn es %s json" % ESI[1], isjson=True)
        if es_vtep(out, "vtep", INJ_IP):
            return "leaf2 ES 1 still has the ES peer %s: %s" % (INJ_IP, out)
        return None

    expect(gone, count=60)
    expect(check_df, leaf2, True, count=60)


# MAC-only routes with MAC Mobility communities in wire order [seq, sticky],
# the first on the wire sorting after the second (ecommunity_parse() sorts
# by octets, the flags octet first)
MM_A = ("02:aa:00:00:02:01", [[3, True], [5, False]])
MM_B = ("02:aa:00:00:02:02", [[7, False], [5, False]])
MM_C = ("02:aa:00:00:02:03", [[9, False], [2, False]])
MM_D = ("02:aa:00:00:02:04", [[4, True], [8, True]])
# bgpd's warnings of one peer are at least this many seconds apart
MM_WARN_INTERVAL = 60


def mm_route(case):
    mac, mms = case
    r = route(mac, static=False)
    r["mm"] = mms
    return r


def check_mm_installed(leaf, case):
    """leaf's zebra has the MAC of case as remote MAC with the sequence and
    the static flag of the first MAC Mobility community on the wire, and
    the kernel's FDB entry is static exactly then. bgpd's path keeps that
    one community and no other."""
    mac, mms = case
    seq, sticky = mms[0]
    m = zebra_mac(leaf, 100, mac) or {}
    have = (m.get("type"), m.get("remoteSequence"), bool(m.get("stickyMac")))
    if have != ("remote", seq, sticky):
        return "%s %s: %s, expected remote, sequence %d, sticky %s" % (
            leaf.name,
            mac,
            m,
            seq,
            sticky,
        )
    res = check_fdb_remote(leaf, mac, 100, sticky)
    if res:
        return res
    rd = INJ_RD % 100
    out = leaf.vtysh_cmd("show bgp l2vpn evpn route rd %s json" % rd, isjson=True)
    table = out.get(rd, out)
    for prefix, r in table.items():
        if not isinstance(r, dict) or "[%s]" % mac not in prefix:
            continue
        path = r.get("paths", [{}])[0]
        path = path[0] if isinstance(path, list) else path
        ecs = path.get("extendedCommunity", {}).get("string", "")
        mm = re.findall(r"MM:\d+(?:, sticky MAC)?", ecs)
        want = "MM:%d%s" % (seq, ", sticky MAC" if sticky else "")
        if mm != [want]:
            return "%s %s: MAC Mobility %s, expected [%s]: %s" % (
                leaf.name,
                mac,
                mm,
                want,
                ecs,
            )
        return None
    return "%s: no route of %s under %s" % (leaf.name, mac, rd)


MM_WARN = re.compile(r"MAC Mobility extended communities")


def mm_warnings(leaf):
    "bgpd's warnings about UPDATEs with several MAC Mobility communities."
    log = leaf.run("cat %s/bgpd.log" % leaf.gearlogdir)
    return [line for line in log.splitlines() if MM_WARN.search(line)]


def check_mm_warnings(leaf, n, macs):
    """leaf's bgpd has logged n warnings, the last naming the injector and
    one of macs."""
    lines = mm_warnings(leaf)
    if len(lines) != n:
        return "%s: %d MAC Mobility warnings, expected %d: %s" % (
            leaf.name,
            len(lines),
            n,
            lines,
        )
    if n and (INJ_IP not in lines[-1] or not any(m in lines[-1] for m in macs)):
        return "%s: warning names neither %s nor one of %s: %s" % (
            leaf.name,
            INJ_IP,
            macs,
            lines[-1],
        )
    return None


def test_several_mac_mobility():
    """Two routes, each with two MAC Mobility communities, in two UPDATEs:
    zebra installs each with the first community on the wire (sequence 3
    and static, sequence 7), bgpd keeps only that one, and bgpd logs one
    warning naming the injector and the prefix of one of the UPDATEs: the
    other UPDATE came within the minute of the first."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    before = len(mm_warnings(leaf2))
    inject(tgen, [mm_route(MM_A), mm_route(MM_B)])
    for case in (MM_A, MM_B):
        expect(check_mm_installed, leaf2, case)
    expect(check_mm_warnings, leaf2, before + 1, [MM_A[0], MM_B[0]])
    line = mm_warnings(leaf2)[-1]
    assert "more UPDATE" not in line, line


def log_time(line):
    "The time of a log line of an FRR daemon, seconds since the epoch."
    return time.mktime(time.strptime(" ".join(line.split()[:2]), "%Y/%m/%d %H:%M:%S"))


def check_no_new_warning(leaf, n):
    "leaf's bgpd has logged no more than n MAC Mobility warnings."
    lines = mm_warnings(leaf)
    if len(lines) > n:
        return "%s: a warning within the minute: %s" % (leaf.name, lines[n:])
    return None


def test_mac_mobility_warning_rate():
    """A third route with two MAC Mobility communities, sent within the
    minute of the first warning: installed with its first, no warning
    until the minute is over. A fourth after that minute: a warning
    naming it and the UPDATEs left out since the first, at least B's and
    the third's (ExaBGP may send an unchanged route again on a reload)."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    lines = mm_warnings(leaf2)
    n = len(lines)
    assert n, "no first warning"
    reload_injector(tgen, [mm_route(c) for c in (MM_A, MM_B, MM_C)])
    expect(check_mm_installed, leaf2, MM_C)
    left = log_time(lines[-1]) + MM_WARN_INTERVAL + 1 - time.time()
    holds(check_no_new_warning, leaf2, n, seconds=max(left, 1))

    reload_injector(tgen, [mm_route(c) for c in (MM_A, MM_B, MM_C, MM_D)])
    expect(check_mm_installed, leaf2, MM_D)
    expect(check_mm_warnings, leaf2, n + 1, [MM_D[0]])
    line = mm_warnings(leaf2)[-1]
    left_out = re.search(r"\((\d+) more UPDATEs like it not logged\)", line)
    assert left_out and int(left_out.group(1)) >= 2, line
    for case in (MM_A, MM_B, MM_C):
        assert check_mm_installed(leaf2, case) is None


def test_memory_leak():
    "Run the memory leak test and display results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
