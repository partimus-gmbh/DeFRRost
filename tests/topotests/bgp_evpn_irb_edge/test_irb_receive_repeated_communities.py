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
  the communities as received. leaf2's ES 1 (es_bond()) gets an ES peer
  at 10.20.1.9 from an injected ES route. zebra implements only the
  preference algorithm, so an ES peer on algorithm 0 makes leaf2 non-DF
  on the segment, as a peer without any DF Election community does.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.topogen import get_topogen

from irb_edge_common import (
    ROOT,
    check_vteps,
    edit_ok,
    expect,
    start,
    std_services,
)
from irb_receive_common import (
    ESI,
    EXABGP6,
    INJ_IP,
    INJ_RD,
    dataplane,
    ensure_es,
    inject,
    stop_injector,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

# RFC 8584 3: DF Election algorithms
DF_ALG_DEFAULT = 0
DF_ALG_PREF = 2
# RFC 7432 7.6: the six high-order octets of ES 1's ESI value
ES1_IMPORT = "44:38:39:ff:ff:01"


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    if not os.path.exists(EXABGP6):
        pytest.skip("ExaBGP 6 is not installed in /opt/exabgp6")
    tgen = start(mod, dataplane)
    tgen.gears["spine"].cmd_raises("ip addr add %s/24 dev spine-eth0" % INJ_IP)


def teardown_module(_mod):
    stop_injector()
    get_topogen().stop_topology()


def _tgen():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


def es_route(dfs):
    "The injector's ES route of ES 1 with DF Election communities dfs."
    return {
        "type": 4,
        "rd": INJ_RD % 5,
        "esi": ESI[1],
        "ip": INJ_IP,
        "es_import": ES1_IMPORT,
        "df": dfs,
        "nexthop": INJ_IP,
    }


def ead_routes():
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
            "nexthop": INJ_IP,
        },
        {
            "type": 1,
            "rd": INJ_RD % 100,
            "esi": ESI[1],
            "etag": 0,
            "vni": 100,
            "rt": "65000:100",
            "nexthop": INJ_IP,
        },
    ]


def es_vtep(out, key, vtep):
    "The entry of vtep in the vteps of an ES's json, or None."
    for v in out.get("vteps", []):
        if v.get(key) == vtep:
            return v
    return None


def check_es_peer(leaf, alg, pref):
    """leaf's bgpd and zebra have the injector as ES peer of ES 1 with its
    ES route, DF algorithm alg and preference pref."""
    want = {"dfAlgorithm": alg, "dfPreference": pref}
    out = leaf.vtysh_cmd("show bgp l2vpn evpn es %s json" % ESI[1], isjson=True)
    v = es_vtep(out, "vtep_ip", INJ_IP)
    if not v or "esr" not in v.get("flags", []):
        return "%s bgpd ES 1: no ES route of %s: %s" % (leaf.name, INJ_IP, out)
    have = {k: v.get(k) for k in want}
    if have != want:
        return "%s bgpd ES 1 peer %s: %s, expected %s" % (
            leaf.name,
            INJ_IP,
            have,
            want,
        )
    out = leaf.vtysh_cmd("show evpn es %s json" % ESI[1], isjson=True)
    v = es_vtep(out, "vtep", INJ_IP)
    have = {k: (v or {}).get(k) for k in want}
    if have != want:
        return "%s zebra ES 1 peer %s: %s, expected %s" % (
            leaf.name,
            INJ_IP,
            have,
            want,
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


def test_memory_leak():
    "Run the memory leak test and display results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
