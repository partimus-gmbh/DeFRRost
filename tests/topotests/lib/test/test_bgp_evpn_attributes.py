#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Tests for the auto RD and auto RT checks of lib/bgp.py's
verify_attributes_for_evpn_routes(), which evpn_type5_test_topo1 uses.

No topology: the show commands the helper runs are answered from fixed
JSON, counterexamples among them, so a check that accepts
a route under the wrong RD or a Route Target that only starts with the
expected one fails here.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../../"))

# pylint: disable=C0413
from lib import bgp

ROUTE = "10.1.1.1"
RID = "10.0.0.1"
VRFS = {"RED": 75100, "BLUE": 75200, "GREEN": 75300}
TOPO = {
    "routers": {
        "e1": {
            "bgp": [
                {
                    "local_as": 65000,
                    "address_family": {"l2vpn": {"evpn": {"advertise-all-vni": True}}},
                }
            ],
            "vrfs": [{"name": name} for name in VRFS],
        },
        "d1": {},
    }
}


class Fake:
    "tgen.routers() and the routers' JSON answers."

    def __init__(self, routes, l3_rds):
        self.queries = []
        self.answers = {
            "d1": {"show bgp l2vpn evpn %s json" % ROUTE: routes},
            "e1": {
                "show bgp vrf all summary json": dict(
                    {"default": {"ipv4Unicast": {"routerId": RID, "as": 65000}}},
                    **{
                        name: {"ipv4Unicast": {"routerId": "10.0.200.1", "as": 65000}}
                        for name in VRFS
                    },
                ),
                "show vrf vni json": {
                    "vrfs": [{"vrf": name, "vni": vni} for name, vni in VRFS.items()]
                },
                "show bgp l2vpn evpn vni json": {
                    str(vni): {"vni": str(vni), "type": "L3", "rd": l3_rds[name]}
                    for name, vni in VRFS.items()
                },
            },
        }

    def routers(self):
        return {name: name for name in self.answers}

    def run(self, node, cmd, isjson=False):
        self.queries.append((node, cmd))
        return self.answers[node].get(cmd, {})


def entry(rd, rt=None, ip=ROUTE, plen=32):
    paths = []
    if rt:
        paths = [{"vni": rt[1], "extendedCommunity": {"string": "%s ET:8" % rt[0]}}]
    return {"rd": rd, "ip": ip, "ipLen": plen, "paths": paths}


def routes_of(vrfs, networks=(ROUTE + "/32",)):
    return {
        "r1": {"static_routes": [{"network": list(networks), "vrf": v} for v in vrfs]}
    }


def check(monkeypatch, fake, vrfs, networks=(ROUTE + "/32",), **kw):
    monkeypatch.setattr(bgp, "run_frr_cmd", fake.run)
    return bgp.verify_attributes_for_evpn_routes(
        fake, TOPO, "d1", routes_of(vrfs, networks), retry_timeout=0, **kw
    )


DISTINCT = {"RED": RID + ":1", "BLUE": RID + ":2", "GREEN": RID + ":3"}


def test_auto_rd_every_vrf_under_its_rd(monkeypatch):
    "Each VRF's route under its own RD of the router ID: passes."
    routes = {rd: entry(rd) for rd in DISTINCT.values()}
    fake = Fake(routes, DISTINCT)
    assert check(monkeypatch, fake, VRFS, rd="auto", rd_peer="e1") is True
    for vrf in VRFS:
        assert check(monkeypatch, fake, [vrf], rd="auto", rd_peer="e1") is True


@pytest.mark.parametrize("vrfs", [["BLUE"], ["GREEN"], list(VRFS)])
def test_auto_rd_one_route_for_three_vrfs(monkeypatch, vrfs):
    """One route under 10.0.0.1:1 for the three VRFs
    that have distinct RDs. BLUE's and GREEN's checks fail, also when the
    three are checked in one call."""
    fake = Fake({RID + ":1": entry(RID + ":1")}, DISTINCT)
    result = check(monkeypatch, fake, vrfs, rd="auto", rd_peer="e1")
    assert result is not True and "is not under its RD" in result, result


def test_auto_rd_shared_by_vrfs(monkeypatch):
    "Three IP-VRFs with one RD: the VRFs are not told apart, it fails."
    shared = {name: RID + ":1" for name in VRFS}
    fake = Fake({RID + ":1": entry(RID + ":1")}, shared)
    result = check(monkeypatch, fake, ["RED"], rd="auto", rd_peer="e1")
    assert result is not True and "share the RD" in result, result


def test_auto_rd_of_another_router_id(monkeypatch):
    "An RD of the VRF's own router ID instead of the EVPN instance's fails."
    rds = dict(DISTINCT, RED="10.0.200.1:1")
    fake = Fake({"10.0.200.1:1": entry("10.0.200.1:1")}, rds)
    result = check(monkeypatch, fake, ["RED"], rd="auto", rd_peer="e1")
    assert result is not True and "not the router ID" in result, result


def test_auto_rt_whole_token(monkeypatch):
    """RT:65000:751001 does not carry
    RT:65000:75100, RT:65000:75100 does."""
    rd = DISTINCT["RED"]
    fake = Fake({rd: entry(rd, ("RT:65000:751001", "75100"))}, DISTINCT)
    result = check(monkeypatch, fake, ["RED"], rt="auto", rt_peer="e1")
    assert result is not True and "RT:65000:75100 " in result, result
    fake = Fake({rd: entry(rd, ("RT:65000:75100", "75100"))}, DISTINCT)
    assert check(monkeypatch, fake, ["RED"], rt="auto", rt_peer="e1") is True


def test_given_rt_whole_token(monkeypatch):
    "A given RT is compared as a whole token as well."
    rd = DISTINCT["RED"]
    fake = Fake({rd: entry(rd, ("RT:100:1001", "75100"))}, DISTINCT)
    result = check(monkeypatch, fake, ["RED"], rt="100:100")
    assert result is not True, result
    fake = Fake({rd: entry(rd, ("RT:100:100", "75100"))}, DISTINCT)
    assert check(monkeypatch, fake, ["RED"], rt="100:100") is True


ROUTE2 = "10.1.1.2"


@pytest.mark.parametrize(
    "kw", [{"rt": "auto", "rt_peer": "e1"}, {"rd": "auto", "rd_peer": "e1"}]
)
def test_second_route_looked_up_on_the_dut(monkeypatch, kw):
    """Two routes asked for, the second one only on
    the originator e1. Every route is looked up on the DUT d1, so the
    second one is missing there and the check fails. The auto RT check
    does not look the second route up on e1."""
    rd = DISTINCT["RED"]
    fake = Fake({rd: entry(rd, ("RT:65000:75100", "75100"))}, DISTINCT)
    fake.answers["e1"]["show bgp l2vpn evpn %s json" % ROUTE2] = {
        rd: entry(rd, ("RT:65000:75100", "75100"), ip=ROUTE2)
    }
    networks = (ROUTE + "/32", ROUTE2 + "/32")
    result = check(monkeypatch, fake, ["RED"], networks, **kw)
    assert result is not True, (result, fake.queries)
    lookups = [q for q in fake.queries if q[1].startswith("show bgp l2vpn evpn 10.")]
    assert {node for node, _ in lookups} == {"d1"}, lookups


@pytest.mark.parametrize(
    "kw", [{"rt": "auto", "rt_peer": "e1"}, {"rd": "auto", "rd_peer": "e1"}]
)
def test_prefix_length_kept(monkeypatch, kw):
    """10.1.1.0/24 asked for, the DUT has
    10.1.1.0/25 under the right RD with the right RT. A /25 is not the /24,
    the check fails. The /24 itself passes."""
    rd = DISTINCT["RED"]
    net = "10.1.1.0"
    for plen, ok in ((25, False), (24, True)):
        fake = Fake({}, DISTINCT)
        fake.answers["d1"]["show bgp l2vpn evpn %s json" % net] = {
            rd: entry(rd, ("RT:65000:75100", "75100"), ip=net, plen=plen)
        }
        result = check(monkeypatch, fake, ["RED"], (net + "/24",), **kw)
        assert (result is True) == ok, (plen, result)
