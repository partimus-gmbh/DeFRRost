#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The policy bindings of the address families of an instance in bgpd
--model: each binding with its route-map in one commit, an edit of the map
alone, and the binding's removal, all applied inside the commit that
carries them, without a route-map timer and without a session reset.

r1 runs mgmtd, zebra and bgpd --model, r2 a classic bgpd with IPv4 unicast
and IPv4 VPN to r1. r1 originates the networks N1 and N2 and the VPN
network VN of the RD 65000:7; r2 sends r1 A and B. The maps set a MED
(or, where a map decides, match a prefix-list): r2, r1's zebra or r1's
tenant shows what the map did.

The route-maps are not owned by the MD-CLI: the edits that put a binding
and its map into one commit go through mgmtd's native frontend
(lib.mgmt_edit.native_edit_ok), as an edit of the root.
"""

import json

import pytest
from lib.mgmt_edit import config_loads_ok, edits_ok, native_edit_ok, native_edit_refused
from lib.topogen import Topogen
from munet.testing.util import retry

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

R1 = "192.0.2.1"
R2 = "192.0.2.2"
N1 = "10.1.1.0/24"
N2 = "10.1.2.0/24"
VN = "10.1.3.0/24"
RD = "65000:7"
A = "203.0.113.0/24"
B = "203.0.114.0/24"
# no path of the prefix is best
ABSENT = "absent"

RMAP = "/frr-route-map:lib"
FILTER = "/frr-filter:lib"
POLICY = "/frr-bgp-policy:bgp-policy"
BGP = "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp"
UNICAST = BGP + "/address-family/ipv4-unicast"
ROOTS = [RMAP, FILTER, POLICY, BGP]

INSTANCE = {
    "autonomous-system": 65001,
    "router-id": R1,
    "ebgp-requires-policy": False,
    "network-requires-rib-route": False,
    "neighbor-defaults": {"timers": {"connect-retry": 1}},
    "neighbor": [
        {
            "address": R2,
            "remote-as": 65002,
            "address-family": {
                "ipv4-unicast": {"admin-state": "enable"},
                "ipv4-vpn": {"admin-state": "enable"},
            },
        }
    ],
    "address-family": {
        "ipv4-unicast": {"network": [{"prefix": N1}, {"prefix": N2}]},
        "ipv4-vpn": {
            "network": {
                "rd-as2": [
                    {
                        "administrator": 65000,
                        "assigned-number": 7,
                        "prefix": VN,
                        "label": 100,
                    }
                ]
            }
        },
    },
}


@pytest.fixture(scope="module")
def tgen(request):
    "r1 with bgpd --model, r2 classic, on s1."
    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.gears["r2"].load_frr_config()
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


# The policy objects, as JSON of their modules.


def metric_map(name, metric):
    "Route-map name: entry 10 permits all and sets the MED metric."
    entry = {
        "sequence": 10,
        "action": "permit",
        "set-action": [
            {"action": "frr-route-map:set-metric", "rmap-set-action": {"value": metric}}
        ],
    }
    return {"frr-route-map:lib": {"route-map": [{"name": name, "entry": [entry]}]}}


def bgp(data):
    "data as the BGP of r1's default l3vpn."
    return {
        "frr-services:services": {"l3vpn": [{"name": "default", "frr-bgp:bgp": data}]}
    }


def unicast(data):
    "data as r1's IPv4 unicast of the base instance."
    return bgp({"address-family": {"ipv4-unicast": data}})


def joined(*parts):
    "One tree of the JSON parts, whose modules differ."
    tree = {}
    for part in parts:
        for module, data in part.items():
            assert module not in tree, "%s twice" % module
            tree[module] = data
    return tree


def map_xpath(name):
    return RMAP + "/route-map[name='%s']" % name


# What the routers hold.


def best_metric(paths):
    "The MED of the best of paths (0: none), ABSENT where none is best."
    for path in paths:
        if path.get("bestpath") is True:
            return path.get("metric", 0)
    return ABSENT


def med(router, prefix):
    "The MED of router's best path of the IPv4 unicast prefix."
    out = json.loads(router.vtysh_cmd("show bgp ipv4 unicast json"))
    assert "routes" in out, "no IPv4 unicast table in %s: %s" % (router.name, out)
    return best_metric(out["routes"].get(prefix, []))


def vpn_med(router, rd, prefix):
    "The MED of router's best path of the IPv4 VPN prefix of rd."
    out = json.loads(router.vtysh_cmd("show bgp ipv4 vpn json"))
    assert "routes" in out, "no IPv4 VPN table in %s: %s" % (router.name, out)
    rds = out["routes"].get("routeDistinguishers", {})
    return best_metric(rds.get(rd, {}).get(prefix, []))


def is_(what, getter, want):
    "A check: getter() is want."

    def check():
        got = getter()
        return None if got == want else "%s is %s, not %s" % (what, got, want)

    return check


def med_is(router, prefix, want):
    return is_(
        "the MED of %s at %s" % (prefix, router.name), lambda: med(router, prefix), want
    )


def vpn_med_is(router, rd, prefix, want):
    return is_(
        "the MED of %s %s at %s" % (rd, prefix, router.name),
        lambda: vpn_med(router, rd, prefix),
        want,
    )


@retry(retry_timeout=30, retry_sleep=0.5)
def _all_hold(checks):
    for check in checks:
        result = check()
        if result is not None:
            return result
    return None


def all_hold(checks):
    "Every check passes, within the wait of a commit."
    result = _all_hold(checks)
    assert result is None, result


def established(r1):
    "The established transitions of r1's neighbor r2."
    out = json.loads(r1.vtysh_cmd("show bgp neighbors %s json" % R2))
    assert R2 in out, "r1 has no neighbor %s: %s" % (R2, out)
    return out[R2]["connectionsEstablished"]


def no_update_timer(r1):
    """A check right after a commit: r1's bgpd has no route-map update
    timer running, the commit applied the policy change itself."""
    out = json.loads(r1.vtysh_cmd("show bgp router json"))
    assert "bgpRmapDelayTimerRemaining" in out, "no timer in %s" % out
    assert out["bgpRmapDelayTimerRemaining"] == 0, "a route-map update waits: %s" % out


def steps(tgen, commits):
    """The steps of a case: each commit (a callable that edits r1) with
    the checks that pass after it. r1's session to r2 is not reset in any
    step."""
    r1 = tgen.gears["r1"]
    before = established(r1)
    for commit, checks in commits:
        commit(r1)
        no_update_timer(r1)
        all_hold(checks)
    assert established(r1) == before, "the session was reset: %s, then %s" % (
        before,
        established(r1),
    )


def merge(data):
    return lambda r1: native_edit_ok(r1, "merge", "/", data)


def remove(*xpaths):
    def commit(r1):
        for xpath in xpaths:
            native_edit_ok(r1, "remove", xpath)

    return commit


def test_sessions(tgen):
    "r1's session comes up: r2 has r1's networks, r1 has r2's routes."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    for name in ("r1", "r2"):
        config_loads_ok(tgen.gears[name])
    edits_ok(r1, [("replace", BGP, {"frr-bgp:bgp": INSTANCE})])
    all_hold(
        [
            med_is(r2, N1, 0),
            med_is(r2, N2, 0),
            vpn_med_is(r2, RD, VN, 0),
            med_is(r1, A, 0),
            med_is(r1, B, 0),
        ]
    )


def test_network_route_map(tgen):
    """N1's route-map M and M in one commit: r2 has N1 with M's MED, N2
    without. An edit of M alone changes the MED, the removal of the
    binding takes it away."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r2 = tgen.gears["r2"]
    binding = UNICAST + "/network[prefix='%s']/route-map" % N1
    steps(
        tgen,
        [
            (
                merge(
                    joined(
                        metric_map("M", 50),
                        unicast({"network": [{"prefix": N1, "route-map": "M"}]}),
                    )
                ),
                [med_is(r2, N1, 50), med_is(r2, N2, 0)],
            ),
            (merge(metric_map("M", 70)), [med_is(r2, N1, 70), med_is(r2, N2, 0)]),
            (remove(binding), [med_is(r2, N1, 0), med_is(r2, N2, 0)]),
            (remove(map_xpath("M")), [med_is(r2, N1, 0)]),
        ],
    )


def test_vpn_network_route_map(tgen):
    """The route-map M of the VPN network VN and M in one commit: r2 has
    VN with M's MED; an edit of M alone changes it, the removal of the
    binding takes it away."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r2 = tgen.gears["r2"]
    entry = {
        "administrator": 65000,
        "assigned-number": 7,
        "prefix": VN,
        "route-map": "M",
    }
    binding = (
        BGP
        + "/address-family/ipv4-vpn/network/rd-as2"
        + "[administrator='65000'][assigned-number='7'][prefix='%s']/route-map" % VN
    )
    steps(
        tgen,
        [
            (
                merge(
                    joined(
                        metric_map("M", 50),
                        bgp(
                            {
                                "address-family": {
                                    "ipv4-vpn": {"network": {"rd-as2": [entry]}}
                                }
                            }
                        ),
                    )
                ),
                [vpn_med_is(r2, RD, VN, 50)],
            ),
            (merge(metric_map("M", 70)), [vpn_med_is(r2, RD, VN, 70)]),
            (remove(binding), [vpn_med_is(r2, RD, VN, 0)]),
            (remove(map_xpath("M")), [vpn_med_is(r2, RD, VN, 0)]),
        ],
    )


def test_missing_route_map_refused(tgen):
    "The route-map of a network that is not in the tree is refused by mgmtd."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    native_edit_refused(
        r1,
        "merge",
        "/",
        unicast({"network": [{"prefix": N1, "route-map": "NONE"}]}),
        "NONE",
        ROOTS,
        lambda: _all_hold([med_is(r2, N1, 0)]),
    )


if __name__ == "__main__":
    import sys

    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
