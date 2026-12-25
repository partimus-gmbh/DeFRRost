#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A route of a tenant has a VPN export copy only while dampening neither
keeps it as history nor suppresses it: each event of dampening that
changes this passes the route to the export.

Topology ibgp_pe/: r1 runs bgpd --model, base AS 65001 with r2 (PE, AS
65001, iBGP) as its VPN neighbor on r1-eth0. The tenant RED (VRF red,
r1-eth1) has r3 (AS 65003) as its eBGP neighbor, exports under 65001:1
with the route target 65001:101 and the label 101, and dampens its IPv4
unicast. r3 announces 203.0.113.3/32. r4 (AS 65004, r1-eth2) is another
eBGP neighbor of RED, which r1 sends all paths over Add-Path: a path that
is not selected goes out as well, one that dampening keeps does not.

- A suppress-threshold above one penalty (half-life and longest
  suppression one minute, reuse 750, suppress 2000): r3 withdraws the
  route, r1 keeps it as history and r2 loses it. r3 announces it again:
  r1 uses it, r2 has it.
- A suppress-threshold below one penalty (reuse 750, suppress 900): r3
  withdraws and announces again, r1 holds the route suppressed, r2 lacks
  it, and so does r4 behind another route of r3. The penalty decays below
  the reuse (the reuse timer ticks each 10 seconds): r1 uses it again, r2
  and r4 have it.
- A long half-life (15 minutes, reuse 100, suppress 400): r3 changes the
  route's MED to 50, a penalty of 500 that suppresses it at r1. r2 loses
  the copy of the old MED, r4 the route.
- The parameters changed again (the longest suppression 50 minutes), r3
  changes the MED to 70: r1 holds the route suppressed. RED's dampening
  disabled: r1 uses the route, r2 has it with MED 70.
- A change of attribute that suppresses for about 20 seconds (half-life
  one minute, reuse 400, suppress 450), the change being the route's next
  hop, set by r3's outbound route-map: from 198.51.100.9, which RED does
  not resolve, to 10.0.3.4 on RED's link. While the route is suppressed
  r1's next-hop table of RED lists it under 10.0.3.4. Reused, r2 has it.
- The reverse, from 10.0.3.3 to 198.51.100.9: reused, the route has no
  copy in r1's VPN table.
- r3 withdraws the route of the next hop 198.51.100.9, r1 keeps it as
  history. RED's link gets an address of 198.51.100.0/24, so the next hop
  resolves. r3 announces the route as it was: it is valid at r1, r2 has it.
- The tenant BLUE (VRF blue) imports 65001:101, so its import holds the VPN
  copy and that one r3's route. r3's session ends while dampening knows a
  flap of the route, and while it suppresses the route: the route, its copy
  and the import go, bgpd runs, and the session comes back with the route.

After every step the record of copies of r1 and r2 has no error
(lib/bgp_copies.py).
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import bgp_copies
from lib.mgmt_edit import (
    config_loads_ok,
    edit_ok,
    edits_ok,
    native_edit_ok,
    type_edits,
    typed_on,
)
from lib.topogen import Topogen
from tenant_lib import (
    BGP,
    announce_next_hop,
    backend,
    established,
    keeping_default,
    make_vrf,
    tenant_path,
    vrf_entry,
    vrf_xpath,
    wait_for,
    ORIGINS,
    origin_vrfs,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

TOPOLOGY = "ibgp_pe"
MODULE = "frr-bgp:bgp"
R1 = "10.0.12.1"
R2 = "10.0.12.2"
R3 = "10.0.3.3"
R4 = "10.0.4.4"
RED_RD = "65001:1"
ROUTE = "203.0.113.3/32"
# another route of r3: r4 has it once r1 is through with what came before
MARKER = "203.0.113.30/32"
# a route of r3 that stands before ROUTE in RED's table
EARLIER = "203.0.113.2/32"
RED_TABLE = 10
MED = 50
MED_AGAIN = 70
# a next hop RED does not resolve, and another address of RED's link to r3
UNRESOLVED = "198.51.100.9"
ON_LINK = "10.0.3.4"

INSTANCE = {
    "autonomous-system": 65001,
    "router-id": R1,
    "ebgp-requires-policy": False,
    "neighbor-defaults": {"timers": {"connect-retry": 1}},
    "neighbor": [
        {
            "address": R2,
            "remote-as": 65001,
            "address-family": {
                "ipv4-unicast": {"admin-state": "disable"},
                "ipv4-vpn": {"admin-state": "enable"},
            },
        }
    ],
}

EXPORT = {
    "export-to-vpn": True,
    "export-route-distinguisher": {
        "as2": {"administrator": 65001, "assigned-number": 1}
    },
    "export-route-target": {"as2": [{"global-admin": 65001, "local-admin": 101}]},
    "export-label": 101,
}


def damping(half_life, reuse, suppress, max_suppress):
    "RED's dampening enabled with these parameters (minutes and penalties)."
    return {
        "enabled": True,
        "half-life": half_life,
        "reuse-threshold": reuse,
        "suppress-threshold": suppress,
        "max-suppress-time": max_suppress,
    }


# one penalty (1000) does not suppress
NOT_SUPPRESSING = damping(1, 750, 2000, 1)
# one penalty suppresses, for about 25 seconds
SUPPRESSING = damping(1, 750, 900, 1)
# a change of attribute (500) suppresses, for longer than the test
LONG = damping(15, 100, 400, 60)
# as LONG, its longest suppression shorter: a change that starts afresh
LONG_AGAIN = damping(15, 100, 400, 50)
# a change of attribute suppresses, for about 20 seconds
QUICK = damping(1, 400, 450, 1)
# one penalty suppresses, for longer than the test
ONE_FLAP = damping(15, 100, 900, 60)

# BLUE imports what RED exports
BLUE = {
    "autonomous-system": 65001,
    "address-family": {
        "ipv4-unicast": {
            "vpn-leaking": {
                "import-from-vpn": True,
                "import-route-target": {
                    "as2": [{"global-admin": 65001, "local-admin": 101}]
                },
            }
        }
    },
}


def red():
    "The tree of RED: its export, its neighbor r3, its dampening."
    unicast = {"vpn-leaking": EXPORT, "dampening": NOT_SUPPRESSING}
    bgp = {
        "router-id": "10.0.3.1",
        "ebgp-requires-policy": False,
        "network-requires-rib-route": False,
        "neighbor-defaults": {"timers": {"connect-retry": 1}},
        "neighbor": [
            {"address": R3, "remote-as": 65003},
            {
                "address": R4,
                "remote-as": 65004,
                "address-family": {"ipv4-unicast": {"addpath": {"send": "all"}}},
            },
        ],
        "address-family": {"ipv4-unicast": unicast},
    }
    return {"frr-vrf:vrf": [{"name": "RED", "linux-vrf": "red", MODULE: bgp}]}


@pytest.fixture(scope="module")
def tgen(request):
    "As test_bgp_model_vpn_export_labels.py, from ibgp_pe/."
    tgen = Topogen(
        {"s1": ("r1", "r2"), "s2": ("r1", "r3"), "s3": ("r1", "r4")},
        request.module.__name__,
    )
    tgen.start_topology()
    origin_vrfs(tgen.gears["r2"], *ORIGINS)
    for name, router in tgen.routers().items():
        conf = os.path.join(CWD, TOPOLOGY, name, "frr.conf")
        router.load_frr_config(conf, extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link add red type vrf table %d" % RED_TABLE)
    r1.cmd_raises("ip link set red up")
    for link, address in (("r1-eth1", "10.0.3.1/24"), ("r1-eth2", "10.0.4.1/24")):
        r1.cmd_raises("ip link set %s master red" % link)
        r1.cmd_raises("ip link set %s up" % link)
        r1.cmd_raises("ip addr replace %s dev %s" % (address, link))
    yield tgen
    tgen.stop_topology()


def routers(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]


def red_damping(r1, data):
    "RED's dampening becomes data, in one commit."
    family = {"address-family": {"ipv4-unicast": {"dampening": data}}}
    edit_ok(r1, "merge", tenant_path("RED"), {MODULE: family})


def r3_announces(r3, announce, prefix=ROUTE):
    "r3 announces the route, or another prefix, (announce) or withdraws it."
    if announce:
        family = {"ipv4-unicast": {"network": [{"prefix": prefix}]}}
        edits_ok(r3, [("merge", BGP, {MODULE: {"address-family": family}})])
    else:
        xpath = BGP + "/address-family/ipv4-unicast/network[prefix='%s']" % prefix
        edits_ok(r3, [("remove", xpath, None)])


def r3_med(r3, med):
    "r3 announces the route with the MED med, set by the route-map MED of its network."
    entry = {
        "sequence": 10,
        "action": "permit",
        "set-action": [
            {"action": "frr-route-map:set-metric", "rmap-set-action": {"value": med}}
        ],
    }
    network = {"prefix": ROUTE, "route-map": "MED"}
    tree = {
        "frr-route-map:lib": {"route-map": [{"name": "MED", "entry": [entry]}]},
        "frr-vrf:vrf": [
            {
                "name": "default",
                MODULE: {"address-family": {"ipv4-unicast": {"network": [network]}}},
            }
        ],
    }
    native_edit_ok(r3, "merge", "/", typed_on(r3, tree))


def r1_state(r1, prefix=ROUTE):
    """r1's path of the route, or of prefix, from r3 in RED: "damped" (suppressed by
    dampening), "history" (withdrawn, kept by dampening), "valid",
    "invalid" (its next hop not resolved), None (none), and its MED (0
    none)."""
    out = r1.vtysh_json("show bgp vrf red ipv4 unicast %s json" % prefix)
    for path in (out or {}).get("paths", []):
        if path.get("peer", {}).get("peerId") != R3:
            continue
        med = path.get("metric", 0)
        if path.get("dampeningSuppressed"):
            return "damped", med
        if path.get("dampeningHistoryEntry"):
            return "history", med
        return "valid" if path.get("valid") else "invalid", med
    return None, 0


def r1_is(r1, want, med=None, prefix=ROUTE):
    """A check: r1's path of the route, or of prefix, is in the state want
    (and of MED med where given)."""

    def check():
        state, got = r1_state(r1, prefix)
        if state == want and (med is None or got == med):
            return None
        return "r1's path of %s in RED is %s with MED %s, not %s with MED %s" % (
            prefix,
            state,
            got,
            want,
            med,
        )

    return check


def r1_reused(r1):
    "A check: dampening does not suppress r1's path of the route anymore."

    def check():
        state, _ = r1_state(r1)
        if state in ("valid", "invalid"):
            return None
        return "r1's path of %s in RED is %s" % (ROUTE, state)

    return check


def r1_entry(r1, nexthop):
    """The next hop of a route of r3 in RED at r1, {} for none. r3 is a
    single-hop neighbor in another AS: its next hops have to be connected, and
    their keys say so."""
    out = r1.vtysh_json("show bgp vrf red nexthop %s json" % nexthop) or {}
    return out.get("ipv4", {}).get(nexthop + " connected", {})


def r1_damped_under(r1, nexthop):
    """A check: dampening suppresses r1's path of the route, and r1's
    next-hop table of RED lists it under nexthop."""

    def check():
        state, _ = r1_state(r1)
        entry = r1_entry(r1, nexthop)
        listed = [path.get("prefix") for path in entry.get("paths", [])]
        if state == "damped" and ROUTE in listed:
            return None
        return "r1's path of %s in RED is %s, the paths under %s are %s" % (
            ROUTE,
            state,
            nexthop,
            listed,
        )

    return check


def r1_resolves(r1, nexthop):
    "A check: r1's next-hop table of RED has nexthop as resolved."

    def check():
        entry = r1_entry(r1, nexthop)
        return None if entry.get("valid") else "%s at r1: %s" % (nexthop, entry)

    return check


def vpn_paths(router):
    "The paths of the route under RED's RD in router's VPN table ([] none, None no answer)."
    out = router.vtysh_json("show bgp ipv4 vpn rd %s %s json" % (RED_RD, ROUTE))
    if out is None:
        return None
    return out.get(RED_RD, {}).get("paths", [])


def vpn_has(router, want, med=None):
    """A check: router's VPN table has the route under RED's RD (want, with
    MED med where given) or not."""

    def check():
        paths = vpn_paths(router)
        if paths is None:
            return "%s did not answer" % router.name
        meds = [path.get("metric", 0) for path in paths]
        if not want:
            return (
                None
                if not paths
                else "%s has %s with the MEDs %s" % (router.name, ROUTE, meds)
            )
        if len(paths) == 1 and (med is None or meds == [med]):
            return None
        return "%s has %d paths of %s with the MEDs %s, not one with MED %s" % (
            router.name,
            len(paths),
            ROUTE,
            meds,
            med,
        )

    return check


def r4_has(tgen, want, prefix=ROUTE):
    "A check: r4 has the route, or another prefix, from r1 (want) or not."

    def check():
        r4 = tgen.gears["r4"]
        out = r4.vtysh_json("show bgp ipv4 unicast %s json" % prefix)
        if out is None:
            return "r4 did not answer"
        paths = out.get("paths", [])
        if len(paths) == (1 if want else 0):
            return None
        return "r4 has %d paths of %s, want %s" % (len(paths), prefix, want)

    return check


def test_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    for router in tgen.routers().values():
        config_loads_ok(router)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_route_exported(tgen):
    "RED dampens and exports r3's route: r2 has it."
    r1, r2, _ = routers(tgen)
    edits_ok(
        r1,
        [("replace", BGP, {MODULE: INSTANCE})]
        + type_edits("default", {MODULE: INSTANCE}),
    )
    edits_ok(r1, keeping_default(r1, red()))
    wait_for(established(r2, R1), "r2 never reached r1", count=90)
    wait_for(r1_is(r1, "valid"), "r3's route at r1", count=90)
    wait_for(vpn_has(r2, True), "r3's route at r2")
    wait_for(r4_has(tgen, True), "r3's route at r4", count=90)
    bgp_copies.check("the route exported")


def test_announced_again_out_of_history(tgen):
    """A withdrawal that does not suppress keeps the route as history; the
    announcement again makes it usable, and r2 has it."""
    r1, r2, r3 = routers(tgen)
    r3_announces(r3, False)
    wait_for(r1_is(r1, "history"), "the route kept as history at r1")
    wait_for(vpn_has(r2, False), "the route gone at r2")
    wait_for(r4_has(tgen, False), "the route gone at r4")
    r3_announces(r3, True)
    wait_for(r1_is(r1, "valid"), "the route usable again at r1")
    wait_for(vpn_has(r2, True), "the route announced again at r2")
    wait_for(r4_has(tgen, True), "the route announced again at r4")
    bgp_copies.check("the route announced again out of history")


def test_suppressed_then_reused(tgen):
    """A flap suppresses the route: r2 and r4 lack it while r1 holds it
    suppressed, and have it once r1 uses it again."""
    r1, r2, r3 = routers(tgen)
    red_damping(r1, SUPPRESSING)
    wait_for(vpn_has(r2, True), "the route at r2 with the new parameters")
    r3_announces(r3, False)
    wait_for(r1_is(r1, "history"), "the route kept as history at r1")
    r3_announces(r3, True)
    wait_for(r1_is(r1, "damped"), "the route suppressed at r1")
    wait_for(vpn_has(r2, False), "the suppressed route at r2")
    r3_announces(r3, True, MARKER)
    wait_for(r4_has(tgen, True, MARKER), "r3's other route at r4")
    failed = r4_has(tgen, False)()
    state, _ = r1_state(r1)
    assert state == "damped", "r1's path is %s: reused before the check" % state
    assert failed is None, "the suppressed route at r4: %s" % failed
    bgp_copies.check("the route suppressed")
    wait_for(r1_is(r1, "valid"), "the route reused at r1", count=90)
    wait_for(vpn_has(r2, True), "the reused route at r2")
    wait_for(r4_has(tgen, True), "the reused route at r4")
    bgp_copies.check("the route reused")


def test_changed_route_suppressed(tgen):
    "A new MED suppresses the route at r1: r2 loses the copy of the old MED, r4 the route."
    r1, r2, r3 = routers(tgen)
    red_damping(r1, LONG)
    wait_for(r1_is(r1, "valid", 0), "the route usable at r1 with the new parameters")
    wait_for(vpn_has(r2, True, 0), "the route at r2 with the new parameters")
    wait_for(r4_has(tgen, True), "the route at r4 with the new parameters")
    r3_med(r3, MED)
    wait_for(r1_is(r1, "damped", MED), "the route of the new MED suppressed at r1")
    wait_for(vpn_has(r2, False), "the suppressed route at r2")
    wait_for(r4_has(tgen, False), "the suppressed route at r4")
    bgp_copies.check("the changed route suppressed")


def test_damping_disabled(tgen):
    """Another new MED, the route suppressed at r1. RED's dampening disabled:
    r1 uses the route, r2 has it with the new MED."""
    r1, r2, r3 = routers(tgen)
    red_damping(r1, LONG_AGAIN)
    r3_med(r3, MED_AGAIN)
    wait_for(
        r1_is(r1, "damped", MED_AGAIN), "the route of the new MED suppressed at r1"
    )
    red_damping(r1, {"enabled": False})
    wait_for(r1_is(r1, "valid", MED_AGAIN), "the route usable at r1")
    wait_for(vpn_has(r2, True, MED_AGAIN), "the route of the new MED at r2")
    wait_for(r4_has(tgen, True), "the route of the new MED at r4")
    bgp_copies.check("the dampening disabled")


def test_suppressed_at_a_resolved_next_hop(tgen):
    """The route's next hop becomes one RED resolves, a change that
    suppresses the route: r1 tracks the new next hop while it holds the
    route suppressed, and r2 has the route once r1 uses it again."""
    r1, r2, r3 = routers(tgen)
    announce_next_hop(r3, "10.0.3.1", UNRESOLVED)
    wait_for(r1_is(r1, "invalid"), "the route of an unresolved next hop at r1")
    red_damping(r1, QUICK)
    announce_next_hop(r3, "10.0.3.1", ON_LINK)
    wait_for(
        r1_damped_under(r1, ON_LINK),
        "the suppressed route under its new next hop at r1",
        count=15,
    )
    wait_for(r1_is(r1, "valid"), "the route reused at r1", count=90)
    wait_for(vpn_has(r2, True), "the reused route at r2")
    bgp_copies.check("the route reused at a resolved next hop")


def test_suppressed_at_an_unresolved_next_hop(tgen):
    """The route's next hop becomes one RED does not resolve, a change that
    suppresses the route: once dampening lets it go it has no copy."""
    r1, r2, r3 = routers(tgen)
    red_damping(r1, {"enabled": False})
    announce_next_hop(r3, "10.0.3.1", R3)
    wait_for(r1_is(r1, "valid"), "the route of r3's own next hop at r1")
    wait_for(vpn_has(r2, True), "the route of r3's own next hop at r2")
    red_damping(r1, QUICK)
    announce_next_hop(r3, "10.0.3.1", UNRESOLVED)
    wait_for(r1_is(r1, "damped"), "the route suppressed at r1", count=15)
    wait_for(r1_reused(r1), "the end of the suppression at r1", count=90)
    wait_for(vpn_has(r1, False), "the copy of a route not valid at r1", count=10)
    wait_for(r1_is(r1, "invalid"), "the route of an unresolved next hop at r1")
    wait_for(vpn_has(r2, False), "the route not valid at r2")
    bgp_copies.check("the route reused at an unresolved next hop")


def test_next_hop_resolved_while_history(tgen):
    """The next hop of a route kept as history resolves. The same
    announcement again makes the route valid at r1, and r2 has it."""
    r1, r2, r3 = routers(tgen)
    red_damping(r1, {"enabled": False})
    # the network as r3_announces() writes it, so its next announcement is the same
    r3_announces(r3, False)
    wait_for(r1_is(r1, None), "the route gone at r1")
    r3_announces(r3, True)
    wait_for(r1_is(r1, "invalid"), "the route of an unresolved next hop at r1")
    red_damping(r1, NOT_SUPPRESSING)
    r3_announces(r3, False)
    wait_for(r1_is(r1, "history"), "the route kept as history at r1")
    r1.cmd_raises("ip addr add 198.51.100.1/24 dev r1-eth1")
    wait_for(r1_resolves(r1, UNRESOLVED), "the next hop resolved at r1")
    r3_announces(r3, True)
    wait_for(r1_is(r1, "valid"), "the route announced again at r1", count=20)
    wait_for(vpn_has(r2, True), "the route announced again at r2")
    bgp_copies.check("the next hop resolved while the route was history")
    r1.cmd_raises("ip addr del 198.51.100.1/24 dev r1-eth1")


def r1_flaps(r1, want):
    "A check: dampening knows want flaps of r1's path of the route."

    def check():
        out = r1.vtysh_json("show bgp vrf red ipv4 unicast %s json" % ROUTE) or {}
        flaps = [
            path.get("dampeningFlapCount", 0)
            for path in out.get("paths", [])
            if path.get("peer", {}).get("peerId") == R3
        ]
        return None if flaps == [want] else "the flaps known: %s" % flaps

    return check


def blue_has(r1, want):
    "A check: BLUE at r1 has the route from RED (want) or not."

    def check():
        out = r1.vtysh_json("show bgp vrf blue ipv4 unicast %s json" % ROUTE)
        if out is None:
            return "r1 did not answer"
        paths = len(out.get("paths", []))
        return None if paths == (1 if want else 0) else "BLUE has %d paths" % paths

    return check


def red_session(r1, address, state):
    "The admin-state of RED's neighbor address: its session ends or comes back."
    neighbor = {"neighbor": [{"address": address, "admin-state": state}]}
    edit_ok(r1, "merge", tenant_path("RED"), {MODULE: neighbor})


def test_imported_in_another_tenant(tgen):
    """BLUE imports what RED exports: it has r3's route. r4's session ends:
    what is announced to a neighbor holds the destination in RED's table, and
    from here on the copies alone are to hold it."""
    r1, _, r3 = routers(tgen)
    red_session(r1, R4, "disable")
    red_damping(r1, {"enabled": False})
    announce_next_hop(r3, "10.0.3.1", R3)
    wait_for(r1_is(r1, "valid"), "the route of r3's own next hop at r1")
    make_vrf(r1, "blue", 20, "10.0.5.1")
    edit_ok(r1, "merge", vrf_xpath("BLUE"), vrf_entry("BLUE", "blue", BLUE))
    wait_for(blue_has(r1, True), "r3's route in BLUE")
    bgp_copies.check("the route imported in BLUE")


@pytest.mark.parametrize(
    "parameters,state",
    [(NOT_SUPPRESSING, "valid"), (ONE_FLAP, "damped")],
    ids=["flap-known", "suppressed"],
)
def test_session_ends_after_a_flap(tgen, parameters, state):
    """r3's route flapped: dampening knows it and uses it, or suppresses it.
    r3's session ends: the route goes with its copies. The session back, the
    route is there again and dampening knows nothing of it.

    Another route of r3, kept as history, has no copy: RED's selection is
    asked for it first, so it takes r3's route out of RED's table while its
    copies still wait for the selections of the default instance and BLUE."""
    r1, _, r3 = routers(tgen)
    red_damping(r1, parameters)
    r3_announces(r3, True, EARLIER)
    wait_for(r1_is(r1, "valid", prefix=EARLIER), "r3's earlier route at r1")
    r3_announces(r3, False, EARLIER)
    wait_for(r1_is(r1, "history", prefix=EARLIER), "the earlier route as history")
    r3_announces(r3, False)
    wait_for(r1_is(r1, "history"), "the route kept as history at r1")
    r3_announces(r3, True)
    wait_for(r1_is(r1, state), "the route announced again at r1")
    wait_for(r1_flaps(r1, 1), "the flap of the route at r1")
    wait_for(blue_has(r1, state == "valid"), "the route in BLUE after the flap")

    red_session(r1, R3, "disable")
    wait_for(r1_is(r1, None), "the route gone at r1")
    wait_for(blue_has(r1, False), "the route gone in BLUE", count=10)
    died = r1.check_router_running()
    assert died == "", "r1 after the end of r3's session: %s" % died
    bgp_copies.check("the end of the session after a flap")

    red_session(r1, R3, "enable")
    wait_for(r1_is(r1, "valid"), "the route back at r1", count=90)
    wait_for(r1_flaps(r1, 0), "the flaps of the route back at r1", count=10)
    wait_for(blue_has(r1, True), "the route back in BLUE")
    bgp_copies.check("the session back after a flap")


def test_memory_leak(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
