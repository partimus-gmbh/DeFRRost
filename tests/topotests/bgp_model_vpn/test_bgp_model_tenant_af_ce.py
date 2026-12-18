#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The families of the
BGP of a tenant at the CEs behind it, observed where it shows.
test_bgp_model_tenant_af_settings.py and
test_bgp_model_tenant_af_redistribute.py read r1's own tables; this module asks
the CEs.

Topology of tenant_neighbor_lib.py (the files r1..r4 of this
directory), with a Topogen of its own: r1 runs bgpd --model with the
base instance (AS 65001, r2 its neighbor) and the tenant RED on the VRF
red (table 10, the base instance's AS). r3 (AS 65003) is RED's neighbor
at 192.0.2.2 for IPv4, r4 (AS 65004) RED's interface neighbor on r1-eth2
for IPv4 and IPv6 (this module activates IPv6 unicast at both ends). The
kernel routes 10.9.1.0/24 and 2001:db8:91::/64 are in table 10.

- A network of RED: r3 and r4 have it from AS 65001, ORIGIN IGP; removed,
  gone. A network with backdoor true is not announced; false and unset:
  r3 has it.
- An aggregate over a network of RED, IPv4 at r3 and IPv6 at r4: the
  aggregate and the network; summary-only true: the aggregate alone;
  false and unset: both; the aggregate removed: the network alone.
- redistribute kernel in RED: r3 has 10.9.1.0/24 with ORIGIN incomplete
  and MED 50, then 60, then none (metric unset); r4 has 2001:db8:91::/64
  with MED 7; removed, gone.
- Dampening of RED: r3's route flaps once. enabled (suppress-threshold
  below one penalty): r1 holds the path damped and r4 lacks r3's route;
  enabled false: r4 has it again and a flap keeps it; enabled again: one
  flap takes it from r4; the container removed (unset): r4 has it again
  and a flap keeps it.
- distance-by-source of r3's address and distance external: the
  distance of r3's route in zebra's table of red (r1, the only place it
  shows; it needs a CE's route).
- r2, the base instance's neighbor, never has a route of RED.
- The CEs' tables of the final tree after the live edits are the ones
  after a restart of r1's bgpd and after a cold start of r1, each read on
  sessions newer than the read before and without stale paths.

Not asked at a CE, with the reason: maximum-paths (r1 sends a CE its best
path only, and r3 and r4 have different AS paths, so r1 has no two equal
paths); UPA (the neighbor leaf upa is not built, so no UPA path leaves
r1); prefer-global-next-hop (it chooses the next hop r1 gives zebra for
a CE's IPv6 route; r4-eth0 has no global address in this topology); the
multicast families (the CEs exchange unicast). Those stay in
test_bgp_model_tenant_af_settings.py, read in bgpd's state text.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.mgmt_edit import config_loads_ok
from tenant_af_lib import (
    NO_ANSWER,
    commit_tenant,
    remove_tenant,
    vtysh_json,
    zebra_has,
)
from tenant_lib import (
    backend,
    cold_start,
    established,
    neighbor,
    restart_bgpd,
    wait_for,
)
from tenant_neighbor_lib import (
    NET3,
    R1,
    R4_IF,
    RED_IF,
    BASE_AS,
    ce3,
    commit_base,
    commit_red,
    make_red,
    route_via,
    start,
    talks_to,
    peer_merge,
    peer_remove,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

# RED's prefixes: a network and its aggregate per IP version, a network
# with backdoor, the kernel routes of table 10
NETWORK = "10.81.1.0/24"
AGGREGATE = "10.81.0.0/16"
NETWORK6 = "2001:db8:81:1::/64"
AGGREGATE6 = "2001:db8:81::/48"
BACKDOOR = "10.83.1.0/24"
KERNEL = "10.9.1.0/24"
KERNEL6 = "2001:db8:91::/64"
RED_TABLE = 10
PREFIXES = [NETWORK, AGGREGATE, BACKDOOR, KERNEL]
PREFIXES6 = [NETWORK6, AGGREGATE6, KERNEL6]

# A path as a CE shows it (ce_paths()): AS path, MED (None: none), ORIGIN, stale
# a network of bgpd goes out with MED 0
ORIGINATED = [(str(BASE_AS), 0, "IGP", False)]


def redistributed(med):
    "The path of a route RED redistributes, with the MED med (None: none)."
    return [(str(BASE_AS), med, "incomplete", False)]


# r3's route at r4, through RED
VIA_RED = "%s 65003" % BASE_AS

# One flap of a route gives the penalty 1000 (DEFAULT_PENALTY, bgpd/bgp_damp.h):
# above the suppress-threshold, and far above the reuse-threshold for minutes
DAMP = {
    "enabled": True,
    "half-life": 5,
    "reuse-threshold": 400,
    "suppress-threshold": 500,
    "max-suppress-time": 20,
}

# r3's address in red, for distance-by-source
CE_SUBNET = "192.0.2.0/24"

# the CEs and their neighbor r1 (r4's is the interface)
PEERS = (("r2", R1), ("r3", R1), ("r4", R4_IF))
# the same answer in this many reads in a row is a settled one
SETTLE = 3


@pytest.fixture(scope="module")
def tgen(request):
    "r1 to r2 on s1, to r3 on s2, to r4 on s3."
    tgen = start(request, {"s1": ("r1", "r2"), "s2": ("r1", "r3"), "s3": ("r1", "r4")})
    yield tgen
    tgen.stop_topology()


def ce4_dual():
    "The entry of r4, RED's interface neighbor on r1-eth2, with IPv6 unicast."
    return {
        "interface": RED_IF,
        "remote-as": "external",
        "address-family": {"ipv6-unicast": {"admin-state": "enable"}},
    }


def kernel_route(router, prefix, table):
    "A blackhole route of prefix in the kernel table table of router."
    router.cmd_raises(
        "ip %sroute replace blackhole %s table %d"
        % ("-6 " if ":" in prefix else "", prefix, table)
    )


def ce_paths(router, afi, prefixes):
    """Of prefixes, those in router's BGP table of afi unicast, each with
    its paths (AS path, MED or None, ORIGIN, stale), sorted. None where
    the show printed no table."""
    out = vtysh_json(router, "show bgp %s unicast json" % afi)
    if out is None or "routes" not in out:
        return None
    return {
        prefix: sorted(
            (
                (
                    path.get("path"),
                    path.get("metric"),
                    path.get("origin"),
                    bool(path.get("stale")),
                )
                for path in paths
            ),
            key=repr,
        )
        for prefix, paths in out["routes"].items()
        if prefix in prefixes
    }


def ce_has(router, want, afi="ipv4"):
    """A check: of the prefixes of want (prefix: paths, None: no route),
    router has exactly those paths (ce_paths())."""

    def check():
        got = ce_paths(router, afi, want)
        if got is None:
            return "%s: no %s table" % (router.name, afi)
        differ = {
            prefix: got.get(prefix)
            for prefix, paths in want.items()
            if got.get(prefix) != paths
        }
        if not differ:
            return None
        return "%s %s: %s where %s was due" % (
            router.name,
            afi,
            differ,
            {prefix: want[prefix] for prefix in differ},
        )

    return check


def nothing_at_r2(r2):
    "A check: r2, the base instance's neighbor, has no route of RED."

    def check():
        got = [ce_paths(r2, "ipv4", PREFIXES), ce_paths(r2, "ipv6", PREFIXES6)]
        return None if got == [{}, {}] else "r2 has routes of RED: %s" % got

    return check


def r3_path_at_r1(r1):
    """The state of r3's path to NET3 in r1's table of red: None (no
    path), "history" (withdrawn, kept by dampening), "damped" (announced
    and suppressed), "valid" or "invalid", NO_ANSWER where the show did
    not answer. The show of a prefix prints a
    path in detail (route_vty_out_detail()), with the keys of the detail
    form: dampeningHistoryEntry, dampeningSuppressed (shown only where the
    path is no history entry; a withdrawn path over the suppress-threshold
    has both flags), valid (true only for a valid path that is no history
    entry). "history" and "damped" are the keys of the table form."""
    out = vtysh_json(r1, "show bgp vrf red ipv4 unicast %s json" % NET3)
    if out is None:
        return NO_ANSWER
    states = (
        ("dampeningHistoryEntry", "history"),
        ("dampeningSuppressed", "damped"),
        ("valid", "valid"),
    )
    for path in out.get("paths", []):
        if path.get("aspath", {}).get("string") != "65003":
            continue
        for key, state in states:
            if path.get(key) is True:
                return state
        return "invalid"
    return None


def r3_path_is(r1, want):
    "A check: r3's path to NET3 at r1 is in one of the states of want."

    def check():
        got = r3_path_at_r1(r1)
        return None if got in want else "r3's path at r1 is %s, not %s" % (got, want)

    return check


def r3_announces(r3, announce):
    "r3 announces NET3 (announce) or withdraws it."
    if announce:
        family = {"ipv4-unicast": {"network": [{"prefix": NET3}]}}
        peer_merge(r3, **{"address-family": family})
    else:
        peer_remove(r3, "/address-family/ipv4-unicast/network[prefix='%s']" % NET3)


def flap(r1, r3, after):
    """r3 withdraws NET3 and, once r1 took the withdrawal, announces it
    again: r1's path is then in the state after (r3_path_at_r1())."""
    r3_announces(r3, False)
    wait_for(r3_path_is(r1, (None, "history")), "r1 kept r3's withdrawn route")
    r3_announces(r3, True)
    wait_for(r3_path_is(r1, (after,)), "r3's route at r1 after the flap")


def peer_states(tgen):
    "Per CE, the state of its session to r1 and its count of sessions."
    got = {}
    for name, address in PEERS:
        peer = neighbor(tgen.gears[name], address) or {}
        got[name] = (peer.get("bgpState"), peer.get("connectionsEstablished", 0))
    return got


def settled(tgen, observe, want=None, newer_than=None, when="live"):
    """A check for wait_for(), and the dict it fills: observe() gave the
    same answer SETTLE reads in a row while every session of PEERS was
    Established and the same one; where want is given, that answer is
    want; where newer_than (peer_states()) is given, every session is a
    later one than there. The dict holds the answer ("got") and the
    sessions ("peers")."""
    run = {"count": 0, "got": None, "peers": None}

    def check():
        before = peer_states(tgen)
        got = observe()
        after = peer_states(tgen)
        problem = None
        if before != after or any(
            state != "Established" for state, _ in after.values()
        ):
            problem = "the sessions are not settled: %s, then %s" % (before, after)
        elif newer_than is not None and any(
            after[name][1] <= newer_than[name][1] for name in after
        ):
            problem = "a session is not newer than %s: %s" % (newer_than, after)
        elif want is not None and got != want:
            problem = "%s where %s was due" % (got, want)
        if problem:
            run["count"] = 0
            return "%s: %s" % (when, problem)
        if run["count"] and (got, after) == (run["got"], run["peers"]):
            run["count"] += 1
        else:
            run.update(count=1, got=got, peers=after)
        if run["count"] < SETTLE:
            return "%s: %s, the same in %d reads of %d" % (
                when,
                got,
                run["count"],
                SETTLE,
            )
        return None

    return check, run


def same_at_the_ces(tgen, observe, what):
    """The CEs' tables that the live edits reached (observe()) are the ones
    after a restart of r1's bgpd, which takes mgmtd's running, and after a
    cold start of r1, which loads the saved file (tenant_lib.cold_start()).
    Each read is settled on sessions newer than those of the read before,
    so that no table from before a restart (or a stale path a CE keeps as
    a graceful restart helper) passes."""
    r1 = tgen.gears["r1"]
    check, live = settled(tgen, observe)
    wait_for(check, what)
    peers = tuple((tgen.gears[name], address) for name, address in PEERS)
    restart_bgpd(r1, peers=peers)
    check, restarted = settled(
        tgen, observe, live["got"], live["peers"], "%s after a restart of bgpd" % what
    )
    wait_for(check, what, count=90)
    check, _ = settled(
        tgen,
        observe,
        live["got"],
        restarted["peers"],
        "%s after a cold start" % what,
    )
    cold_start(r1, check, what, peers=peers)


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    for router in tgen.routers().values():
        config_loads_ok(router)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_red_with_its_ces(tgen):
    """The base instance with r2; the VRF red with its kernel routes; RED
    with r3 and r4 (IPv6 unicast at both ends of r4's session)."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3, r4 = (tgen.gears[name] for name in ("r1", "r2", "r3", "r4"))
    commit_base(r1)
    wait_for(established(r2, R1), "r2 never reached r1")
    make_red(r1)
    kernel_route(r1, KERNEL, RED_TABLE)
    kernel_route(r1, KERNEL6, RED_TABLE)
    commit_red(
        r1,
        neighbor=[ce3()],
        **{"interface-neighbor": [ce4_dual()], "network-requires-rib-route": False}
    )
    family = {"ipv6-unicast": {"admin-state": "enable"}}
    peer_merge(
        r4, **{"interface-neighbor": [{"interface": R4_IF, "address-family": family}]}
    )
    wait_for(talks_to(r3, R1, BASE_AS), "r3 does not talk to RED", count=90)
    wait_for(talks_to(r4, R4_IF, BASE_AS), "r4 does not talk to RED", count=90)
    wait_for(route_via(r4, NET3, VIA_RED), "r4 lacks r3's route")


def test_a_network_at_the_ces(tgen):
    """A network of RED at r3 and r4; a network with backdoor true is not
    announced, false and unset it is; the networks removed, gone."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3, r4 = (tgen.gears[name] for name in ("r1", "r2", "r3", "r4"))
    backdoor = "ipv4-unicast/network[prefix='%s']" % BACKDOOR
    # one commit: the network that reaches r3 shows that the backdoor's was applied
    commit_tenant(
        r1,
        "RED",
        {
            "ipv4-unicast": {
                "network": [
                    {"prefix": NETWORK},
                    {"prefix": BACKDOOR, "backdoor": True},
                ]
            }
        },
    )
    wait_for(ce_has(r3, {NETWORK: ORIGINATED, BACKDOOR: None}), "backdoor true")
    wait_for(ce_has(r4, {NETWORK: ORIGINATED, BACKDOOR: None}), "r4, backdoor true")
    commit_tenant(
        r1,
        "RED",
        {"ipv4-unicast": {"network": [{"prefix": BACKDOOR, "backdoor": False}]}},
    )
    wait_for(ce_has(r3, {BACKDOOR: ORIGINATED}), "backdoor false")
    commit_tenant(
        r1,
        "RED",
        {"ipv4-unicast": {"network": [{"prefix": BACKDOOR, "backdoor": True}]}},
    )
    wait_for(ce_has(r3, {BACKDOOR: None}), "backdoor true again")
    remove_tenant(r1, "RED", backdoor + "/backdoor")
    wait_for(ce_has(r3, {BACKDOOR: ORIGINATED}), "backdoor unset")
    remove_tenant(r1, "RED", backdoor)
    remove_tenant(r1, "RED", "ipv4-unicast/network[prefix='%s']" % NETWORK)
    wait_for(ce_has(r3, {NETWORK: None, BACKDOOR: None}), "the networks removed")
    wait_for(ce_has(r4, {NETWORK: None, BACKDOOR: None}), "r4, the networks removed")
    wait_for(nothing_at_r2(r2), "a route of RED at r2")


def aggregate_at_a_ce(r1, ce, family, network, aggregate, afi):
    """An aggregate of RED over its network in family, as ce sees it: both;
    summary-only true: the aggregate alone; false, true again and unset:
    as written; the aggregate removed: the network alone."""
    entry = "%s/aggregate[prefix='%s']" % (family, aggregate)
    commit_tenant(
        r1,
        "RED",
        {
            family: {
                "network": [{"prefix": network}],
                "aggregate": [{"prefix": aggregate}],
            }
        },
    )
    both = {network: ORIGINATED, aggregate: ORIGINATED}
    alone = {network: None, aggregate: ORIGINATED}
    wait_for(ce_has(ce, both, afi), "the aggregate and its network")
    for summary, want in ((True, alone), (False, both), (True, alone)):
        commit_tenant(
            r1,
            "RED",
            {family: {"aggregate": [{"prefix": aggregate, "summary-only": summary}]}},
        )
        wait_for(ce_has(ce, want, afi), "summary-only %s" % summary)
    remove_tenant(r1, "RED", entry + "/summary-only")
    wait_for(ce_has(ce, both, afi), "summary-only unset")
    remove_tenant(r1, "RED", entry)
    wait_for(
        ce_has(ce, {network: ORIGINATED, aggregate: None}, afi), "the aggregate removed"
    )
    remove_tenant(r1, "RED", "%s/network[prefix='%s']" % (family, network))
    wait_for(ce_has(ce, {network: None}, afi), "the network removed")


def test_an_aggregate_at_r3(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r3 = tgen.gears["r1"], tgen.gears["r3"]
    aggregate_at_a_ce(r1, r3, "ipv4-unicast", NETWORK, AGGREGATE, "ipv4")
    wait_for(nothing_at_r2(tgen.gears["r2"]), "a route of RED at r2")


def test_an_ipv6_aggregate_at_r4(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r4 = tgen.gears["r1"], tgen.gears["r4"]
    aggregate_at_a_ce(r1, r4, "ipv6-unicast", NETWORK6, AGGREGATE6, "ipv6")
    wait_for(nothing_at_r2(tgen.gears["r2"]), "a route of RED at r2")


def kernel(metric=None):
    "The entry kernel of the list redistribute, with metric where given."
    entry = {"protocol": "kernel"}
    if metric is not None:
        entry["metric"] = metric
    return entry


def test_redistribution_at_the_ces(tgen):
    """RED's kernel routes at r3 (IPv4) and r4 (IPv6): ORIGIN incomplete,
    the metric as MED, written, changed and unset; removed, gone."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3, r4 = (tgen.gears[name] for name in ("r1", "r2", "r3", "r4"))
    entry = "ipv4-unicast/redistribute[protocol='kernel']"
    commit_tenant(r1, "RED", {"ipv4-unicast": {"redistribute": [kernel(50)]}})
    wait_for(ce_has(r3, {KERNEL: redistributed(50)}), "metric 50")
    commit_tenant(r1, "RED", {"ipv4-unicast": {"redistribute": [kernel(60)]}})
    wait_for(ce_has(r3, {KERNEL: redistributed(60)}), "metric 60")
    remove_tenant(r1, "RED", entry + "/metric")
    # without a metric the route has the metric of the kernel route, 0
    wait_for(ce_has(r3, {KERNEL: redistributed(0)}), "metric unset")
    commit_tenant(r1, "RED", {"ipv6-unicast": {"redistribute": [kernel(7)]}})
    wait_for(ce_has(r4, {KERNEL6: redistributed(7)}, "ipv6"), "IPv6 metric 7")
    remove_tenant(r1, "RED", entry)
    wait_for(ce_has(r3, {KERNEL: None}), "IPv4 redistribution removed")
    wait_for(ce_has(r4, {KERNEL6: redistributed(7)}, "ipv6"), "IPv6 went with IPv4")
    remove_tenant(r1, "RED", "ipv6-unicast/redistribute[protocol='kernel']")
    wait_for(ce_has(r4, {KERNEL6: None}, "ipv6"), "IPv6 redistribution removed")
    wait_for(nothing_at_r2(r2), "a route of RED at r2")


def test_dampening_at_a_ce(tgen):
    """r3's route flaps once; r4, the other CE, sees whether RED dampens:
    enabled, it lacks the route; enabled false, it has it again and keeps
    it through a flap; enabled again, it lacks it after a flap; the
    dampening removed, it has it again and keeps it through a flap."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r3, r4 = tgen.gears["r1"], tgen.gears["r3"], tgen.gears["r4"]
    via_red = {NET3: [(VIA_RED, None, "IGP", False)]}
    gone = {NET3: None}
    wait_for(r3_path_is(r1, ("valid",)), "r3's route at r1")

    commit_tenant(r1, "RED", {"ipv4-unicast": {"dampening": DAMP}})
    flap(r1, r3, "damped")
    wait_for(ce_has(r4, gone), "enabled: r4 has the damped route")

    commit_tenant(r1, "RED", {"ipv4-unicast": {"dampening": {"enabled": False}}})
    wait_for(r3_path_is(r1, ("valid",)), "enabled false: r1 still dampens")
    wait_for(ce_has(r4, via_red), "enabled false: r4 lacks the route")
    flap(r1, r3, "valid")
    wait_for(ce_has(r4, via_red), "enabled false: r4 lacks the route after a flap")

    commit_tenant(r1, "RED", {"ipv4-unicast": {"dampening": {"enabled": True}}})
    flap(r1, r3, "damped")
    wait_for(ce_has(r4, gone), "enabled again: r4 has the damped route")

    remove_tenant(r1, "RED", "ipv4-unicast/dampening")
    wait_for(r3_path_is(r1, ("valid",)), "unset: r1 still dampens")
    wait_for(ce_has(r4, via_red), "unset: r4 lacks the route")
    flap(r1, r3, "valid")
    wait_for(ce_has(r4, via_red), "unset: r4 lacks the route after a flap")


def test_the_distance_of_a_ce_route(tgen):
    """The distance of r3's route in zebra's table of red: 20 (eBGP);
    distance-by-source of r3's subnet 90, then 95; removed, 20; distance
    external 30; removed, 20. Only r1 shows it, and only with a CE's route."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    source = "ipv4-unicast/distance-by-source[prefix='%s']" % CE_SUBNET
    wait_for(zebra_has(r1, "red", {NET3: 20}), "r3's route in zebra")
    for distance in (90, 95):
        commit_tenant(
            r1,
            "RED",
            {
                "ipv4-unicast": {
                    "distance-by-source": [{"prefix": CE_SUBNET, "distance": distance}]
                }
            },
        )
        wait_for(zebra_has(r1, "red", {NET3: distance}), "distance-by-source")
    remove_tenant(r1, "RED", source)
    wait_for(zebra_has(r1, "red", {NET3: 20}), "distance-by-source removed")
    commit_tenant(r1, "RED", {"ipv4-unicast": {"distance": {"external": 30}}})
    wait_for(zebra_has(r1, "red", {NET3: 30}), "distance external")
    remove_tenant(r1, "RED", "ipv4-unicast/distance")
    wait_for(zebra_has(r1, "red", {NET3: 20}), "distance removed")


def test_the_ces_after_a_restart_and_a_cold_start(tgen):
    """The final tree: networks with summary-only aggregates in IPv4 and
    IPv6, a backdoor network, kernel redistribution with a metric in both,
    dampening enabled. The CEs' tables after the live edits are those
    after a restart of bgpd and after a cold start of r1."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r2, r3, r4 = (tgen.gears[name] for name in ("r2", "r3", "r4"))
    r1 = tgen.gears["r1"]
    commit_tenant(
        r1,
        "RED",
        {
            "ipv4-unicast": {
                "network": [
                    {"prefix": NETWORK},
                    {"prefix": BACKDOOR, "backdoor": True},
                ],
                "aggregate": [{"prefix": AGGREGATE, "summary-only": True}],
                "redistribute": [kernel(50)],
                "dampening": DAMP,
            },
            "ipv6-unicast": {
                "network": [{"prefix": NETWORK6}],
                "aggregate": [{"prefix": AGGREGATE6, "summary-only": True}],
                "redistribute": [kernel(7)],
            },
        },
    )

    def observe():
        return {
            "r3": ce_paths(r3, "ipv4", PREFIXES),
            "r4": ce_paths(r4, "ipv4", PREFIXES + [NET3]),
            "r4 ipv6": ce_paths(r4, "ipv6", PREFIXES6),
            "r2": [ce_paths(r2, "ipv4", PREFIXES), ce_paths(r2, "ipv6", PREFIXES6)],
        }

    # the network and NETWORK6 under their summary-only aggregates, the
    # backdoor network not announced
    red4 = {AGGREGATE: ORIGINATED, KERNEL: redistributed(50)}
    want = {
        "r3": red4,
        "r4": dict(red4, **{NET3: [(VIA_RED, None, "IGP", False)]}),
        "r4 ipv6": {AGGREGATE6: ORIGINATED, KERNEL6: redistributed(7)},
        "r2": [{}, {}],
    }

    def as_written():
        got = observe()
        return None if got == want else "%s where %s was due" % (got, want)

    wait_for(as_written, "the families of RED at the CEs")
    same_at_the_ces(tgen, observe, "the families of RED at the CEs")


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
