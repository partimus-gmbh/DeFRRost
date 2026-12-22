# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The self UPA path of a prefix has one owner: the aggregate with UPA that
covers it, else the global UPA (upa originate-all). A source removed hands
the prefix to the other one when that one still wants it.

r3 (AS 65003) announces 10.60.1.0/24 to r1 (AS 65001, router-id
10.255.0.1), which has the aggregate 10.60.0.0/16 and sends UPA to r2 (AS
65002). r3 withdraws 10.60.1.0/24, so r1 originates a UPA for it when a
source wants it. The global UPA has no D-bit, the aggregate's has one: r2
sees which source owns the path. Where a step must leave r2's state as it
was, a marker route of r3 announced behind it shows that r1 got that far.

- Global first, then the aggregate with UPA: the aggregate's D-bit. The
  aggregate's UPA removed: the global one takes over (no D-bit).
- Global first, then the aggregate with UPA, then the global UPA removed:
  the aggregate keeps its path (D-bit).
- The aggregate with UPA first, then the global one: the aggregate's
  D-bit. The aggregate's UPA removed: the global one takes over. Both
  removed: no UPA.

What r2 makes of the prefix follows each announcement of r1, which
replaces the one before without a withdrawal: the UPA with its D-bit after
the route installs a discard route, the route after the UPA is no UPA any
more and forwards to r1.
"""

import os
import sys

import pytest
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from af_settings_lib import bgp_merge, bgp_xpath, vtysh_json, wait_for
from lib.mgmt_edit import edit_ok

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

UPA = "unreachable-prefix-announcement"

PREFIX = "10.60.1.0/24"
DROP = "upa:10.255.0.1:drop"
NO_DROP = "upa:10.255.0.1:no-drop"


@pytest.fixture(scope="module")
def tgen(request):
    "r1 with r2 on s1 and r3 on s2, each with its configuration of upa/."
    tgen = Topogen({"s1": ("r1", "r2"), "s2": ("r1", "r3")}, request.module.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        router.load_frr_config(os.path.join(CWD, "upa", name, "frr.conf"))
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def global_upa(tgen, on):
    "r1's UPA of every unreachable prefix in IPv4 unicast on or off."
    bgp_merge(
        tgen.gears["r1"],
        {"address-family": {"ipv4-unicast": {UPA: {"originate-for-all-prefixes": on}}}},
    )


def aggregate(tgen, prefix, upa=None, drop=False):
    """r1's aggregate prefix in IPv4 unicast, with UPA (upa True, with the
    D-bit when drop), without (upa False) or removed (upa None)."""
    path = bgp_xpath() + "/address-family/ipv4-unicast/aggregate[prefix='%s']" % prefix
    if upa is None:
        edit_ok(tgen.gears["r1"], "remove", path)
    elif not upa:
        edit_ok(tgen.gears["r1"], "remove", path + "/" + UPA)
    else:
        entry = {"prefix": prefix, UPA: {"enabled": True, "drop": drop}}
        bgp_merge(
            tgen.gears["r1"],
            {"address-family": {"ipv4-unicast": {"aggregate": [entry]}}},
        )


def r3_network(tgen, announce, prefix=PREFIX):
    "r3 announces prefix (announce) or withdraws it."
    if announce:
        bgp_merge(
            tgen.gears["r3"],
            {"address-family": {"ipv4-unicast": {"network": [{"prefix": prefix}]}}},
        )
    else:
        edit_ok(
            tgen.gears["r3"],
            "remove",
            bgp_xpath() + "/address-family/ipv4-unicast/network[prefix='%s']" % prefix,
        )


def r2_sees(tgen, want):
    """A check: r2's route of the prefix carries the UPA want (DROP,
    NO_DROP), or r2 has no UPA of it (want None)."""

    def check():
        route = vtysh_json(tgen.gears["r2"], "show bgp ipv4 unicast %s json" % PREFIX)
        upa = None
        for path in route.get("paths", []):
            words = path.get("extendedCommunity", {}).get("string", "").split()
            upa = next((w for w in words if w.startswith("upa:")), upa)
        if upa != want:
            return "r2 has the UPA %s, not %s" % (upa, want)
        return None

    return check


def r2_has_the_route(tgen):
    "A check: r2 has r3's route of the prefix (not a UPA)."

    def check():
        route = vtysh_json(tgen.gears["r2"], "show bgp ipv4 unicast %s json" % PREFIX)
        for path in route.get("paths", []):
            if "65003" in path.get("aspath", {}).get("string", ""):
                return None
        return "r2 has no route of r3 for %s" % PREFIX

    return check


def marker(tgen, prefix):
    """r3 announces prefix and r2 has it. r1 handles it after what was
    queued before, so a change that would show at r2 shows by then: a
    state that must not change is checked behind a marker."""
    r3_network(tgen, True, prefix)

    def check():
        route = vtysh_json(tgen.gears["r2"], "show bgp ipv4 unicast %s json" % prefix)
        return None if route.get("paths") else "r2 does not have %s" % prefix

    wait_for(check, "the marker %s at r2" % prefix)


def back_to_start(tgen):
    "No UPA source, r3 announces the prefix again, r2 has its route."
    global_upa(tgen, False)
    aggregate(tgen, "10.60.0.0/16", False)
    r3_network(tgen, True)
    wait_for(r2_has_the_route(tgen), "r3's route at r2")
    wait_for(r2_sees(tgen, None), "no UPA at r2")


def test_converged(tgen):
    "r2 has r3's route through r1."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    wait_for(r2_has_the_route(tgen), "r3's route at r2")


def test_global_first_aggregate_removed(tgen):
    """Global, then the aggregate's UPA: the aggregate owns the path. The
    aggregate's UPA removed: the global UPA takes over."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    global_upa(tgen, True)
    r3_network(tgen, False)
    wait_for(r2_sees(tgen, NO_DROP), "the global UPA")

    aggregate(tgen, "10.60.0.0/16", True, drop=True)
    wait_for(r2_sees(tgen, DROP), "the aggregate's UPA over the global one")

    aggregate(tgen, "10.60.0.0/16", False)
    wait_for(r2_sees(tgen, NO_DROP), "the global UPA after the aggregate's")
    back_to_start(tgen)


def test_global_first_global_removed(tgen):
    """Global, then the aggregate's UPA, then the global UPA removed: the
    aggregate keeps its path."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    global_upa(tgen, True)
    r3_network(tgen, False)
    wait_for(r2_sees(tgen, NO_DROP), "the global UPA")

    aggregate(tgen, "10.60.0.0/16", True, drop=True)
    wait_for(r2_sees(tgen, DROP), "the aggregate's UPA over the global one")

    global_upa(tgen, False)
    marker(tgen, "10.60.11.0/24")
    wait_for(r2_sees(tgen, DROP), "the aggregate's UPA after the global one")
    back_to_start(tgen)


def test_aggregate_first(tgen):
    """The aggregate's UPA, then the global one: the aggregate's path. The
    aggregate's UPA removed: the global UPA takes over. Both removed: no
    UPA."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    aggregate(tgen, "10.60.0.0/16", True, drop=True)
    r3_network(tgen, False)
    wait_for(r2_sees(tgen, DROP), "the aggregate's UPA")

    global_upa(tgen, True)
    marker(tgen, "10.60.12.0/24")
    wait_for(r2_sees(tgen, DROP), "the aggregate's UPA with the global one on")

    aggregate(tgen, "10.60.0.0/16", False)
    wait_for(r2_sees(tgen, NO_DROP), "the global UPA after the aggregate's")

    global_upa(tgen, False)
    wait_for(r2_sees(tgen, None), "no UPA after both")
    back_to_start(tgen)


def r2_prefix(tgen, upa):
    """A check: r2 lists the prefix as a UPA and discards it (upa), or does
    neither and forwards it to r1."""

    def check():
        r2 = tgen.gears["r2"]
        listed = [
            entry.get("network")
            for entry in vtysh_json(
                r2, "show bgp ipv4 unicast upa %s json" % PREFIX
            ).get("routes", [])
        ]
        if listed != ([PREFIX] if upa else []):
            return "r2 lists as UPA %s" % listed
        entries = vtysh_json(r2, "show ip route %s json" % PREFIX).get(PREFIX, [])
        hops = [hop for entry in entries for hop in entry.get("nexthops", [])]
        discards = [bool(hop.get("unreachable")) for hop in hops]
        via = [hop.get("ip") for hop in hops]
        if upa and discards != [True]:
            return "r2 does not discard the prefix: %s" % hops
        if not upa and (any(discards) or via != ["10.0.5.1"]):
            return "r2 does not forward the prefix to r1: %s" % hops
        return None

    return check


def r2_sessions(tgen):
    "How often r2's session with r1 has come up, 0 while it is down."
    peer = vtysh_json(tgen.gears["r2"], "show bgp neighbors 10.0.5.1 json")
    peer = peer.get("10.0.5.1", {})
    if peer.get("bgpState") != "Established":
        return 0
    return peer.get("connectionsEstablished", 0)


def test_upa_after_the_route(tgen):
    "The UPA replaces r3's route at r2, then r3's route the UPA."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    wait_for(r2_prefix(tgen, False), "r3's route at r2 before")
    aggregate(tgen, "10.60.0.0/16", True, drop=True)
    r3_network(tgen, False)
    wait_for(r2_sees(tgen, DROP), "the aggregate's UPA")
    wait_for(r2_prefix(tgen, True), "the UPA in place of the route")

    r3_network(tgen, True)
    wait_for(r2_has_the_route(tgen), "r3's route at r2 again")
    wait_for(r2_prefix(tgen, False), "the route in place of the UPA")
    back_to_start(tgen)


def test_route_after_the_first_upa(tgen):
    "The UPA is the first r2 hears of the prefix, then r3's route replaces it."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    aggregate(tgen, "10.60.0.0/16", True, drop=True)
    r3_network(tgen, False)
    wait_for(r2_sees(tgen, DROP), "the aggregate's UPA")
    before = r2_sessions(tgen)
    tgen.gears["r2"].vtysh_cmd("clear bgp ipv4 unicast 10.0.5.1")

    def cleared():
        now = r2_sessions(tgen)
        return None if now > before else "%s sessions with r1, as before" % now

    wait_for(cleared, "a new session of r2 with r1")
    wait_for(r2_sees(tgen, DROP), "the aggregate's UPA after the clear")
    wait_for(r2_prefix(tgen, True), "the first UPA")

    r3_network(tgen, True)
    wait_for(r2_has_the_route(tgen), "r3's route at r2 again")
    wait_for(r2_prefix(tgen, False), "the route in place of the first UPA")
    back_to_start(tgen)
