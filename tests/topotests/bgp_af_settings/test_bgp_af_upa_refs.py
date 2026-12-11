# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The self UPA path of a prefix is made from the default attributes, whose
empty AS path the builder holds a reference of until the attributes are
interned. That reference goes back on every return, also when the path in
place is already the one its owner wants. The owner is the longest
aggregate with UPA that wants the prefix, found by a lookup in the table
of aggregates.

r3 (AS 65003) announces 10.60.1.0/24 to r1 (AS 65001, router ID
10.255.0.1), which sends UPA to r2 (AS 65002). r3 withdraws the prefix,
so r1 originates a UPA for it when a source wants it. r1's count of
references of the empty AS path is read from "show bgp paths".

- The aggregate 10.60.0.0/16 with UPA and drop owns the path, the global
  UPA set and removed five times: each finds the path in place; the count
  of references stays.
- The aggregates 10.60.0.0/16 with UPA and drop and 10.60.0.0/20 with UPA
  without drop: the /20 owns the path (no D-bit). The /20's UPA removed:
  the /16 owns it (D-bit).
"""

import os
import re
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
    "r1 with r2 on s1 and r3 on s2, each with its configuration of upa_refs/."
    tgen = Topogen({"s1": ("r1", "r2"), "s2": ("r1", "r3")}, request.module.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        router.load_frr_config(os.path.join(CWD, "upa_refs", name, "frr.conf"))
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


def empty_path_refs(router):
    """The count of references of the empty AS path in router's bgpd (a
    line "[ADDRESS:KEY] (COUNT) " of show bgp paths without a path after
    it), None where there is none."""
    for line in router.vtysh_cmd("show bgp paths").splitlines():
        found = re.match(r"^\[[^\]]+\] \((\d+)\)\s*$", line)
        if found:
            return int(found.group(1))
    return None


def refs_are(router, want):
    "A check: the empty AS path of router has want references."

    def check():
        got = empty_path_refs(router)
        return None if got == want else "%s references, not %s" % (got, want)

    return check


def test_converged(tgen):
    "r2 has r3's route through r1."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    wait_for(r2_has_the_route(tgen), "r3's route at r2")


def test_the_path_in_place_gives_its_reference_back(tgen):
    """The aggregate's UPA owns the path, the global UPA set and removed
    five times: each finds the aggregate's path in place; the count of
    references of the empty AS path stays."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    aggregate(tgen, "10.60.0.0/16", True, drop=True)
    r3_network(tgen, False)
    wait_for(r2_sees(tgen, DROP), "the aggregate's UPA")
    before = empty_path_refs(r1)
    assert before is not None, "no empty AS path at r1"
    for _ in range(5):
        global_upa(tgen, True)
        global_upa(tgen, False)
    wait_for(r2_sees(tgen, DROP), "the aggregate's UPA after the global one")
    wait_for(refs_are(r1, before), "the references of the empty AS path")
    aggregate(tgen, "10.60.0.0/16", False)
    r3_network(tgen, True)
    wait_for(r2_has_the_route(tgen), "r3's route at r2")


def test_the_longest_aggregate_owns_the_path(tgen):
    """/16 with UPA and drop, /20 with UPA: the /20 owns the path. The
    /20's UPA removed: the /16 owns it. Both removed: no UPA."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    aggregate(tgen, "10.60.0.0/16", True, drop=True)
    aggregate(tgen, "10.60.0.0/20", True)
    r3_network(tgen, False)
    wait_for(r2_sees(tgen, NO_DROP), "the /20's UPA")

    aggregate(tgen, "10.60.0.0/20", False)
    wait_for(r2_sees(tgen, DROP), "the /16's UPA after the /20's")

    aggregate(tgen, "10.60.0.0/16", False)
    wait_for(r2_sees(tgen, None), "no UPA after both")
    aggregate(tgen, "10.60.0.0/20")
    r3_network(tgen, True)
    wait_for(r2_has_the_route(tgen), "r3's route at r2")
