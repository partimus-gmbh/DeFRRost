#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Which routes of a tenant go out as EVPN IP prefix routes (type 5): each
route that is a source has exactly one, and a route that is none has none.

The routers are those of sources_lib.py: r1 is the PE, c1 and c2 are its
neighbors in the tenant, r2 shows what arrives.

Every case runs for IPv4 and for IPv6 and in both modes of the export:
- best path: the selected route of a prefix goes out,
- gateway: every route of a prefix goes out, with its next hop as gateway IP.

A route is no source while
- an aggregate suppresses it (summary-only, with and without
  matching-med-only, and suppress-route-map), however that came about,
- route flap dampening suppresses it,
- it is not valid, as its next hop is not reachable or a network is not in the RIB,
- it announces its prefix as unreachable.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.policy_statements import ROOT, policy, prefix_list
from lib.mgmt_edit import edit_ok, vrf_xpath
from sources_lib import (
    BEST,
    FAMILIES,
    GATEWAY,
    IP_PREFIX,
    TENANT,
    V6,
    aggregate,
    aggregate_xpath,
    announce,
    block,
    daemons_run,
    exported,
    gateways,
    merge,
    not_exported,
    poll,
    record_is_right,
    routers,
    set_mode,
    settled,
    source_is,
    source_is_gone,
    tenant_paths,
    type5,
    withdraw,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

# Dampening: one change of an attribute (a penalty of 500) or one withdrawal
# (1000) suppresses, for longer than a case takes.
LONG = {
    "enabled": True,
    "half-life": 15,
    "reuse-threshold": 100,
    "suppress-threshold": 400,
    "max-suppress-time": 60,
}
# One change of an attribute suppresses, for about 20 seconds.
QUICK = {
    "enabled": True,
    "half-life": 1,
    "reuse-threshold": 400,
    "suppress-threshold": 450,
    "max-suppress-time": 1,
}


@pytest.fixture(scope="module")
def tgen(request):
    yield from routers(request.module.__name__)


@pytest.fixture(autouse=True)
def daemons_and_record(request, tgen):
    "Every daemon runs before a case, the record of copies is right after it."
    daemons_run(tgen)
    yield
    record_is_right(tgen, request.node.name)


EXPORTS = [(family, mode) for family in FAMILIES for mode in (BEST, GATEWAY)]


@pytest.fixture(params=EXPORTS, ids=lambda each: "%s-%s" % (each[0].name, each[1]))
def family(request, tgen):
    "The family of one case, exported in one mode."
    each, mode = request.param
    set_mode(tgen, each, mode)
    return each


def suppressed_by_equal_med(tgen, family):
    """Two routes of c1 with the MEDs 10 and 20 under a summary that takes
    routes of one MED only: both go out. The one of 20 goes, the MEDs match:
    the summary goes out and suppresses the other. The summary and the
    suppressed route."""
    summary, first, second = block(family)
    c1 = tgen.gears["c1"]
    aggregate(tgen, summary, summary_only=True, matching_med_only=True)
    announce(c1, first)
    announce(c1, second, "MED20")
    exported(tgen, first)
    exported(tgen, second, 20)
    assert not type5(tgen.gears["r1"], summary)
    withdraw(c1, second)
    source_is(tgen, first, suppressed=True)
    poll(
        lambda: len(type5(tgen.gears["r2"], summary)),
        1,
        "r2: the type 5 routes of the summary %s" % summary,
    )
    return summary, first


@pytest.mark.parametrize("family", FAMILIES, ids=[each.name for each in FAMILIES])
def test_modes(tgen, family):
    "Off, best path and gateway, each switched to each other one."
    for mode in (BEST, GATEWAY, None, BEST, None, GATEWAY, BEST):
        set_mode(tgen, family, mode)


def test_families_in_different_modes(tgen):
    "The mode of a family is its own: the other one keeps its routes."
    r1 = tgen.gears["r1"]
    sources = {BEST: 1, GATEWAY: 2, None: 0}
    for modes in ((BEST, GATEWAY), (GATEWAY, BEST), (None, BEST), (GATEWAY, None)):
        for family, mode in zip(FAMILIES, modes):
            set_mode(tgen, family, mode)
        found = [len(type5(r1, family.base)) for family in FAMILIES]
        assert found == [sources[mode] for mode in modes], (
            "r1: the number of type 5 routes of the base of IPv4 and IPv6 in"
            " the modes %s and %s" % modes
        )


def test_summary_of_standing_routes(tgen, family):
    "A summary comes over standing routes, suppresses them and goes."
    summary, first, second = block(family)
    r1 = tgen.gears["r1"]
    for prefix in (first, second):
        announce(tgen.gears["c1"], prefix)
        exported(tgen, prefix)
    aggregate(tgen, summary)
    poll(lambda: len(type5(r1, summary)), 1, "r1: the summary %s" % summary)
    for prefix in (first, second):
        exported(tgen, prefix)
    aggregate(tgen, summary, summary_only=True)
    for prefix in (first, second):
        source_is(tgen, prefix, suppressed=True)
        not_exported(tgen, prefix, "under a summary-only aggregate")
    edit_ok(r1, "remove", aggregate_xpath(summary))
    poll(lambda: type5(r1, summary), [], "r1: the summary %s" % summary)
    for prefix in (first, second):
        exported(tgen, prefix)


def test_summary_when_meds_match(tgen, family):
    "A route that a summary suppresses later has no type 5 route any more."
    _, first = suppressed_by_equal_med(tgen, family)
    not_exported(tgen, first, "suppressed once the MEDs match")


def test_suppressed_route_withdrawn(tgen, family):
    "A route is suppressed, then its neighbor withdraws it."
    summary, first = suppressed_by_equal_med(tgen, family)
    withdraw(tgen.gears["c1"], first)
    source_is_gone(tgen, first)
    source_is_gone(tgen, summary)
    not_exported(tgen, first, "which has no source")


def test_l3vni_ends_after_suppressed_route_withdrawn(tgen, family):
    "With the L3VNI every type 5 route of the tenant's unicast routes goes."
    _, first = suppressed_by_equal_med(tgen, family)
    withdraw(tgen.gears["c1"], first)
    source_is_gone(tgen, first)
    settled(tgen, family)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    r1.cmd_raises("ip link set vxlan100 down")
    try:
        for router in (r1, r2):
            poll(
                lambda: type5(router, family.base),
                [],
                "%s: %s" % (router.name, family.base),
            )
        found = {router.name: gateways(router, first) for router in (r1, r2)}
    finally:
        r1.cmd_raises("ip link set vxlan100 up")
        poll(
            lambda: len(type5(r2, family.base)),
            1,
            "r2: %s, the L3VNI is back" % family.base,
        )
    assert found == {"r1": [], "r2": []}, (
        "the gateways of the type 5 routes of %s without its source and"
        " without the L3VNI" % first
    )


def test_suppressed_route_withdrawn_and_back(tgen, family):
    "A prefix that was suppressed, went and came back has one type 5 route."
    summary, first = suppressed_by_equal_med(tgen, family)
    withdraw(tgen.gears["c1"], first)
    source_is_gone(tgen, first)
    edit_ok(tgen.gears["r1"], "remove", aggregate_xpath(summary))
    announce(tgen.gears["c1"], first, "MED20")
    source_is(tgen, first, metric=20)
    settled(tgen, family)
    exported(tgen, first, 20)


def test_suppression_lifted_by_update(tgen, family):
    "An update of a suppressed route ends the suppression, by its MED."
    summary, first, second = block(family)
    aggregate(tgen, summary, summary_only=True, matching_med_only=True)
    for prefix in (first, second):
        announce(tgen.gears["c1"], prefix)
        source_is(tgen, prefix, suppressed=True)
        not_exported(tgen, prefix, "suppressed, the MEDs match")
    announce(tgen.gears["c1"], first, "MED20")
    source_is(tgen, first, metric=20, suppressed=None)
    source_is(tgen, second, metric=10, suppressed=None)
    settled(tgen, family)
    exported(tgen, second)
    exported(tgen, first, 20)


def test_suppressed_by_update(tgen, family):
    "An update of a route begins the suppression, by its MED."
    summary, first, second = block(family)
    aggregate(tgen, summary, summary_only=True, matching_med_only=True)
    announce(tgen.gears["c1"], first, "MED20")
    announce(tgen.gears["c1"], second)
    exported(tgen, first, 20)
    exported(tgen, second)
    announce(tgen.gears["c1"], first)
    for prefix in (first, second):
        source_is(tgen, prefix, metric=10, suppressed=True)
    settled(tgen, family)
    found = {prefix: gateways(tgen.gears["r1"], prefix) for prefix in (first, second)}
    assert found == {first: [], second: []}, (
        "r1: the gateways of the type 5 routes of the routes suppressed once"
        " the update of %s made the MEDs match" % first
    )
    for prefix in (first, second):
        not_exported(tgen, prefix, "suppressed since the update of %s" % first)


def test_suppress_map(tgen, family):
    "A suppress map takes the prefixes it permits, set and removed."
    summary, first, second = block(family)
    r1 = tgen.gears["r1"]
    for prefix in (first, second):
        announce(tgen.gears["c1"], prefix)
        exported(tgen, prefix)
    edit_ok(
        r1,
        "merge",
        ROOT,
        policy(prefix_list("SUPPRESS-" + family.name, first)),
    )
    try:
        aggregate(tgen, summary, suppress_policy=["SUPPRESS-" + family.name])
        source_is(tgen, first, suppressed=True)
        source_is(tgen, second, suppressed=None)
        not_exported(tgen, first, "suppressed by the map")
        exported(tgen, second)
    finally:
        edit_ok(r1, "remove", aggregate_xpath(summary))
        source_is(tgen, first, suppressed=None)
    exported(tgen, first)


@pytest.fixture
def dampening(tgen, family):
    "A function that sets the tenant's dampening, off again after the case."
    path = family.unicast + "/dampening"
    r1 = tgen.gears["r1"]
    yield lambda values: merge(r1, path, TENANT, values)
    edit_ok(r1, "remove", vrf_xpath(TENANT, path))


def test_damped_by_change(tgen, family, dampening):
    "A change of its MED dampens a route, dampening off brings it back."
    _, first, _ = block(family)
    dampening(LONG)
    announce(tgen.gears["c1"], first)
    exported(tgen, first)
    announce(tgen.gears["c1"], first, "MED20")
    source_is(tgen, first, metric=20, dampeningSuppressed=True)
    not_exported(tgen, first, "which is damped")
    dampening({"enabled": False})
    source_is(tgen, first, metric=20, dampeningSuppressed=None)
    exported(tgen, first, 20)


def test_damped_after_flap(tgen, family, dampening):
    "A route is withdrawn, kept as history, and comes back damped."
    _, first, _ = block(family)
    dampening(LONG)
    announce(tgen.gears["c1"], first)
    exported(tgen, first)
    withdraw(tgen.gears["c1"], first)
    source_is(tgen, first, dampeningHistoryEntry=True)
    not_exported(tgen, first, "which is history")
    announce(tgen.gears["c1"], first)
    source_is(tgen, first, dampeningHistoryEntry=None, dampeningSuppressed=True)
    not_exported(tgen, first, "which is damped")


def test_damped_until_reuse(tgen, family, dampening):
    "A damped route goes out again at its reuse, as it is then."
    _, first, _ = block(family)
    dampening(QUICK)
    announce(tgen.gears["c1"], first)
    exported(tgen, first)
    announce(tgen.gears["c1"], first, "MED20")
    source_is(tgen, first, metric=20, dampeningSuppressed=True)
    poll(
        lambda: tenant_paths(tgen, first)[0].get("dampeningSuppressed"),
        None,
        "r1: %s is reused" % first,
        count=240,
    )
    exported(tgen, first, 20)


@pytest.fixture
def unreachable_prefixes(tgen, family):
    "c1 announces a prefix it loses as unreachable, for one case."
    path = family.unicast + "/unreachable-prefix-announcement"
    c1 = tgen.gears["c1"]
    merge(c1, path, "default", {"originate-for-all-prefixes": True})
    yield
    edit_ok(c1, "remove", vrf_xpath("default", path))


def test_announced_as_unreachable(tgen, family, unreachable_prefixes):
    "The only route of a prefix says that the prefix is unreachable."
    _, first, _ = block(family)
    announce(tgen.gears["c1"], first)
    exported(tgen, first)
    withdraw(tgen.gears["c1"], first)

    def read():
        paths = tenant_paths(tgen, first)
        text = [path.get("extendedCommunity", {}).get("string", "") for path in paths]
        return ["upa:" in entry for entry in text]

    poll(read, [True], "r1: %s is announced as unreachable" % first)
    not_exported(tgen, first, "which is unreachable")
    announce(tgen.gears["c1"], first)
    exported(tgen, first)


@pytest.fixture
def far_subnet(tgen):
    """A function that takes the subnet of the next hop that c1 gives the routes of FAR
    up or down at r1. It is down at first. r1 sends IPv6 packets to the global next hop,
    the link-local one beside it is that of c1."""
    r1 = tgen.gears["r1"]
    leaf = "prefer-global-next-hop"
    merge(r1, V6.unicast, TENANT, {leaf: True})

    def take(up):
        r1.cmd_raises("ip link set far0 " + ("up" if up else "down"))
        if up:
            # the kernel drops it with the link
            r1.cmd_raises("ip -6 address replace fd00:99::1/64 dev far0 nodad")

    r1.cmd_raises("ip link add far0 master %s type dummy" % TENANT)
    r1.cmd_raises("ip address add 10.99.0.1/24 dev far0")
    yield take
    r1.cmd_raises("ip link del far0")
    edit_ok(r1, "remove", vrf_xpath(TENANT, V6.unicast + "/" + leaf))


def test_next_hop_not_reachable(tgen, family, far_subnet):
    """The next hop of a route is not reachable, then it is, then it is not: the route
    goes out while r1 can send to it, and only then."""
    _, first, _ = block(family)
    announce(tgen.gears["c1"], first, "FAR")
    source_is(tgen, first, metric=30, valid=False)
    not_exported(tgen, first, "whose next hop was never reachable")
    far_subnet(True)
    source_is(tgen, first, valid=True)
    exported(tgen, first, 30)
    far = "10.99.0.9" if family.name == "ipv4" else "fd00:99::9"
    assert gateways(tgen.gears["r1"], first) in ([None], [far])
    far_subnet(False)
    source_is(tgen, first, valid=False)
    not_exported(tgen, first, "whose next hop is not reachable any more")
    far_subnet(True)
    exported(tgen, first, 30)
    withdraw(tgen.gears["c1"], first)
    source_is_gone(tgen, first)
    not_exported(tgen, first, "which has no source")


def test_network_not_in_the_rib(tgen, family):
    "A network of r1 goes out while the RIB has a route for it, and only then."
    _, first, _ = block(family)
    r1 = tgen.gears["r1"]
    way = "ip -%s route %%s blackhole %s table 100" % (family.name[-1], first)
    path = family.unicast + "/network[prefix='%s']" % first
    merge(r1, family.unicast, TENANT, {"network": [{"prefix": first}]})
    source_is(tgen, first, valid=False)
    not_exported(tgen, first, "which is not in the RIB")
    r1.cmd_raises(way % "add")
    source_is(tgen, first, valid=True)
    exported(tgen, first, 0)
    r1.cmd_raises(way % "del")
    source_is(tgen, first, valid=False)
    not_exported(tgen, first, "which has left the RIB")
    edit_ok(r1, "remove", vrf_xpath(TENANT, path))
    source_is_gone(tgen, first)


@pytest.fixture
def export_map(tgen, family):
    "A function that sets the export map, none again after the case."
    r1 = tgen.gears["r1"]
    path = IP_PREFIX + "/" + family.name
    leaf = "export-policy"
    yield lambda name: merge(r1, path, TENANT, {leaf: [name]}, gone=[leaf])
    edit_ok(r1, "remove", vrf_xpath(TENANT, path + "/export-policy"))


def test_export_map(tgen, family, export_map):
    "The export map is set, changed and removed under a standing route."
    _, first, _ = block(family)
    r1 = tgen.gears["r1"]
    announce(tgen.gears["c1"], first)
    exported(tgen, first)
    export_map("MED7")
    exported(tgen, first, 7)
    export_map("MED8")
    exported(tgen, first, 8)
    export_map("DENY")
    for router in (r1, tgen.gears["r2"]):
        poll(lambda: type5(router, first), [], "%s: %s, denied" % (router.name, first))
    path = IP_PREFIX + "/%s/export-policy" % family.name
    edit_ok(r1, "remove", vrf_xpath(TENANT, path))
    exported(tgen, first)


def test_change_hidden_by_export_map(tgen, family, export_map):
    "A change of a source that the export map hides changes no type 5 route."
    _, first, _ = block(family)
    r1 = tgen.gears["r1"]
    export_map("MED7")
    announce(tgen.gears["c1"], first)
    exported(tgen, first, 7)
    before = [path["version"] for path in type5(r1, first)]
    announce(tgen.gears["c1"], first, "MED20")
    source_is(tgen, first, metric=20)
    settled(tgen, family, 7)
    exported(tgen, first, 7)
    after = [path["version"] for path in type5(r1, first)]
    assert after == before, "r1: the version of the type 5 route of %s" % first


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
