#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Which routes of a tenant go out as EVPN IP prefix routes (type 5): each
route that is a source has exactly one, and a route that is none has none.

Topology: r1 is a PE (AS 65000) with the tenant vrf100, L3VNI 100. Two
customer routers are its eBGP neighbors in the tenant, c1 (AS 65010) and c2
(AS 65020). r2 is a second PE, its iBGP session with r1 carries EVPN: it
shows what arrives.

  c1 --- r1 (vrf100) --- r2
  c2 ---/

Every case runs in both modes of the export:
- best path: the selected route of a prefix goes out,
- gateway: every route of a prefix goes out, with its next hop as gateway IP.

A route is no source while
- an aggregate suppresses it (summary-only, with and without
  matching-med-only, and suppress-route-map), however that came about,
- route flap dampening suppresses it,
- it announces its prefix as unreachable.

c1 and c2 both announce 10.100.0.0/24. Every case has a /16 of its own in
each mode (block()), so a case that fails leaves the others their state.
For the same reason a case asks whether the daemons run, not whether a case
before it failed. After each case the record of copies of r1 and r2 has no
error (lib/bgp_copies.py).
"""

import itertools
import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import bgp_copies, topotest
from lib.mgmt_edit import config_loads_ok, edit_ok, vrf_xpath
from lib.topogen import Topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

TENANT = "vrf100"
C1 = "10.0.1.0"
C2 = "10.0.2.0"
BASE = "10.100.0.0/24"
# below a vrf
IPV4 = "/frr-services:l3vpn/domain[name='dc']/evpn/ip-prefix-routes/ipv4"
UNICAST = "/frr-bgp:bgp/address-family/ipv4-unicast"

BEST = "best-path"
GATEWAY = "gateway"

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

BLOCKS = itertools.count(1)
MARKERS = itertools.count(1)


def build_topo(tgen):
    for name in ("r1", "r2", "c1", "c2"):
        tgen.add_router(name)
    for index, pair in enumerate((("r1", "c1"), ("r1", "c2"), ("r1", "r2")), 1):
        switch = tgen.add_switch("s%d" % index)
        for name in pair:
            switch.add_link(tgen.gears[name])


@pytest.fixture(scope="module")
def tgen(request):
    "The four routers, configured by their frr.conf."
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    for name, local in (("r1", "10.0.0.1"), ("r2", "10.0.0.2")):
        router = tgen.gears[name]
        for command in (
            "ip link add %s up type vrf table 100" % TENANT,
            "ip link add br100 up master %s type bridge" % TENANT,
            "ip link add vxlan100 up master br100 type vxlan id 100"
            " dstport 4789 local %s nolearning" % local,
        ):
            router.cmd_raises(command)
    for link in ("r1-eth0", "r1-eth1"):
        tgen.gears["r1"].cmd_raises("ip link set %s master %s" % (link, TENANT))
    for router in tgen.routers().values():
        router.load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    for router in tgen.routers().values():
        config_loads_ok(router)
    yield tgen
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def daemons_and_record(request, tgen):
    "Every daemon runs before a case, the record of copies is right after it."
    for router in tgen.routers().values():
        down = router.check_router_running()
        assert not down, "%s: %s" % (router.name, down)
    yield
    for name in ("r1", "r2"):
        bgp_copies.check_router(tgen.gears[name], request.node.name)


@pytest.fixture(params=[BEST, GATEWAY])
def mode(request, tgen):
    "The mode of the export for one case, the base route follows it."
    set_mode(tgen, request.param)
    return request.param


# Configuration


def merge(router, path, vrf, data):
    "Merge data at path below the vrf entry of router."
    node = data
    for step in reversed([part for part in path.split("/") if part]):
        name, _, key = step.partition("[")
        if key:
            leaf, value = key.rstrip("]").split("=")
            node = {name: [dict(node, **{leaf: value.strip("'")})]}
        else:
            node = {name: node}
    edit_ok(
        router,
        "merge",
        vrf_xpath(vrf),
        {"frr-vrf:vrf": [dict(node, name=vrf)]},
    )


def set_mode(tgen, mode):
    "r1 exports in this mode, None for not at all, and r2 shows it."
    if mode:
        gateway = "enable" if mode == GATEWAY else "disable"
        leaves = {"advertise": "enable", "gateway-ip": gateway}
        merge(tgen.gears["r1"], IPV4, TENANT, leaves)
    else:
        edit_ok(tgen.gears["r1"], "remove", vrf_xpath(TENANT, IPV4))
    want = {None: [], BEST: [None], GATEWAY: [C1, C2]}[mode]
    poll(
        lambda: sorted(gateways(tgen.gears["r1"], BASE), key=str),
        want,
        "r1: the gateways of the type 5 routes of %s in mode %s" % (BASE, mode),
    )
    poll(
        lambda: len(gateways(tgen.gears["r2"], BASE)),
        1 if mode else 0,
        "r2: the type 5 routes of %s in mode %s" % (BASE, mode),
    )


def announce(router, prefix, route_map="MED10"):
    "The customer router announces prefix with the attributes of route_map."
    network = {"network": [{"prefix": prefix, "route-map": route_map}]}
    merge(router, UNICAST, "default", network)


def withdraw(router, prefix):
    edit_ok(
        router,
        "remove",
        vrf_xpath("default", UNICAST + "/network[prefix='%s']" % prefix),
    )


def aggregate(tgen, prefix, **leaves):
    "The tenant has the aggregate prefix with these leaves."
    entry = {name.replace("_", "-"): value for name, value in leaves.items()}
    data = {"aggregate": [dict(entry, prefix=prefix)]}
    merge(tgen.gears["r1"], UNICAST, TENANT, data)


def block():
    "An aggregate prefix and two routes below it, of no other case."
    number = next(BLOCKS)
    return (
        "10.%d.0.0/16" % number,
        "10.%d.1.0/24" % number,
        "10.%d.2.0/24" % number,
    )


# State


def poll(read, want, what, count=60):
    "read() becomes want, looked at every half second."
    _, found = topotest.run_and_expect(read, want, count=count, wait=0.5)
    assert found == want, "%s: %r, due %r" % (what, found, want)


def show(router, command):
    "The JSON of a show command, parsed strictly."
    text = router.vtysh_cmd(command + " json")
    try:
        return json.loads(text)
    except ValueError:
        raise AssertionError("%s: %s: %r" % (router.name, command, text[:300]))


def type5(router, prefix):
    "The type 5 routes of prefix in router's EVPN table, of every RD."
    address, length = prefix.split("/")
    key = "[5]:[0]:[%s]:[%s]" % (length, address)
    found = []
    for entry in show(router, "show bgp l2vpn evpn route detail type prefix").values():
        if isinstance(entry, dict) and key in entry:
            for path in entry[key]["paths"]:
                found.extend(path if isinstance(path, list) else [path])
    return found


def gateways(router, prefix):
    return [path.get("gatewayIP") for path in type5(router, prefix)]


def metrics(router, prefix):
    return [path.get("metric") for path in type5(router, prefix)]


def tenant_paths(tgen, prefix):
    "The routes of prefix in the tenant's table on r1."
    command = "show bgp vrf %s ipv4 unicast %s" % (TENANT, prefix)
    return show(tgen.gears["r1"], command).get("paths", [])


def source_is(tgen, prefix, **want):
    "The one route of prefix in the tenant on r1 has these values."

    def read():
        paths = tenant_paths(tgen, prefix)
        if len(paths) != 1:
            return paths
        return {name: paths[0].get(name) for name in want}

    poll(read, want, "r1: %s in %s" % (prefix, TENANT))


def source_is_gone(tgen, prefix):
    poll(lambda: tenant_paths(tgen, prefix), [], "r1: %s in %s" % (prefix, TENANT))


def settled(tgen, metric=10):
    """All that r1 has received before this has gone through its selection
    and to r2: a new route of c1, received after it, is at r2, with this metric."""
    marker = "10.250.%d.0/24" % next(MARKERS)
    announce(tgen.gears["c1"], marker)
    exported(tgen, marker, metric)


def exported(tgen, prefix, metric=10):
    "prefix has one type 5 route, at r1 and at r2, with this metric."
    for name in ("r1", "r2"):
        poll(
            lambda: metrics(tgen.gears[name], prefix),
            [metric],
            "%s: the metrics of the type 5 routes of %s" % (name, prefix),
        )


def not_exported(tgen, prefix, why):
    "prefix has no type 5 route, at r1 and at r2, once r1 is through."
    settled(tgen)
    for name in ("r1", "r2"):
        poll(
            lambda: gateways(tgen.gears[name], prefix),
            [],
            "%s: the gateways of the type 5 routes of %s, %s" % (name, prefix, why),
            count=10,
        )


def suppressed_by_equal_med(tgen):
    """Two routes of c1 with the MEDs 10 and 20 under a summary that takes
    routes of one MED only: both go out. The one of 20 goes, the MEDs match:
    the summary goes out and suppresses the other. The summary and the
    suppressed route."""
    summary, first, second = block()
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


# Cases


def test_modes(tgen):
    "Off, best path and gateway, each switched to each other one."
    for mode in (BEST, GATEWAY, None, BEST, None, GATEWAY, BEST):
        set_mode(tgen, mode)


def test_summary_of_standing_routes(tgen, mode):
    "A summary comes over standing routes, suppresses them and goes."
    summary, first, second = block()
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
    entry = UNICAST + "/aggregate[prefix='%s']" % summary
    edit_ok(r1, "remove", vrf_xpath(TENANT, entry))
    poll(lambda: type5(r1, summary), [], "r1: the summary %s" % summary)
    for prefix in (first, second):
        exported(tgen, prefix)


def test_summary_when_meds_match(tgen, mode):
    "A route that a summary suppresses later has no type 5 route any more."
    _, first = suppressed_by_equal_med(tgen)
    not_exported(tgen, first, "suppressed once the MEDs match")


def test_suppressed_route_withdrawn(tgen, mode):
    "A route is suppressed, then its neighbor withdraws it."
    summary, first = suppressed_by_equal_med(tgen)
    withdraw(tgen.gears["c1"], first)
    source_is_gone(tgen, first)
    source_is_gone(tgen, summary)
    not_exported(tgen, first, "which has no source")


def test_l3vni_ends_after_suppressed_route_withdrawn(tgen, mode):
    "With the L3VNI every type 5 route of the tenant's unicast routes goes."
    _, first = suppressed_by_equal_med(tgen)
    withdraw(tgen.gears["c1"], first)
    source_is_gone(tgen, first)
    settled(tgen)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    r1.cmd_raises("ip link set vxlan100 down")
    try:
        for router in (r1, r2):
            poll(lambda: type5(router, BASE), [], "%s: %s" % (router.name, BASE))
        found = {router.name: gateways(router, first) for router in (r1, r2)}
    finally:
        r1.cmd_raises("ip link set vxlan100 up")
        poll(lambda: len(type5(r2, BASE)), 1, "r2: %s, the L3VNI is back" % BASE)
    assert found == {"r1": [], "r2": []}, (
        "the gateways of the type 5 routes of %s without its source and"
        " without the L3VNI" % first
    )


def test_suppressed_route_withdrawn_and_back(tgen, mode):
    "A prefix that was suppressed, went and came back has one type 5 route."
    summary, first = suppressed_by_equal_med(tgen)
    withdraw(tgen.gears["c1"], first)
    source_is_gone(tgen, first)
    entry = UNICAST + "/aggregate[prefix='%s']" % summary
    edit_ok(tgen.gears["r1"], "remove", vrf_xpath(TENANT, entry))
    announce(tgen.gears["c1"], first, "MED20")
    source_is(tgen, first, metric=20)
    settled(tgen)
    exported(tgen, first, 20)


def test_suppression_lifted_by_update(tgen, mode):
    "An update of a suppressed route ends the suppression, by its MED."
    summary, first, second = block()
    aggregate(tgen, summary, summary_only=True, matching_med_only=True)
    for prefix in (first, second):
        announce(tgen.gears["c1"], prefix)
        source_is(tgen, prefix, suppressed=True)
        not_exported(tgen, prefix, "suppressed, the MEDs match")
    announce(tgen.gears["c1"], first, "MED20")
    source_is(tgen, first, metric=20, suppressed=None)
    source_is(tgen, second, metric=10, suppressed=None)
    settled(tgen)
    exported(tgen, second)
    exported(tgen, first, 20)


def test_suppressed_by_update(tgen, mode):
    "An update of a route begins the suppression, by its MED."
    summary, first, second = block()
    aggregate(tgen, summary, summary_only=True, matching_med_only=True)
    announce(tgen.gears["c1"], first, "MED20")
    announce(tgen.gears["c1"], second)
    exported(tgen, first, 20)
    exported(tgen, second)
    announce(tgen.gears["c1"], first)
    for prefix in (first, second):
        source_is(tgen, prefix, metric=10, suppressed=True)
    settled(tgen)
    found = {prefix: gateways(tgen.gears["r1"], prefix) for prefix in (first, second)}
    assert found == {first: [], second: []}, (
        "r1: the gateways of the type 5 routes of the routes suppressed once"
        " the update of %s made the MEDs match" % first
    )
    for prefix in (first, second):
        not_exported(tgen, prefix, "suppressed since the update of %s" % first)


def test_suppress_map(tgen, mode):
    "A suppress map takes the prefixes it permits, set and removed."
    summary, first, second = block()
    r1 = tgen.gears["r1"]
    entry = vrf_xpath(TENANT, UNICAST + "/aggregate[prefix='%s']" % summary)
    for prefix in (first, second):
        announce(tgen.gears["c1"], prefix)
        exported(tgen, prefix)
    prefix_list = {"type": "ipv4", "name": "SUPPRESS", "entry": []}
    prefix_list["entry"].append(
        {"sequence": 5, "action": "permit", "ipv4-prefix": first}
    )
    edit_ok(
        r1,
        "merge",
        "/frr-filter:lib",
        {"frr-filter:lib": {"prefix-list": [prefix_list]}},
    )
    try:
        aggregate(tgen, summary, suppress_route_map="SUPPRESS")
        source_is(tgen, first, suppressed=True)
        source_is(tgen, second, suppressed=None)
        not_exported(tgen, first, "suppressed by the map")
        exported(tgen, second)
    finally:
        edit_ok(r1, "remove", entry)
        source_is(tgen, first, suppressed=None)
    exported(tgen, first)


@pytest.fixture
def dampening(tgen):
    "A function that sets the tenant's dampening, off again after the case."
    path = UNICAST + "/dampening"
    r1 = tgen.gears["r1"]
    yield lambda values: merge(r1, path, TENANT, values)
    edit_ok(r1, "remove", vrf_xpath(TENANT, path))


def test_damped_by_change(tgen, mode, dampening):
    "A change of its MED dampens a route, dampening off brings it back."
    _, first, _ = block()
    dampening(LONG)
    announce(tgen.gears["c1"], first)
    exported(tgen, first)
    announce(tgen.gears["c1"], first, "MED20")
    source_is(tgen, first, metric=20, dampeningSuppressed=True)
    not_exported(tgen, first, "which is damped")
    dampening({"enabled": False})
    source_is(tgen, first, metric=20, dampeningSuppressed=None)
    exported(tgen, first, 20)


def test_damped_after_flap(tgen, mode, dampening):
    "A route is withdrawn, kept as history, and comes back damped."
    _, first, _ = block()
    dampening(LONG)
    announce(tgen.gears["c1"], first)
    exported(tgen, first)
    withdraw(tgen.gears["c1"], first)
    source_is(tgen, first, dampeningHistoryEntry=True)
    not_exported(tgen, first, "which is history")
    announce(tgen.gears["c1"], first)
    source_is(tgen, first, dampeningHistoryEntry=None, dampeningSuppressed=True)
    not_exported(tgen, first, "which is damped")


def test_damped_until_reuse(tgen, mode, dampening):
    "A damped route goes out again at its reuse, as it is then."
    _, first, _ = block()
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
def unreachable_prefixes(tgen):
    "c1 announces a prefix it loses as unreachable, for one case."
    path = UNICAST + "/unreachable-prefix-announcement"
    c1 = tgen.gears["c1"]
    merge(c1, path, "default", {"originate-for-all-prefixes": True})
    yield
    edit_ok(c1, "remove", vrf_xpath("default", path))


def test_announced_as_unreachable(tgen, mode, unreachable_prefixes):
    "The only route of a prefix says that the prefix is unreachable."
    _, first, _ = block()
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
def export_map(tgen):
    "A function that sets the export map, none again after the case."
    r1 = tgen.gears["r1"]
    leaf = vrf_xpath(TENANT, IPV4 + "/export-route-map")
    yield lambda name: merge(r1, IPV4, TENANT, {"export-route-map": name})
    edit_ok(r1, "remove", leaf)


def test_export_map(tgen, mode, export_map):
    "The export map is set, changed and removed under a standing route."
    _, first, _ = block()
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
    edit_ok(r1, "remove", vrf_xpath(TENANT, IPV4 + "/export-route-map"))
    exported(tgen, first)


def test_change_hidden_by_export_map(tgen, mode, export_map):
    "A change of a source that the export map hides changes no type 5 route."
    _, first, _ = block()
    r1 = tgen.gears["r1"]
    export_map("MED7")
    announce(tgen.gears["c1"], first)
    exported(tgen, first, 7)
    before = [path["version"] for path in type5(r1, first)]
    announce(tgen.gears["c1"], first, "MED20")
    source_is(tgen, first, metric=20)
    settled(tgen, 7)
    exported(tgen, first, 7)
    after = [path["version"] for path in type5(r1, first)]
    assert after == before, "r1: the version of the type 5 route of %s" % first


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
