#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The redistribution of a tenant: a model bgpd redistributes
in the BGP of a tenant through the code of the base instance, and each
tenant is registered with zebra for its own VRF.

Topology tenant_af/ (tenant_af_lib.py). The kernel routes 10.9.1.0/24 and
2001:db8:91::/64 are in RED's table 10, 10.9.2.0/24 in BLUE's table 20;
10.254.254.1/32 is in the kernel table 2000 (staticd), the route of
table-direct 2000.

- redistribute kernel in RED and BLUE: each has the kernel routes of its
  own VRF, not the other's, the base instance none, r2 none; the metric
  on, changed, unset; IPv6 in RED.
- table-direct 2000, a numbered redistribution, in RED and BLUE: both
  have 10.254.254.1/32. RED's entry removed: RED loses the route, BLUE's
  registration stays (a route that comes to table 2000 afterwards reaches
  BLUE). RED's BGP removed as a whole: the same.
- GREEN, a tenant whose VRF device does not exist yet, redistributes
  kernel and table-direct 2000: no routes while unlinked; the VRF comes:
  GREEN registers and has both; the device goes and comes back with
  another ID: GREEN registers again. BLUE keeps its routes throughout.
- RED redistributes tables 2001 and 2002, which both have 10.254.254.3/32,
  with different metrics: a path per table, each withdrawn on its own.
- RED redistributes table 20, BLUE's own table: no route of it, neither
  at the registration nor afterwards.
- A sharpd route of the default VRF in table 20, BLUE's own table: no
  route of table-direct 20 for RED, neither at the registration nor
  afterwards, and no route of the base instance or of BLUE when both
  redistribute sharp (it is in no table of the default VRF and no route
  of BLUE).
- RED redistributes static (metric 3), connected (metric 4) and
  table-direct 2004 (metric 5), and 10.9.9.0/24 is in table 2004 and a
  static route of RED. An address of the prefix on red-if makes zebra
  select the connected route in RED's table, its removal the static one
  again: RED has the path of the selected route of its table and the one
  of table 2004 throughout, never the path of the route zebra replaced.
- RED and the base instance redistribute table 2003, which no VRF owns,
  with the kernel route 10.254.254.6/32 in it; PURPLE redistributes
  kernel and waits for its VRF. The VRF purple comes with table 2003: the
  route is purple's own, RED, the base instance and r2 lose it, PURPLE
  gets it. The VRF goes and the route stays in the table: RED, the base
  instance and r2 have it again, PURPLE no more.
  The IPv6 source-specific kernel route 2001:db8:96::/64 from
  2001:db8:97::/64 in table 2003 follows the table's owner as the plain
  route does: zebra has it as purple's while purple owns the table, as
  the default VRF's again afterwards.
- The base instance redistributes static: it has the static routes
  10.9.12.0/24 and 10.9.14.0/24 and not 10.9.13.0/24, a static route of
  the multicast RIB only (ip mroute) written after the registration.
- The tree reached by the live commits is the one of a restart of bgpd
  and of a cold start of r1 (same_tree()).

A CE of RED gets the redistributed routes with their metric as MED:
test_bgp_model_tenant_af_ce.py. The checks here read r1's BGP tables of
the VRFs: which registration with zebra each tenant has (two tenants,
one removed, a VRF that comes late) is r1's own state.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(os.path.join(CWD, "../bgp_model_af"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import static_model
from lib.mgmt_edit import (
    edit_ok,
    vrf_xpath,
)
from scalars_lib import same_tree
from tenant_af_lib import (
    NAMES,
    R2,
    DIRECT,
    DIRECT_TABLE,
    TOPOLOGY,
    V4,
    bgp_has,
    bgp_routes,
    commit_tenant,
    lines_are,
    remove_tenant,
    start,
    tenant_bgp,
    up,
    vtysh_json,
)
from tenant_lib import (
    BGP,
    SERVICES,
    UNLINKED,
    delete_vrf,
    instance_is,
    vrf_entry,
    linked,
    make_vrf,
    tenant_path,
    wait_for,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.mgmtd,
    pytest.mark.sharpd,
    pytest.mark.staticd,
]

RED_KERNEL = "10.9.1.0/24"
RED_KERNEL6 = "2001:db8:91::/64"
BLUE_KERNEL = "10.9.2.0/24"
GREEN_KERNEL = "10.9.3.0/24"
GREEN_TABLE = 30
GREEN_ADDRESS = "10.0.3.1"
# a route that comes to table 2000 after a registration went
DIRECT_LATER = "10.254.254.2/32"
# a route of two tables RED redistributes, each with its own metric
SHARED = "10.254.254.3/32"
SHARED_TABLES = (2001, 2002)
# a static route of the default VRF in BLUE's table, and one of BLUE
FOREIGN = "10.254.254.4/32"
BLUE_STATIC = "10.254.254.5/32"
# a kernel route of a table that gets an owner and loses it, the VRF
# that owns it in between and its tenant
ADOPTED = "10.254.254.6/32"
ADOPTED_TABLE = 2003
PURPLE_ADDRESS = "10.0.4.1"
# a source-specific IPv6 kernel route of the table that gets an owner
ADOPTED6 = "2001:db8:96::/64"
ADOPTED6_SOURCE = "2001:db8:97::/64"
# a static route of the default VRF, and one of its multicast RIB only
UNICAST_STATIC = "10.9.12.0/24"
MULTICAST_STATIC = "10.9.13.0/24"
UNICAST_LATER = "10.9.14.0/24"
# a prefix of a static and a connected route of RED and of table 2004
REPLACED = "10.9.9.0/24"
REPLACED_ADDRESS = "10.9.9.1/24"
REPLACED_TABLE = 2004

TENANT_PREFIXES = [
    RED_KERNEL,
    BLUE_KERNEL,
    GREEN_KERNEL,
    DIRECT,
    DIRECT_LATER,
    SHARED,
    FOREIGN,
    BLUE_STATIC,
    ADOPTED,
    REPLACED,
    UNICAST_STATIC,
    MULTICAST_STATIC,
    UNICAST_LATER,
]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request, more_daemons=["sharpd"])
    yield tgen
    tgen.stop_topology()


def kernel_route(router, prefix, table, add=True):
    "A blackhole route of prefix in the kernel table table of router, added or deleted."
    router.cmd_raises(
        "ip %sroute %s blackhole %s table %d"
        % ("-6 " if ":" in prefix else "", "replace" if add else "del", prefix, table)
    )


def kernel(metric=None):
    "The entry kernel of the list redistribute, with metric where given."
    entry = {"protocol": "kernel"}
    if metric is not None:
        entry["metric"] = metric
    return entry


def table_direct():
    return {"redistribute-table-direct": [{"table-id": DIRECT_TABLE}]}


def static_later(router, add=True):
    "The static route DIRECT_LATER in table 2000 of r1, added or removed."
    static_model.config(
        router,
        "configure terminal\n%sip route %s lo table %d\n"
        % ("" if add else "no ", DIRECT_LATER, DIRECT_TABLE),
    )


def nothing_reaches_r2(r2):
    "A check: r2, the base instance's neighbor, has no route of a tenant."
    return bgp_has(r2, None, {prefix: None for prefix in TENANT_PREFIXES})


def test_the_instances_run(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    up(tgen)
    kernel_route(r1, RED_KERNEL, 10)
    kernel_route(r1, RED_KERNEL6, 10)
    kernel_route(r1, BLUE_KERNEL, 20)


def test_kernel_in_two_tenants(tgen):
    """Each tenant redistributes the kernel routes of its own VRF; the
    metric written, changed and unset."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    commit_tenant(r1, "RED", {"ipv4-unicast": {"redistribute": [kernel(50)]}})
    commit_tenant(r1, "BLUE", {"ipv4-unicast": {"redistribute": [kernel()]}})
    wait_for(
        bgp_has(r1, "red", {RED_KERNEL: [50], BLUE_KERNEL: None}), "RED's kernel route"
    )
    wait_for(
        bgp_has(r1, "blue", {BLUE_KERNEL: [0], RED_KERNEL: None}),
        "BLUE's kernel route",
    )
    wait_for(
        bgp_has(r1, None, {RED_KERNEL: None, BLUE_KERNEL: None}),
        "a tenant's route in the base instance",
    )
    wait_for(
        lines_are(r1, "vrf red", V4, "redistribute", ["redistribute kernel metric 50"]),
        "RED in bgpd",
    )
    wait_for(
        lines_are(r1, "vrf blue", V4, "redistribute", ["redistribute kernel"]),
        "BLUE in bgpd",
    )
    commit_tenant(r1, "RED", {"ipv4-unicast": {"redistribute": [kernel(60)]}})
    wait_for(bgp_has(r1, "red", {RED_KERNEL: [60]}), "metric 60 in RED")
    remove_tenant(r1, "RED", "ipv4-unicast/redistribute[protocol='kernel']/metric")
    wait_for(bgp_has(r1, "red", {RED_KERNEL: [0]}), "metric unset in RED")
    wait_for(bgp_has(r1, "blue", {BLUE_KERNEL: [0]}), "BLUE kept its route")
    wait_for(nothing_reaches_r2(r2), "a tenant's route at r2")


def test_kernel_of_ipv6_in_a_tenant(tgen):
    """IPv6 in RED, with a metric: the kernel gives an IPv6 route the
    metric 1024 where it is added without one."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    commit_tenant(r1, "RED", {"ipv6-unicast": {"redistribute": [kernel(7)]}})
    wait_for(bgp_has(r1, "red", {RED_KERNEL6: [7]}, "ipv6"), "RED's IPv6 route")
    wait_for(bgp_has(r1, "blue", {RED_KERNEL6: None}, "ipv6"), "RED's route in BLUE")
    remove_tenant(r1, "RED", "ipv6-unicast/redistribute[protocol='kernel']")
    wait_for(bgp_has(r1, "red", {RED_KERNEL6: None}, "ipv6"), "removed from RED")
    wait_for(bgp_has(r1, "red", {RED_KERNEL: [0]}), "RED's IPv4 kept")


def test_table_direct_in_two_tenants(tgen):
    """A numbered redistribution in two tenants: one registration each.
    RED's entry goes: BLUE still gets a route that comes later."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    commit_tenant(r1, "RED", {"ipv4-unicast": table_direct()})
    commit_tenant(r1, "BLUE", {"ipv4-unicast": table_direct()})
    wait_for(bgp_has(r1, "red", {DIRECT: [0]}), "RED's table-direct route")
    wait_for(bgp_has(r1, "blue", {DIRECT: [0]}), "BLUE's table-direct route")
    wait_for(bgp_has(r1, None, {DIRECT: None}), "the base instance redistributes")

    remove_tenant(r1, "RED", "ipv4-unicast/redistribute-table-direct[table-id='2000']")
    wait_for(bgp_has(r1, "red", {DIRECT: None}), "RED kept the route")
    wait_for(bgp_has(r1, "blue", {DIRECT: [0]}), "BLUE lost the route with RED's")
    static_later(r1)
    wait_for(
        bgp_has(r1, "blue", {DIRECT_LATER: [0]}),
        "BLUE lost its registration with RED's removal",
    )
    wait_for(bgp_has(r1, "red", {DIRECT_LATER: None}), "RED is still registered")
    static_later(r1, add=False)
    wait_for(bgp_has(r1, "blue", {DIRECT_LATER: None}), "the later route stays")
    wait_for(nothing_reaches_r2(r2), "a tenant's route at r2")


def test_a_tenant_removed_leaves_the_other(tgen):
    """RED's BGP removed as a whole, while both redistribute table-direct
    2000: BLUE's registration stays. RED made again redistributes again."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    commit_tenant(r1, "RED", {"ipv4-unicast": table_direct()})
    wait_for(bgp_has(r1, "red", {DIRECT: [0]}), "RED's table-direct route")
    edit_ok(r1, "delete", tenant_path("RED"))
    wait_for(instance_is(r1, "red", None), "RED's instance did not end")
    wait_for(bgp_has(r1, "blue", {DIRECT: [0]}), "BLUE lost the route with RED")
    static_later(r1)
    wait_for(
        bgp_has(r1, "blue", {DIRECT_LATER: [0]}),
        "BLUE lost its registration with RED's end",
    )
    static_later(r1, add=False)
    wait_for(bgp_has(r1, "blue", {DIRECT_LATER: None}), "the later route stays")

    bgp = tenant_bgp("RED")
    bgp["address-family"] = {
        "ipv4-unicast": dict(table_direct(), redistribute=[kernel(50)])
    }
    edit_ok(r1, "merge", vrf_xpath("RED"), vrf_entry("RED", "red", bgp))
    wait_for(
        instance_is(r1, "red", linked(r1, "red", **{"as": 65010})), "RED is not back"
    )
    wait_for(
        bgp_has(r1, "red", {DIRECT: [0], RED_KERNEL: [50]}), "RED redistributes again"
    )


def test_a_tenant_registers_when_its_vrf_appears(tgen):
    """GREEN redistributes before its VRF device exists: nothing while it
    waits; it registers when the VRF comes, and again under the new ID of
    a device made again."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    want = {GREEN_KERNEL: [0], DIRECT: [0]}
    bgp = {
        "autonomous-system": 65030,
        "address-family": {
            "ipv4-unicast": dict(table_direct(), redistribute=[kernel()])
        },
    }
    edit_ok(r1, "merge", vrf_xpath("GREEN"), vrf_entry("GREEN", "green", bgp))
    wait_for(instance_is(r1, "green", {"vrfId": UNLINKED}), "GREEN does not wait")
    wait_for(
        bgp_has(r1, "green", {GREEN_KERNEL: None, DIRECT: None}),
        "GREEN has routes without its VRF",
    )

    make_vrf(r1, "green", GREEN_TABLE, GREEN_ADDRESS)
    kernel_route(r1, GREEN_KERNEL, GREEN_TABLE)
    wait_for(instance_is(r1, "green", linked(r1, "green")), "GREEN did not link")
    wait_for(bgp_has(r1, "green", want), "GREEN did not register with its VRF")
    wait_for(bgp_has(r1, "red", {GREEN_KERNEL: None}), "GREEN's route in RED")

    before = linked(r1, "green")["vrfId"]
    kernel_route(r1, GREEN_KERNEL, GREEN_TABLE, add=False)
    delete_vrf(r1, "green")
    wait_for(instance_is(r1, "green", {"vrfId": UNLINKED}), "GREEN did not unlink")
    wait_for(
        bgp_has(r1, "green", {GREEN_KERNEL: None, DIRECT: None}),
        "GREEN kept routes without its VRF",
    )
    make_vrf(r1, "green", GREEN_TABLE, GREEN_ADDRESS)
    kernel_route(r1, GREEN_KERNEL, GREEN_TABLE)
    after = linked(r1, "green")
    assert after["vrfId"] != before, "the device of green has its old ID %s" % before
    wait_for(instance_is(r1, "green", after), "GREEN did not link again")
    wait_for(bgp_has(r1, "green", want), "GREEN did not register under the new ID")
    wait_for(bgp_has(r1, "blue", {DIRECT: [0]}), "BLUE lost its route")

    edit_ok(r1, "delete", vrf_xpath("GREEN"))
    wait_for(instance_is(r1, "green", None), "GREEN's instance did not end")
    wait_for(bgp_has(r1, "blue", {DIRECT: [0]}), "BLUE lost its route with GREEN")
    kernel_route(r1, GREEN_KERNEL, GREEN_TABLE, add=False)
    delete_vrf(r1, "green")


def shared_route(router, table, add=True):
    "The static route SHARED in table table of r1, added or removed."
    static_model.config(
        router,
        "configure terminal\n%sip route %s lo table %d\n"
        % ("" if add else "no ", SHARED, table),
    )


def test_two_tables_with_one_prefix(tgen):
    """RED redistributes two tables that both have SHARED, each with its
    own metric: a path per table. A table that loses the route, and a
    table-direct entry removed, take their own path only."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    first, second = SHARED_TABLES
    shared_route(r1, first)
    shared_route(r1, second)
    commit_tenant(
        r1,
        "RED",
        {
            "ipv4-unicast": {
                "redistribute-table-direct": [
                    {"table-id": first, "metric": 1},
                    {"table-id": second, "metric": 2},
                ]
            }
        },
    )
    wait_for(bgp_has(r1, "red", {SHARED: [1, 2]}), "a path per table")

    shared_route(r1, first, add=False)
    wait_for(bgp_has(r1, "red", {SHARED: [2]}), "the other table's path went too")
    shared_route(r1, first)
    wait_for(bgp_has(r1, "red", {SHARED: [1, 2]}), "the route back in its table")

    remove_tenant(
        r1, "RED", "ipv4-unicast/redistribute-table-direct[table-id='%d']" % second
    )
    wait_for(bgp_has(r1, "red", {SHARED: [1]}), "the removed table's path stays")
    remove_tenant(
        r1, "RED", "ipv4-unicast/redistribute-table-direct[table-id='%d']" % first
    )
    wait_for(bgp_has(r1, "red", {SHARED: None, DIRECT: [0]}), "a path stays")
    shared_route(r1, first, add=False)
    shared_route(r1, second, add=False)


def test_a_vrf_table_is_no_table_direct_source(tgen):
    """RED redistributes table 20, BLUE's own table: a VRF's table is not
    a table-direct source, neither at the registration nor afterwards. A
    registration that follows is answered after it."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    blue_table = 20
    later = SHARED_TABLES[0]
    wait_for(bgp_has(r1, "blue", {BLUE_KERNEL: [0]}), "BLUE's kernel route")
    commit_tenant(
        r1,
        "RED",
        {"ipv4-unicast": {"redistribute-table-direct": [{"table-id": blue_table}]}},
    )
    shared_route(r1, later)
    commit_tenant(
        r1,
        "RED",
        {"ipv4-unicast": {"redistribute-table-direct": [{"table-id": later}]}},
    )
    wait_for(bgp_has(r1, "red", {SHARED: [0]}), "the registration that follows")
    differ = bgp_has(r1, "red", {BLUE_KERNEL: None, SHARED: [0]})()
    assert differ is None, "BLUE's table at the registration: %s" % differ

    kernel_route(r1, BLUE_KERNEL, blue_table, add=False)
    wait_for(bgp_has(r1, "blue", {BLUE_KERNEL: None, DIRECT: [0]}), "BLUE kept it")
    kernel_route(r1, BLUE_KERNEL, blue_table)
    wait_for(bgp_has(r1, "blue", {BLUE_KERNEL: [0]}), "BLUE's kernel route back")
    differ = bgp_has(r1, "red", {BLUE_KERNEL: None, SHARED: [0]})()
    assert differ is None, "BLUE's table afterwards: %s" % differ

    for table in (blue_table, later):
        remove_tenant(
            r1, "RED", "ipv4-unicast/redistribute-table-direct[table-id='%d']" % table
        )
    wait_for(bgp_has(r1, "red", {SHARED: None, DIRECT: [0]}), "a path stays")
    shared_route(r1, later, add=False)


def foreign_route(router, add=True):
    """The sharpd route FOREIGN of the default VRF in table 20, BLUE's,
    via r2, added or removed."""
    prefix = FOREIGN.split("/")[0]
    if add:
        router.vtysh_cmd("sharp install routes %s nexthop %s 1 table 20" % (prefix, R2))
    else:
        router.vtysh_cmd("sharp remove routes %s 1 table 20" % prefix)


def blue_static(router, add=True):
    "The static route BLUE_STATIC of BLUE, added or removed."
    static_model.config(
        router,
        "configure terminal\nvrf blue\n%sip route %s blackhole\nexit-vrf\n"
        % ("" if add else "no ", BLUE_STATIC),
    )


def foreign_in_blue(router, present=True):
    """A check: zebra's table of BLUE has FOREIGN as its selected sharpd
    route of the default VRF (present), or no route of it."""

    def check():
        out = router.vtysh_json("show ip route vrf blue %s json" % FOREIGN)
        if out is None:
            return "zebra did not answer"
        selected = [
            route
            for route in out.get(FOREIGN, [])
            if route.get("protocol") == "sharp"
            and route.get("selected")
            and route.get("vrfName") == "default"
        ]
        if present and len(selected) == 1:
            return None
        if not present and FOREIGN not in out:
            return None
        return "BLUE's table in zebra: %s" % out.get(FOREIGN)

    return check


def test_a_default_vrf_route_in_a_vrf_table(tgen):
    """A sharpd route of the default VRF in table 20, BLUE's own table: it
    is no route of table-direct 20, at RED's registration and afterwards,
    and no route of the base instance or of BLUE when both redistribute
    sharp."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    later = SHARED_TABLES[0]
    foreign_route(r1)
    wait_for(foreign_in_blue(r1), "the default VRF's route in BLUE's table")

    # at the registration, answered before the one that follows
    commit_tenant(
        r1, "RED", {"ipv4-unicast": {"redistribute-table-direct": [{"table-id": 20}]}}
    )
    shared_route(r1, later)
    commit_tenant(
        r1,
        "RED",
        {"ipv4-unicast": {"redistribute-table-direct": [{"table-id": later}]}},
    )
    wait_for(bgp_has(r1, "red", {SHARED: [0]}), "the registration that follows")
    differ = bgp_has(r1, "red", {FOREIGN: None})()
    assert differ is None, "table-direct 20 at the registration: %s" % differ

    # afterwards: the route comes again, before the change that follows
    foreign_route(r1, add=False)
    wait_for(foreign_in_blue(r1, present=False), "the route left BLUE's table")
    foreign_route(r1)
    shared_route(r1, later, add=False)
    wait_for(bgp_has(r1, "red", {SHARED: None}), "the change that follows")
    wait_for(foreign_in_blue(r1), "the route back in BLUE's table")
    differ = bgp_has(r1, "red", {FOREIGN: None})()
    assert differ is None, "table-direct 20 afterwards: %s" % differ

    # the base instance redistributes sharp and static, then BLUE does,
    # sharp before static: BLUE's registration of sharp finds the route in
    # its table, answered before its static route comes; the base instance
    # gets none
    edit_ok(
        r1,
        "merge",
        BGP,
        {
            "frr-bgp:bgp": {
                "address-family": {
                    "ipv4-unicast": {
                        "redistribute": [{"protocol": "sharp"}, {"protocol": "static"}]
                    }
                }
            }
        },
    )
    blue_static(r1)
    commit_tenant(
        r1,
        "BLUE",
        {"ipv4-unicast": {"redistribute": [{"protocol": "sharp"}]}},
    )
    commit_tenant(
        r1,
        "BLUE",
        {"ipv4-unicast": {"redistribute": [{"protocol": "static"}]}},
    )
    wait_for(bgp_has(r1, "blue", {BLUE_STATIC: [0]}), "BLUE's registration of static")
    differ = bgp_has(r1, None, {FOREIGN: None, BLUE_STATIC: None})()
    assert differ is None, "the base instance at BLUE's registration: %s" % differ
    differ = bgp_has(r1, "blue", {FOREIGN: None})()
    assert differ is None, "BLUE at its registration: %s" % differ

    for protocol in ("sharp", "static"):
        remove_tenant(r1, "BLUE", "ipv4-unicast/redistribute[protocol='%s']" % protocol)
        edit_ok(
            r1,
            "remove",
            "%s/address-family/ipv4-unicast/redistribute[protocol='%s']"
            % (BGP, protocol),
        )
    for table in (20, later):
        remove_tenant(
            r1, "RED", "ipv4-unicast/redistribute-table-direct[table-id='%d']" % table
        )
    wait_for(bgp_has(r1, "blue", {BLUE_STATIC: None}), "BLUE's static removed")
    wait_for(bgp_has(r1, "red", {DIRECT: [0]}), "a path stays")
    wait_for(nothing_reaches_r2(r2), "a tenant's route at r2")
    blue_static(r1, add=False)
    foreign_route(r1, add=False)
    wait_for(foreign_in_blue(r1, present=False), "the route left BLUE's table")


def red_static(router, prefix, add=True):
    "The static route prefix of RED, added or removed."
    static_model.config(
        router,
        "configure terminal\nvrf red\n%sip route %s blackhole\nexit-vrf\n"
        % ("" if add else "no ", prefix),
    )


def test_the_selected_route_of_a_vrf_table_replaces_its_path(tgen):
    """RED redistributes static, connected and table-direct 2004, all with
    REPLACED. zebra sends the route it selects in RED's table and no
    withdrawal of the one it selected before: RED's path of the table
    follows the selected route, the path of table 2004 stays."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    kernel_route(r1, REPLACED, REPLACED_TABLE)
    red_static(r1, REPLACED)
    # the cleanup removes the static route only where the test did not
    static_left = True
    try:
        commit_tenant(
            r1,
            "RED",
            {
                "ipv4-unicast": {
                    "redistribute": [
                        {"protocol": "static", "metric": 3},
                        {"protocol": "connected", "metric": 4},
                    ],
                    "redistribute-table-direct": [
                        {"table-id": REPLACED_TABLE, "metric": 5}
                    ],
                }
            },
        )
        wait_for(bgp_has(r1, "red", {REPLACED: [3, 5]}), "the static route selected")

        r1.cmd_raises("ip addr add %s dev red-if" % REPLACED_ADDRESS)
        wait_for(bgp_has(r1, "red", {REPLACED: [4, 5]}), "the connected route selected")
        r1.cmd_raises("ip addr del %s dev red-if" % REPLACED_ADDRESS)
        wait_for(
            bgp_has(r1, "red", {REPLACED: [3, 5]}), "the static route selected again"
        )

        red_static(r1, REPLACED, add=False)
        static_left = False
        wait_for(bgp_has(r1, "red", {REPLACED: [5]}), "the static route removed")
    finally:
        for entry in ("static", "connected"):
            remove_tenant(r1, "RED", "ipv4-unicast/redistribute[protocol='%s']" % entry)
        remove_tenant(
            r1,
            "RED",
            "ipv4-unicast/redistribute-table-direct[table-id='%d']" % REPLACED_TABLE,
        )
        r1.cmd("ip addr del %s dev red-if" % REPLACED_ADDRESS)
        if static_left:
            red_static(r1, REPLACED, add=False)
        r1.cmd("ip route del blackhole %s table %d" % (REPLACED, REPLACED_TABLE))
    wait_for(bgp_has(r1, "red", {REPLACED: None, DIRECT: [0]}), "RED after the test")


def kernel_has(router, prefix, table):
    "A check: the kernel table table of router has a route of prefix."

    def check():
        out = router.cmd("ip -j route show table %d" % table)
        try:
            routes = json.loads(out)
        except ValueError:
            return "no answer of the kernel for table %d: %r" % (table, out)
        if prefix.split("/")[0] in [route.get("dst") for route in routes]:
            return None
        return "table %d of the kernel: %s" % (table, routes)

    return check


def base_table_direct(router, table, add=True):
    "The base instance's redistribution of table-direct table, added or removed."
    if add:
        edit_ok(
            router,
            "merge",
            BGP,
            {
                "frr-bgp:bgp": {
                    "address-family": {
                        "ipv4-unicast": {
                            "redistribute-table-direct": [{"table-id": table}]
                        }
                    }
                }
            },
        )
    else:
        edit_ok(
            router,
            "remove",
            "%s/address-family/ipv4-unicast/redistribute-table-direct[table-id='%d']"
            % (BGP, table),
        )


def source_specific_of(router, cmd, vrf):
    """A check: zebra's answer to cmd has the route ADOPTED6 from
    ADOPTED6_SOURCE, every entry of it a route of the VRF vrf. zebra keys
    a source-specific route by its source, each entry names it whole."""

    def check():
        out = vtysh_json(router, cmd)
        if out is None:
            return "no answer of zebra to %s" % cmd
        name = "%s from %s" % (ADOPTED6, ADOPTED6_SOURCE)
        entries = [
            entry
            for routes in out.values()
            if isinstance(routes, list)
            for entry in routes
            if isinstance(entry, dict) and entry.get("prefix") == name
        ]
        if not entries:
            return "%s: no %s among %s" % (cmd, name, out)
        vrfs = [entry.get("vrfName") for entry in entries]
        if any(found != vrf for found in vrfs):
            return "%s: %s is a route of %s where %s was due" % (cmd, name, vrfs, vrf)
        return None

    return check


def adopted_at(r1, r2, meds, what):
    "RED, the base instance and r2 have ADOPTED with meds (None: not at all)."
    wait_for(bgp_has(r1, "red", {ADOPTED: meds, DIRECT: [0]}), "RED: %s" % what)
    wait_for(bgp_has(r1, None, {ADOPTED: meds}), "the base instance: %s" % what)
    wait_for(bgp_has(r2, None, {ADOPTED: meds}), "r2: %s" % what)


def test_a_table_gets_an_owner_and_loses_it(tgen):
    """Table 2003 is no VRF's and has ADOPTED: RED and the base instance
    redistribute it as table-direct, r2 gets it. The VRF purple comes
    with table 2003: the route is purple's own, no table-direct source,
    and PURPLE's redistribution of kernel takes it. purple goes, the
    route stays in the table: it is table-direct again."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    direct = {"redistribute-table-direct": [{"table-id": ADOPTED_TABLE}]}
    purple = {
        "autonomous-system": 65040,
        "address-family": {"ipv4-unicast": {"redistribute": [kernel()]}},
    }
    kernel_route(r1, ADOPTED, ADOPTED_TABLE)
    r1.cmd_raises(
        "ip -6 route replace blackhole %s from %s table %d"
        % (ADOPTED6, ADOPTED6_SOURCE, ADOPTED_TABLE)
    )
    in_table = "show ipv6 route table %d json" % ADOPTED_TABLE
    try:
        wait_for(
            source_specific_of(r1, in_table, "default"),
            "the source-specific route of a table of none",
        )
        commit_tenant(r1, "RED", {"ipv4-unicast": direct})
        base_table_direct(r1, ADOPTED_TABLE)
        edit_ok(r1, "merge", vrf_xpath("PURPLE"), vrf_entry("PURPLE", "purple", purple))
        wait_for(instance_is(r1, "purple", {"vrfId": UNLINKED}), "PURPLE does not wait")
        adopted_at(r1, r2, [0], "the route of a table of none")

        # the table gets its owner
        make_vrf(r1, "purple", ADOPTED_TABLE, PURPLE_ADDRESS)
        wait_for(kernel_has(r1, ADOPTED, ADOPTED_TABLE), "the route left the table")
        wait_for(instance_is(r1, "purple", linked(r1, "purple")), "PURPLE did not link")
        wait_for(bgp_has(r1, "purple", {ADOPTED: [0]}), "PURPLE's kernel route")
        adopted_at(r1, r2, None, "the route of purple's own table")
        wait_for(
            source_specific_of(r1, "show ipv6 route vrf purple json", "purple"),
            "the source-specific route of purple's own table",
        )

        # the table loses its owner, the route stays in it
        delete_vrf(r1, "purple")
        wait_for(
            instance_is(r1, "purple", {"vrfId": UNLINKED}), "PURPLE did not unlink"
        )
        wait_for(kernel_has(r1, ADOPTED, ADOPTED_TABLE), "the route left with the VRF")
        wait_for(bgp_has(r1, "purple", {ADOPTED: None}), "PURPLE kept the route")
        adopted_at(r1, r2, [0], "the route of a table of none again")
        wait_for(
            source_specific_of(r1, in_table, "default"),
            "the source-specific route of a table of none again",
        )

        # and goes from the table
        kernel_route(r1, ADOPTED, ADOPTED_TABLE, add=False)
        adopted_at(r1, r2, None, "the route that left table 2003")
    finally:
        edit_ok(r1, "remove", vrf_xpath("PURPLE"))
        base_table_direct(r1, ADOPTED_TABLE, add=False)
        remove_tenant(
            r1,
            "RED",
            "ipv4-unicast/redistribute-table-direct[table-id='%d']" % ADOPTED_TABLE,
        )
        r1.cmd("ip link del purple-if; ip link del purple")
        r1.cmd("ip route del blackhole %s table %d" % (ADOPTED, ADOPTED_TABLE))
        r1.cmd(
            "ip -6 route del blackhole %s from %s table %d"
            % (ADOPTED6, ADOPTED6_SOURCE, ADOPTED_TABLE)
        )
    wait_for(instance_is(r1, "purple", None), "PURPLE's instance did not end")
    adopted_at(r1, r2, None, "the route after the test")


def base_statics(router, lines, add=True):
    "The static routes of the default VRF of lines, added or removed."
    static_model.config(
        router,
        "configure terminal\n"
        + "".join("%s%s\n" % ("" if add else "no ", line) for line in lines),
    )


def mrib_has(router, prefix):
    """A check: zebra's multicast RIB of the default VRF has prefix as a
    selected and installed static route."""

    def check():
        out = vtysh_json(router, "show ip route mrib json")
        if out is None:
            return "no answer of zebra"
        if not any(
            entry.get("protocol") == "static"
            and entry.get("selected")
            and entry.get("installed")
            for entry in out.get(prefix, [])
        ):
            return "the multicast RIB: %s" % out
        return None

    return check


def test_a_multicast_static_is_no_unicast_route(tgen):
    """The base instance redistributes static: it has the static routes
    of the unicast RIB, not the one of the multicast RIB zebra installed
    between them."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    redistribute = "%s/address-family/ipv4-unicast/redistribute" % BGP
    first = ["ip route %s blackhole" % UNICAST_STATIC]
    multicast = ["ip mroute %s lo" % MULTICAST_STATIC]
    later = ["ip route %s blackhole" % UNICAST_LATER]
    try:
        base_statics(r1, first)
        edit_ok(
            r1,
            "merge",
            BGP,
            {
                "frr-bgp:bgp": {
                    "address-family": {
                        "ipv4-unicast": {
                            "redistribute": [{"protocol": "static", "metric": 6}]
                        }
                    }
                }
            },
        )
        wait_for(bgp_has(r1, None, {UNICAST_STATIC: [6]}), "the base instance's static")
        base_statics(r1, multicast)
        wait_for(mrib_has(r1, MULTICAST_STATIC), "the static of the multicast RIB")
        # zebra sends UNICAST_LATER after anything it sent of the one before
        base_statics(r1, later)
        wait_for(
            bgp_has(r1, None, {UNICAST_LATER: [6], MULTICAST_STATIC: None}),
            "the base instance's static routes written later",
        )
    finally:
        edit_ok(r1, "remove", "%s[protocol='static']" % redistribute)
        base_statics(r1, first + multicast + later, add=False)
    wait_for(
        bgp_has(
            r1,
            None,
            {UNICAST_STATIC: None, UNICAST_LATER: None, MULTICAST_STATIC: None},
        ),
        "the static routes after the test",
    )


def test_the_same_tree_after_a_cold_start(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    commit_tenant(r1, "RED", {"ipv6-unicast": {"redistribute": [kernel(7)]}})
    wait_for(bgp_has(r1, "red", {RED_KERNEL6: [7]}, "ipv6"), "RED's IPv6 route")
    wait_for(bgp_has(r1, "blue", {BLUE_KERNEL: [0], DIRECT: [0]}), "BLUE's routes")

    def observe():
        return {
            "red": bgp_routes(r1, "red"),
            "red6": bgp_routes(r1, "red", "ipv6"),
            "blue": bgp_routes(r1, "blue"),
            "base": bgp_routes(r1, None, among=TENANT_PREFIXES),
            "r2": bgp_routes(r2, None, among=TENANT_PREFIXES),
        }

    want = {
        "red": {RED_KERNEL: [50], DIRECT: [0]},
        "red6": {RED_KERNEL6: [7]},
        "blue": {BLUE_KERNEL: [0], DIRECT: [0]},
        "base": {},
        "r2": {},
    }

    def as_written():
        got = observe()
        return None if got == want else "%s where %s was due" % (got, want)

    # the routes each tenant must have, and the ones nobody else may have
    wait_for(as_written, "the redistribution of the tenants")
    same_tree(
        tgen, observe, "the redistribution of the tenants", NAMES, topology=TOPOLOGY
    )


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
