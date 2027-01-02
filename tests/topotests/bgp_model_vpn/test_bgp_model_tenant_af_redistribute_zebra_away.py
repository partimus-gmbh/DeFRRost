#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Redistributed routes across a stop and start of zebra: bgpd keeps what
its sources send again and takes back what they no longer have.

Topology tenant_af/ (tenant_af_lib.py): r1 with bgpd --model, its base
instance with r2 as eBGP neighbor, the tenant RED in the VRF red. The
sources are kernel routes (blackholes) in tables of their own, which the
kernel keeps while zebra is away and the next zebra reads again:

- SHARED in the tables 3001 (metric 1) and 3002 (metric 2) of the base
  instance: it leaves 3001 while zebra is away. Afterwards r1 has the
  path of 3002 alone, with its metric, and r2 that one; when it leaves
  3002 too, r2 has it no more.
- LONE in table 3003 (IPv4 and IPv6) of the base instance and RED_LONE
  in table 3004 of RED, each the one source of its prefix: they leave
  while zebra is away and are gone afterwards. KEPT6 in table 3003 and
  RED_KEPT in table 3004 stay: the instance that lost a route still has
  the table's other one.
- KEPT in table 3005: nothing changes. Its path at r1 and at r2 keeps its
  last update time: it was neither withdrawn nor sent again.
- Table 3006 is removed from the configuration while zebra is away, table
  3007 added: REMOVED goes at once, ADDED comes with the next zebra.

Then static routes of staticd, redistributed by the base instance (STATIC,
STATIC_GONE) and by RED (RED_STATIC, RED_STATIC_GONE), across a second
stop of zebra. RED redistributes IPv6 kernel too. While zebra is away
the *_GONE routes leave staticd's configuration, staticd stops, the
kernel loses the static routes, as at a stop of zebra that cleans up
behind it, and RED_NEW6 enters RED's table. zebra starts with a startup
grace (--graceful_restart), bgpd registers again, and only once RED has
RED_NEW6 staticd starts and adds its routes back:

- STATIC and RED_STATIC come back within the grace: their paths at r1
  and r2 keep their last update time, they were never withdrawn.
- STATIC_GONE and RED_STATIC_GONE do not come back: they are gone at r1
  and r2 once the grace is over.
"""

import os
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import static_model
from lib.mgmt_edit import edit_ok, edits_ok, typed_merge
from lib.topotest import router_json_cmp
from tenant_af_lib import VRFS, bgp_has, commit_tenant, start, up
from tenant_lib import BGP, wait_for

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd, pytest.mark.staticd]

SHARED = "10.31.0.0/24"
SHARED_TABLES = (3001, 3002)
LONE = "10.33.0.0/24"
LONE6 = "2001:db8:33::/64"
KEPT6 = "2001:db8:35::/64"
LONE_TABLE = 3003
RED_LONE = "10.34.0.0/24"
RED_KEPT = "10.43.0.0/24"
RED_TABLE = 3004
KEPT = "10.35.0.0/24"
KEPT_TABLE = 3005
REMOVED = "10.36.0.0/24"
REMOVED_TABLE = 3006
ADDED = "10.37.0.0/24"
ADDED_TABLE = 3007
# the kernel gives an IPv6 route without a metric the metric 1024
LONE6_MED = 1024
# zebra away for long enough that a path sent again has another update time
ZEBRA_AWAY_S = 5

# the last update times of KEPT at r1 and r2 before zebra went
before = {}

# the static routes of staticd: (prefix, VRF), None the default VRF
STATIC = ("10.38.0.0/24", None)
STATIC_GONE = ("10.39.0.0/24", None)
RED_STATIC = ("10.40.0.0/24", "red")
RED_STATIC_GONE = ("10.41.0.0/24", "red")
# a route of RED's table-direct 3004 that enters the kernel while zebra is away
RED_NEW = "10.42.0.0/24"
# an IPv6 kernel route of RED's own table that enters it while zebra is away
RED_NEW6 = "2001:db8:42::/64"
# zebra's startup grace at its second start, long enough for staticd to
# come back under load
GRACE_S = 60

# the last update times of STATIC and RED_STATIC before zebra went again
static_before = {}
# set once zebra runs with its startup grace
zebra_graced = []


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request)
    yield tgen
    if zebra_graced:
        # zebra ends the module with its usual options
        r1 = tgen.gears["r1"]
        r1.net.killRouterDaemons(["zebra"])
        start_zebra(r1)
    tgen.stop_topology()


def kernel_route(router, prefix, table, add=True):
    "A blackhole route of prefix in the kernel table table of router, added or deleted."
    router.cmd_raises(
        "ip %sroute %s blackhole %s table %d"
        % ("-6 " if ":" in prefix else "", "replace" if add else "del", prefix, table)
    )


def tables(*entries):
    "The list redistribute-table-direct of (table, metric or None) entries."
    found = []
    for table, metric in entries:
        entry = {"table-id": table}
        if metric is not None:
            entry["metric"] = metric
        found.append(entry)
    return {"redistribute-table-direct": found}


def base_family(router, family, data):
    "A merge of data into the family of r1's base instance."
    edits_ok(
        router,
        [
            typed_merge(
                router, "default", {"frr-bgp:bgp": {"address-family": {family: data}}}
            )
        ],
    )


def last_update(router, prefix, vrf=None):
    """The last update time (epoch) of the one path of prefix in router's
    instance of vrf (None: the base instance); None where there is no such
    single path or no answer."""
    where = "vrf %s " % vrf if vrf else ""
    out = router.vtysh_json("show bgp %sipv4 unicast %s json" % (where, prefix))
    if out is None:
        return None
    paths = out.get("paths", [])
    if len(paths) != 1:
        return None
    return paths[0].get("lastUpdate", {}).get("epoch")


def start_zebra(router, more=""):
    """zebra of router started with its usual options and more, which the
    next start of zebra does not take."""
    options = router.net.daemons_options.get("zebra", "")
    router.net.daemons_options["zebra"] = ("%s %s" % (options, more)).strip()
    try:
        error = router.net.startRouterDaemons(["zebra"], replay_config=False)
    finally:
        router.net.daemons_options["zebra"] = options
    assert error == "", "%s: starting zebra: %s" % (router.name, error)


def test_the_instances_run(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    up(tgen)


def test_the_sources_before(tgen):
    "Each source has its routes at r1, and the base instance's reach r2."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    for table in SHARED_TABLES:
        kernel_route(r1, SHARED, table)
    kernel_route(r1, LONE, LONE_TABLE)
    kernel_route(r1, LONE6, LONE_TABLE)
    kernel_route(r1, KEPT6, LONE_TABLE)
    kernel_route(r1, RED_LONE, RED_TABLE)
    kernel_route(r1, RED_KEPT, RED_TABLE)
    kernel_route(r1, KEPT, KEPT_TABLE)
    kernel_route(r1, REMOVED, REMOVED_TABLE)
    kernel_route(r1, ADDED, ADDED_TABLE)

    base_family(
        r1,
        "ipv4-unicast",
        tables(
            (SHARED_TABLES[0], 1),
            (SHARED_TABLES[1], 2),
            (LONE_TABLE, None),
            (KEPT_TABLE, None),
            (REMOVED_TABLE, None),
        ),
    )
    base_family(r1, "ipv6-unicast", tables((LONE_TABLE, None)))
    commit_tenant(r1, "RED", {"ipv4-unicast": tables((RED_TABLE, None))})

    wait_for(
        bgp_has(
            r1,
            None,
            {SHARED: [1, 2], LONE: [0], KEPT: [0], REMOVED: [0], ADDED: None},
        ),
        "the base instance's sources",
    )
    wait_for(
        bgp_has(r1, None, {LONE6: [LONE6_MED], KEPT6: [LONE6_MED]}, "ipv6"),
        "the IPv6 sources",
    )
    wait_for(bgp_has(r1, "red", {RED_LONE: [0], RED_KEPT: [0]}), "RED's sources")
    wait_for(
        bgp_has(r2, None, {SHARED: [1], LONE: [0], KEPT: [0], REMOVED: [0]}),
        "the base instance's routes at r2",
    )
    for name, router in (("r1", r1), ("r2", r2)):
        before[name] = last_update(router, KEPT)
        assert before[name] is not None, "%s: no single path of %s" % (name, KEPT)
    before["at"] = time.monotonic()


def test_changes_while_zebra_is_away(tgen):
    """zebra stops. SHARED leaves table 3001, LONE, LONE6 and RED_LONE
    leave their tables, table 3006 is removed from the configuration and
    3007 added. Then zebra starts again."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    r1.net.killRouterDaemons(["zebra"])
    kernel_route(r1, SHARED, SHARED_TABLES[0], add=False)
    kernel_route(r1, LONE, LONE_TABLE, add=False)
    kernel_route(r1, LONE6, LONE_TABLE, add=False)
    kernel_route(r1, RED_LONE, RED_TABLE, add=False)

    edit_ok(
        r1,
        "remove",
        "%s/address-family/ipv4-unicast/redistribute-table-direct[table-id='%d']"
        % (BGP, REMOVED_TABLE),
    )
    base_family(r1, "ipv4-unicast", tables((ADDED_TABLE, None)))
    # a removal withdraws without zebra, an addition waits for it
    wait_for(
        bgp_has(r1, None, {REMOVED: None, ADDED: None}),
        "the configuration changed while zebra is away",
    )

    # the length of the outage makes a path sent again visible in its time
    time.sleep(ZEBRA_AWAY_S)
    start_zebra(r1)


def test_the_sources_after(tgen):
    """r1 has what the sources have now: SHARED from 3002 alone with its
    metric, no LONE, LONE6, RED_LONE or REMOVED, ADDED and KEPT; r2 the
    same of the base instance."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    want = {SHARED: [2], LONE: None, KEPT: [0], REMOVED: None, ADDED: [0]}
    wait_for(bgp_has(r1, None, want), "the base instance after zebra came back")
    wait_for(
        bgp_has(r1, None, {LONE6: None, KEPT6: [LONE6_MED]}, "ipv6"),
        "the IPv6 sources after zebra came back",
    )
    wait_for(
        bgp_has(r1, "red", {RED_LONE: None, RED_KEPT: [0]}),
        "RED after zebra came back",
    )
    wait_for(bgp_has(r2, None, want), "r2 after zebra came back")


def test_an_unchanged_source_is_not_sent_again(tgen):
    """KEPT's path at r1 and at r2 has the last update time it had before
    zebra went: it was neither withdrawn nor added again."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    assert before, "no last update times from before zebra went"
    elapsed = time.monotonic() - before["at"]
    assert elapsed > ZEBRA_AWAY_S, "only %.1f s since the first reading" % elapsed
    for name, router in (("r1", r1), ("r2", r2)):
        now = last_update(router, KEPT)
        assert now is not None, "%s: no single path of %s" % (name, KEPT)
        # the epoch is derived from the uptime and may move by a second
        assert (
            abs(now - before[name]) <= 1
        ), "%s: the path of %s was updated at %s, before zebra went at %s" % (
            name,
            KEPT,
            now,
            before[name],
        )


def test_the_surviving_source_goes(tgen):
    "SHARED leaves table 3002 too: r1 and r2 have it no more."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    kernel_route(r1, SHARED, SHARED_TABLES[1], add=False)
    wait_for(bgp_has(r1, None, {SHARED: None, KEPT: [0]}), "SHARED at r1")
    wait_for(bgp_has(r2, None, {SHARED: None, KEPT: [0]}), "SHARED at r2")


def static_route(router, route, add=True):
    "The static blackhole route (prefix, VRF) of staticd, added or removed."
    prefix, vrf = route
    line = "%sip route %s blackhole\n" % ("" if add else "no ", prefix)
    if vrf:
        line = "vrf %s\n%sexit-vrf\n" % (vrf, line)
    static_model.config(router, "configure terminal\n" + line)


def kernel_table(vrf):
    "The kernel table of vrf (None: the default VRF's main table)."
    return VRFS[vrf][0] if vrf else 254


def static_in_zebra(router, route):
    """A check: zebra's table of the VRF of route (prefix, VRF) has prefix
    as a selected and installed static route."""
    prefix, vrf = route
    where = " vrf %s" % vrf if vrf else ""
    expected = {prefix: [{"protocol": "static", "selected": True, "installed": True}]}

    def check():
        return router_json_cmp(router, "show ip route%s json" % where, expected)

    return check


def test_static_sources_before(tgen):
    """The base instance and RED redistribute static: the static routes at
    r1, those of the base instance at r2."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    for route in (STATIC, STATIC_GONE, RED_STATIC, RED_STATIC_GONE):
        static_route(r1, route)
    static = {"redistribute": [{"protocol": "static"}]}
    base_family(r1, "ipv4-unicast", static)
    commit_tenant(
        r1,
        "RED",
        {
            "ipv4-unicast": static,
            "ipv6-unicast": {"redistribute": [{"protocol": "kernel"}]},
        },
    )

    base = {STATIC[0]: [0], STATIC_GONE[0]: [0]}
    wait_for(bgp_has(r1, None, base), "the base instance's static routes")
    wait_for(
        bgp_has(r1, "red", {RED_STATIC[0]: [0], RED_STATIC_GONE[0]: [0]}),
        "RED's static routes",
    )
    wait_for(bgp_has(r2, None, base), "the base instance's static routes at r2")
    for name, router, (prefix, vrf) in (
        ("r1", r1, STATIC),
        ("r2", r2, STATIC),
        ("r1 red", r1, RED_STATIC),
    ):
        static_before[name] = last_update(router, prefix, vrf)
        assert static_before[name] is not None, "%s: no single path of %s" % (
            name,
            prefix,
        )
    static_before["at"] = time.monotonic()


def test_static_owner_back_after_zebra(tgen):
    """zebra stops. The *_GONE routes leave staticd's configuration,
    staticd stops, the kernel loses the static routes and RED_NEW enters
    table 3004. zebra starts with its startup grace; once bgpd has
    registered again, staticd starts."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    r1.net.killRouterDaemons(["zebra"])
    for route in (STATIC_GONE, RED_STATIC_GONE):
        static_route(r1, route, add=False)
    r1.net.killRouterDaemons(["staticd"])
    for prefix, vrf in (STATIC, STATIC_GONE, RED_STATIC, RED_STATIC_GONE):
        r1.cmd_raises("ip route del %s table %d" % (prefix, kernel_table(vrf)))
    kernel_route(r1, RED_NEW, RED_TABLE)
    kernel_route(r1, RED_NEW6, kernel_table("red"))

    # the length of the outage makes a path sent again visible in its time
    time.sleep(ZEBRA_AWAY_S)
    zebra_graced.append(True)
    start_zebra(r1, "--graceful_restart=%d" % GRACE_S)

    # bgpd registers the base instance before RED, and in each its tables
    # of table-direct first, then its types, those of IPv4 before those of
    # IPv6; zebra answers in that order: RED's IPv6 kernel route that came
    # while zebra was away comes after both registrations of static were
    # answered
    wait_for(
        bgp_has(r1, "red", {RED_NEW6: [LONE6_MED]}, "ipv6"),
        "RED's registrations answered",
    )
    error = r1.net.startRouterDaemons(["staticd"], replay_config=False)
    assert error == "", "r1: starting staticd: %s" % error


def test_static_owner_back_within_the_grace(tgen):
    """staticd added STATIC and RED_STATIC back within zebra's grace: zebra
    has them, their paths at r1 and r2 keep the last update time they had
    before zebra went. STATIC_GONE and RED_STATIC_GONE are gone at r1 and
    r2 once the grace is over."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    for route in (STATIC, RED_STATIC):
        wait_for(static_in_zebra(r1, route), "%s from staticd in zebra" % route[0])

    count = GRACE_S + 60
    wait_for(
        bgp_has(r1, None, {STATIC[0]: [0], STATIC_GONE[0]: None}),
        "the base instance after the grace",
        count=count,
    )
    wait_for(
        bgp_has(r1, "red", {RED_STATIC[0]: [0], RED_STATIC_GONE[0]: None}),
        "RED after the grace",
        count=count,
    )
    wait_for(
        bgp_has(r2, None, {STATIC[0]: [0], STATIC_GONE[0]: None}),
        "r2 after the grace",
        count=count,
    )

    assert static_before, "no last update times from before zebra went"
    elapsed = time.monotonic() - static_before["at"]
    assert elapsed > ZEBRA_AWAY_S, "only %.1f s since the first reading" % elapsed
    for name, router, (prefix, vrf) in (
        ("r1", r1, STATIC),
        ("r2", r2, STATIC),
        ("r1 red", r1, RED_STATIC),
    ):
        now = last_update(router, prefix, vrf)
        assert now is not None, "%s: no single path of %s" % (name, prefix)
        # the epoch is derived from the uptime and may move by a second
        assert (
            abs(now - static_before[name]) <= 1
        ), "%s: the path of %s was updated at %s, before zebra went at %s" % (
            name,
            prefix,
            now,
            static_before[name],
        )


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
