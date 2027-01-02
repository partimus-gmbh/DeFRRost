#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Routes of frr-static that zebra cannot take, at start and at run time.

zebra of r1 takes two next hops in one route (-e 2). The configuration
file of r1 holds three routes: 10.60.0.0/16 with three gateways at one
distance, which zebra cannot take, 10.61.0.0/16 over a gateway and the
blackhole 10.62.0.0/16. staticd starts with them, and starts again later:
the two others are installed, the first is held inactive with its reason,
and stays editable and removable. staticd gone while zebra runs leaves
none of its routes in zebra, multicast and other tables included.

r1 and r2 share s1 (10.0.1.0/24) and s2 (10.0.2.0/24), r2 answers as the
gateway.
"""

import os

import pytest
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.mgmt_edit import edits_ok
from lib.static_model import rib_static, static_reasons
from lib.topogen import Topogen

pytestmark = [pytest.mark.mgmtd, pytest.mark.staticd]

CWD = os.path.dirname(os.path.realpath(__file__))

VRF = "/frr-vrf:vrf"
ROUTES = "/frr-vrf:vrf[name='default']/frr-static:static-routes"
WIDE = "10.60.0.0/16"
GWS = ["10.0.1.2", "10.0.1.3", "10.0.2.2"]


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1", "r2"), "s2": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "r1/frr.conf"),
        daemons=[("zebra", "-e 2"), "staticd"],
    )
    tgen.gears["r2"].load_frr_config(
        os.path.join(CWD, "r2/frr.conf"), daemons=["zebra"]
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


def expect(what, func, want):
    "Poll func until it answers want (True: any true answer)."

    def test():
        got = func()
        met = bool(got) if want is True else got == want
        # in a tuple: an answer None is not the None of a test that passes
        return None if met else (got,)

    _, result = topotest.run_and_expect(test, None, count=40, wait=0.5)
    assert result is None, "%s: got %r" % (what, result)


def all_inactive_with_a_reason(node, prefix, distance=1):
    """Whether every next hop of the path of prefix at distance is inactive
    with a reason in show static routes json."""
    reasons = (static_reasons(node, prefix) or {}).get(distance)
    return bool(reasons) and all(reasons) and "inactive" not in reasons


def others_installed(node):
    expect(
        "10.61.0.0/16 in zebra",
        lambda: rib_static(node, "10.61.0.0/16"),
        [(1, ["10.0.1.2"])],
    )
    expect(
        "10.62.0.0/16 in zebra",
        lambda: rib_static(node, "10.62.0.0/16"),
        [(1, ["blackhole"])],
    )


def wide_held(node):
    expect("the wide route is not in zebra", lambda: rib_static(node, WIDE), [])
    expect(
        "the wide route's reason in show static routes",
        lambda: all_inactive_with_a_reason(node, WIDE),
        True,
    )


def wide_route(gws, tag=None):
    route = {"prefix": WIDE, "gateway": []}
    for gw in gws:
        entry = {"address": gw}
        if tag is not None:
            entry["tag"] = tag
        route["gateway"].append(entry)
    return route


def test_start_with_a_route_zebra_cannot_take(tgen):
    """At start the routes zebra can take are installed, the one with
    three next hops at one distance is held inactive with its reason."""
    r1 = tgen.gears["r1"]
    others_installed(r1)
    wide_held(r1)


def test_staticd_restarted_with_it(tgen):
    """staticd killed and started again: the same."""
    r1 = tgen.gears["r1"]
    kill_router_daemons(tgen, "r1", ["staticd"], save_config=False)
    start_router_daemons(tgen, "r1", ["staticd"])
    others_installed(r1)
    wide_held(r1)


OTHERS = [
    {"prefix": "10.61.0.0/16", "gateway": [{"address": "10.0.1.2"}]},
    {"prefix": "10.62.0.0/16", "blackhole": {}},
]


def set_static(node, routes):
    """The static routes of the vrf entry default become the routes of the
    configuration file but the wide one, and routes, in one commit."""
    tree = {"route": OTHERS + routes}
    edits_ok(node, [("replace", ROUTES, {"frr-static:static-routes": tree})])


def test_the_inactive_route_edited_and_removed(tgen):
    """The inactive route takes a tag and stays held, loses a gateway and
    is installed with two, and is removed. The other routes stay."""
    r1 = tgen.gears["r1"]
    set_static(r1, [wide_route(GWS, tag=7)])
    wide_held(r1)
    others_installed(r1)

    set_static(r1, [wide_route(GWS[:2])])
    expect("two gateways in zebra", lambda: rib_static(r1, WIDE), [(1, GWS[:2])])

    set_static(r1, [])
    expect("removed from zebra", lambda: rib_static(r1, WIDE), [])
    expect("removed from staticd", lambda: static_reasons(r1, WIDE), None)
    others_installed(r1)


TABLE_ROUTE = "10.65.0.0/16"
MULTICAST_ROUTE = "10.66.0.0/16"


def set_all_kinds(node, multicast):
    """The static routes of the vrf entry default become the routes of the
    configuration file but the wide one, a route in table 100 and, where
    multicast is set, a multicast route: one commit."""
    tree = {
        "route": list(OTHERS),
        "table": [{"id": 100, "route": [{"prefix": TABLE_ROUTE, "blackhole": {}}]}],
    }
    if multicast:
        tree["multicast-route"] = [
            {"prefix": MULTICAST_ROUTE, "gateway": [{"address": "10.0.1.2"}]}
        ]
    edits_ok(node, [("replace", ROUTES, {"frr-static:static-routes": tree})])


def staticd_routes_in_zebra(node):
    """The routes of staticd zebra holds of the routes set_all_kinds()
    configures: the unicast ones, the one in table 100 and the multicast
    one, each with its prefix."""
    found = []
    for prefix, kwargs in (
        ("10.61.0.0/16", {}),
        ("10.62.0.0/16", {}),
        (TABLE_ROUTE, {"table": 100}),
        (MULTICAST_ROUTE, {"mrib": True}),
    ):
        found += [(prefix, entry) for entry in rib_static(node, prefix, **kwargs)]
    return found


def test_staticd_gone_leaves_no_route_in_any_table(tgen):
    """staticd holds unicast routes, a route in table 100 and a multicast
    route. staticd killed while zebra runs: zebra holds none of them in any
    table. The multicast route removed while staticd is down, staticd
    started again: the others come back, the multicast route stays gone
    from zebra's multicast RIB."""
    r1 = tgen.gears["r1"]
    set_all_kinds(r1, multicast=True)
    others_installed(r1)
    expect(
        "the table route in zebra",
        lambda: rib_static(r1, TABLE_ROUTE, table=100),
        [(1, ["blackhole"])],
    )
    expect(
        "the multicast route in zebra's multicast RIB",
        lambda: rib_static(r1, MULTICAST_ROUTE, mrib=True),
        [(1, ["10.0.1.2"])],
    )

    kill_router_daemons(tgen, "r1", ["staticd"], save_config=False)
    expect("no route of staticd in zebra", lambda: staticd_routes_in_zebra(r1), [])

    set_all_kinds(r1, multicast=False)
    start_router_daemons(tgen, "r1", ["staticd"])
    others_installed(r1)
    expect(
        "the table route back in zebra",
        lambda: rib_static(r1, TABLE_ROUTE, table=100),
        [(1, ["blackhole"])],
    )
    assert rib_static(r1, MULTICAST_ROUTE, mrib=True) == []
    set_static(r1, [])


if __name__ == "__main__":
    import sys

    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
