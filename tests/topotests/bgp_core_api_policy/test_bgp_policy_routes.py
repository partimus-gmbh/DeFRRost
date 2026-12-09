#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What the match lists and the community aliases do to a route, in classic
bgpd (routes/r1.conf, routes/r2.conf).

r2 (AS 65001) sends 10.1.0.0/24 with the AS path 65001 65002 (it prepends
65002), the communities 65001:100 no-export and the large community
65001:1:1. r1 (AS 65000) takes it in through route-map IN, with
soft-reconfiguration inbound so that a re-evaluation needs nothing of r2:

- entry 10 matches the alias CUSTOM, which r1 gives 65535:65281, the
  number of no-export, and sets the local preference 222;
- entry 20 excludes the ASNs of AS path list A (^65001$). List Z (^65002$)
  is the next list by name and is named by nothing.
"""

import json
import os

import pytest
from lib.mgmt_edit import config
from lib.topogen import Topogen
from munet.testing.util import retry

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.skip(reason="not converted to the model yet: routes/rN.conf"),
]

CWD = os.path.dirname(os.path.realpath(__file__))
PREFIX = "10.1.0.0/24"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"

    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        router.load_frr_config(os.path.join(CWD, "routes", name + ".conf"))
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def route(router):
    "The first path of PREFIX in router's table, as JSON, None without one."
    try:
        out = json.loads(router.vtysh_cmd("show bgp ipv4 unicast %s json" % PREFIX))
    except ValueError:
        return None
    paths = out.get("paths") or []
    return paths[0] if paths else None


@retry(retry_timeout=60)
def wait_as_path(router, want):
    got = route(router)
    have = got and got.get("aspath", {}).get("string")
    return (
        None if have == want else "AS path %r where %r was due: %s" % (have, want, got)
    )


@retry(retry_timeout=30)
def wait_lists(router, community, large):
    "The community and large community lists of the route's JSON are these."
    got = route(router)
    have = (
        got and got.get("community", {}).get("list"),
        got and got.get("largeCommunity", {}).get("list"),
    )
    want = (community, large)
    return None if have == want else "lists %s where %s was due" % (have, want)


def test_exclude_takes_only_the_list_it_names(tgen):
    "65002 matches list Z only: it stays, Z is no list of the route-map."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    assert wait_as_path(tgen.gears["r1"], "65002") is None


def test_match_alias_of_a_well_known_community(tgen):
    """An alias given to 65535:65281 matches a route that carries no-export:
    bgpd spells the community of the route so, the alias is found under it."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert wait_as_path(r1, "65002") is None
    got = route(r1)
    assert got.get("locPrf") == 222, got


def test_the_alias_of_a_well_known_community_is_shown(tgen):
    """no-export shows as its alias CUSTOM, as 65001:100 shows as OLD: in the
    JSON string and list and in the text of the route."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert wait_as_path(r1, "65002") is None
    got = route(r1)
    assert got.get("community") == {
        "string": "OLD CUSTOM",
        "list": ["OLD", "CUSTOM"],
    }, got
    text = r1.vtysh_cmd("show bgp ipv4 unicast %s" % PREFIX)
    assert "Community: OLD CUSTOM\n" in text, text


def test_route_json_shows_the_current_alias(tgen):
    """An alias renamed shows under its new name in the JSON of a route that
    did not change, of a community and of a large community."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert wait_as_path(r1, "65002") is None
    assert wait_lists(r1, ["OLD", "CUSTOM"], ["BIG"]) is None
    config(
        r1,
        "configure terminal\n"
        "no bgp community alias 65001:100 OLD\n"
        "bgp community alias 65001:100 NEW\n"
        "no bgp community alias 65001:1:1 BIG\n"
        "bgp community alias 65001:1:1 LARGE\n",
    )
    assert wait_lists(r1, ["NEW", "CUSTOM"], ["LARGE"]) is None
    # the route itself did not change
    assert wait_as_path(r1, "65002") is None


def test_a_change_of_the_list_re_evaluates_the_exclusion(tgen):
    """The route-map names list A only in a set clause. A goes: the route is
    evaluated anew and keeps its whole path. A comes back: the clause takes
    the new list and 65001 goes again. No clear in between."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert wait_as_path(r1, "65002") is None
    config(r1, "configure terminal\nno bgp as-path access-list A\n")
    assert wait_as_path(r1, "65001 65002") is None
    config(r1, "configure terminal\nbgp as-path access-list A seq 5 permit ^65001$\n")
    assert wait_as_path(r1, "65002") is None
