#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A summary suppresses every path of a prefix, for a neighbor that gets one
path and for one that gets them all (ADD-PATH).

r2, r3 and r6 announce 10.30.4.0/24 to r1, r2 without a MED and r3 and r6 with
the MED 100. r1 sends its best path to r4 and all paths to r5.

r1 makes a summary of it: r4 and r5 lose the paths, and get them back when
the summary goes. Then r5 has the summary, which needs one MED, and loses its
session to r1: the first path that goes brings the summary, which suppresses
the other two in the middle of the clearing. No path is left.
"""

import functools
import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import edit_ok, vrf_xpath
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]

ROUTE = "10.30.4.0/24"
SUMMARY = "10.30.0.0/16"
FAMILY = "/frr-bgp:bgp/address-family/ipv4-unicast"


def build_topo(tgen):
    "Six routers on one switch."
    switch = tgen.add_switch("s1")
    for number in range(1, 7):
        switch.add_link(tgen.add_router("r%d" % number))


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        router.load_frr_config(
            os.path.join(CWD, name, "frr.conf"), ["zebra", ("bgpd", "--model")]
        )
    tgen.start_router()


def teardown_module():
    get_topogen().stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


def expect_paths(name, route, summary):
    "The router name has so many paths of 10.30.4.0/24 and of the summary."
    router = get_topogen().gears[name]

    def paths():
        routes = json.loads(router.vtysh_cmd("show bgp ipv4 unicast json"))
        routes = routes.get("routes", {})
        return len(routes.get(ROUTE, [])), len(routes.get(SUMMARY, []))

    _, result = topotest.run_and_expect(
        functools.partial(paths), (route, summary), count=60, wait=0.5
    )
    assert result == (route, summary), "%s: paths of %s and %s" % (name, ROUTE, SUMMARY)


def summary(name, one_med):
    "The router name gets the summary."
    entry = {"prefix": SUMMARY, "summary-only": True, "matching-med-only": one_med}
    edit_ok(
        get_topogen().gears[name],
        "merge",
        vrf_xpath("default", FAMILY),
        {"frr-bgp:ipv4-unicast": {"aggregate": [entry]}},
    )


def no_summary(name):
    "The router name has the summary no more."
    path = "%s/aggregate[prefix='%s']" % (FAMILY, SUMMARY)
    edit_ok(get_topogen().gears[name], "delete", vrf_xpath("default", path))


def test_start():
    "r4 has one path, r5 all three."
    expect_paths("r1", 3, 0)
    expect_paths("r4", 1, 0)
    expect_paths("r5", 3, 0)


def test_summary():
    "r1's summary comes and goes."
    summary("r1", False)
    expect_paths("r4", 0, 1)
    expect_paths("r5", 0, 1)
    no_summary("r1")
    expect_paths("r4", 1, 0)
    expect_paths("r5", 3, 0)


def test_summary_of_one_med():
    "r1's summary needs one MED: r2's route decides whether there is one."
    r2 = get_topogen().gears["r2"]
    network = {"frr-bgp:ipv4-unicast": {"network": [{"prefix": ROUTE}]}}

    summary("r1", True)
    expect_paths("r1", 3, 0)
    path = "%s/network[prefix='%s']" % (FAMILY, ROUTE)
    edit_ok(r2, "delete", vrf_xpath("default", path))
    expect_paths("r1", 2, 1)
    expect_paths("r4", 0, 1)
    expect_paths("r5", 0, 1)
    edit_ok(r2, "merge", vrf_xpath("default", FAMILY), network)
    expect_paths("r1", 3, 0)
    expect_paths("r4", 1, 0)
    expect_paths("r5", 3, 0)
    no_summary("r1")


def test_session_lost():
    "r5 has the summary and loses its session: no path of r1 stays."
    summary("r5", True)
    expect_paths("r5", 3, 0)
    path = "/frr-bgp:bgp/neighbor[address='10.255.0.5']"
    edit_ok(get_topogen().gears["r1"], "delete", vrf_xpath("default", path))
    expect_paths("r5", 0, 0)
