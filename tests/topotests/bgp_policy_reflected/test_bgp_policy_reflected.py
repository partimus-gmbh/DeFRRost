#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What an export policy does to a route that a route reflector sends on.

    r2 --- r1, the reflector --- r3, all in AS 65001

r1 sets a metric on the way out to r3. apply-outbound-set-actions says whether
that counts for the route of r2 as well: unset and true it does, false keeps the
attributes of a reflected route (RFC 4456, 8). The route of r1 itself has the
metric at any time.
"""

import functools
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

POLICY = "/frr-policy:policy"
ENTRY = POLICY + "/policy-statement[name='%s']/entry[name='%s']"
BGP = vrf_xpath("default", "/frr-bgp:bgp")
LEAF = BGP + "/route-reflection/apply-outbound-set-actions"
OWN, REFLECTED = "10.1.0.0/24", "10.20.0.0/24"


def build_topo(tgen):
    "r1 between r2 and r3."
    for name in ("r1", "r2", "r3"):
        tgen.add_router(name)
    for name in ("r2", "r3"):
        switch = tgen.add_switch("s" + name)
        switch.add_link(tgen.gears["r1"])
        switch.add_link(tgen.gears[name])


def setup_module(mod):
    "Set up the topology."
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        router.load_frr_config(os.path.join(CWD, "%s/frr.conf" % name))
    tgen.start_router()


def teardown_module():
    "Tear the topology down."
    get_topogen().stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure():
    "A router that failed ends the module."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


def routes(router, command="show bgp ipv4 unicast json"):
    "The prefixes with the metric and the local preference of the first path."
    table = get_topogen().gears[router].vtysh_cmd(command, isjson=True)
    found = {}
    for prefix, paths in table.get("routes", {}).items():
        found[prefix] = (paths[0].get("metric"), paths[0].get("locPrf"))
    return found


def expect(read, want, what):
    """read() has each prefix of want: with these values, or (None) not at all.
    What want does not name is not looked at."""

    def differs():
        have = read()
        wrong = {
            prefix: have.get(prefix)
            for prefix, value in want.items()
            if have.get(prefix) != value
        }
        return wrong or None

    _, result = topotest.run_and_expect(differs, None, count=60, wait=1)
    assert result is None, "%s: has %s, want %s" % (what, result, want)


def metrics(router):
    "The metric of each route."
    return {prefix: value[0] for prefix, value in routes(router).items()}


def expect_metrics(router, want, what):
    "The routes of router have these metrics, None for no route."
    expect(functools.partial(metrics, router), want, "%s at %s" % (what, router))


def test_unset():
    "The policy changes the reflected route."
    expect_metrics("r3", {OWN: 22, REFLECTED: 22}, "unset")


def test_false():
    "The reflected route keeps its attributes."
    r1 = get_topogen().gears["r1"]
    edit_ok(r1, "replace", LEAF, {"frr-bgp:apply-outbound-set-actions": False})
    expect_metrics("r3", {OWN: 22, REFLECTED: 0}, "false")


def test_true():
    "As without the leaf."
    r1 = get_topogen().gears["r1"]
    edit_ok(r1, "replace", LEAF, {"frr-bgp:apply-outbound-set-actions": True})
    expect_metrics("r3", {OWN: 22, REFLECTED: 22}, "true")
    edit_ok(r1, "replace", LEAF, {"frr-bgp:apply-outbound-set-actions": False})
    expect_metrics("r3", {REFLECTED: 0}, "false again")
    edit_ok(r1, "delete", LEAF)
    expect_metrics("r3", {OWN: 22, REFLECTED: 22}, "unset again")


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
