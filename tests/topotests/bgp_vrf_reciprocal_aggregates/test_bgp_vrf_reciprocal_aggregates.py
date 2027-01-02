#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Two VRFs of r1 that import each other's routes, each with an aggregate, where
the loss of a session leads from an import back to the path it was made of.

vrf1 has the CE r2, which sends 10.30.1.0/24 with the MED 100 and 10.30.2.0/24
with the MED 0. Its aggregate 10.30.0.0/15 is summary-only and needs one MED,
so it suppresses nothing while both are there. vrf2 imports both, which make
its aggregate 10.30.0.0/16, and vrf1 imports that. When the session goes, the
two routes go one by one: the end of the last import in vrf2 takes the /16
away, vrf1 loses its import of it, and the aggregate of vrf1, now of one MED,
suppresses the route that is just being withdrawn. bgpd has to come out of it
with no import left, and import again when the session is back.
"""

import functools
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import edit_ok
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]

ROUTES = ["10.30.1.0/24", "10.30.2.0/24"]
BGP = "/frr-vrf:vrf[name='default']/frr-bgp:bgp"


def build_topo(tgen):
    "r1 and the CE r2 on s1."
    switch = tgen.add_switch("s1")
    for name in ["r1", "r2"]:
        switch.add_link(tgen.add_router(name))


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    for number, vrf in enumerate(["vrf1", "vrf2"], 11):
        r1.cmd_raises("ip link add %s type vrf table %d" % (vrf, number))
        r1.cmd_raises("ip link set %s up" % vrf)
    r1.cmd_raises("ip link set r1-eth0 master vrf1")
    for name, router in tgen.routers().items():
        router.load_frr_config(
            os.path.join(CWD, name, "frr.conf"), ["zebra", ("bgpd", "--model")]
        )
    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


def prefixes(vrf):
    "The prefixes that vrf of r1 has a path of, sorted."
    r1 = get_topogen().gears["r1"]
    out = r1.vtysh_cmd("show bgp vrf %s ipv4 unicast json" % vrf, isjson=True)
    return sorted(out["routes"]) if "routes" in out else None


def wait_for(vrf, expected):
    "The prefixes of vrf, once they are expected or the wait is over."
    _, result = topotest.run_and_expect(
        functools.partial(prefixes, vrf), expected, count=60, wait=1
    )
    return result


def assert_imported():
    "Both VRFs have the CE's routes and the /16 that vrf2 makes of them."
    expected = ["10.30.0.0/16"] + ROUTES
    assert wait_for("vrf2", expected) == expected, "vrf2 has not the CE's routes"
    assert wait_for("vrf1", expected) == expected, "vrf1 has not the summary of vrf2"


def test_imported():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    assert_imported()


def test_session_lost():
    "The CE takes the session down: no route is left, and bgpd runs."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    down = {"address": "10.0.0.1", "admin-state": "disable"}
    edit_ok(tgen.gears["r2"], "merge", BGP, {"frr-bgp:bgp": {"neighbor": [down]}})
    assert wait_for("vrf1", []) == [], "vrf1 keeps a route of the lost session"
    assert wait_for("vrf2", []) == [], "vrf2 keeps an import of the lost session"
    assert not tgen.routers_have_failure(), tgen.errors


def test_session_back():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    path = BGP + "/neighbor[address='10.0.0.1']/admin-state"
    edit_ok(tgen.gears["r2"], "delete", path)
    assert_imported()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
