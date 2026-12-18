#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
zebra does not take a VRF device's table where the table is the main table
of the default VRF or the table of another VRF: the VRF stays down, with
the reason in show vrf (text and JSON) and one line in zebra's log, and
comes up without a restart once its table is free.

Topology tenant_af/ (tenant_af_lib.py), with the VRF mainvrf on table 254
made before r1's daemons start. The base instance redistributes connected
and static:

- mainvrf stays down, the default VRF's connected route of r1-eth0 and its
  static route are the base instance's paths, the static one reaches r2,
  and the address of mainvrf's dummy interface is no route of anyone;
- mainvrf made again on table 30 comes up with its connected route, and
  the default VRF's routes stay as they were;
- of two VRF devices on one table the first keeps it, the second stays
  down, and the second comes up with its connected route once the first
  goes.

The tests run in order and each starts from the state the one before left.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import static_model
from lib.mgmt_edit import config, edit_ok
from tenant_af_lib import bgp_has, start, up, vtysh_json
from tenant_lib import BGP, delete_vrf, make_vrf, wait_for

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd, pytest.mark.staticd]

# the VRF on the main table: its table and the address of its dummy
# interface, whose connected route is mainvrf's
MAIN_VRF = {"mainvrf": (254, "10.0.9.1")}
MAIN_CONNECTED = "10.0.9.1/32"
# the free table mainvrf is made on again
FREE_TABLE = 30
# the connected route of r1-eth0 and a static route of the default VRF
CONNECTED = "192.0.2.0/24"
STATIC = "10.43.0.0/24"
# two VRF devices on one table, made while zebra runs: name to address
TWIN_TABLE = 40
FIRST = ("first", "10.0.11.1")
SECOND = ("second", "10.0.12.1")

MAIN_REASON = "table 254 is the main table of the default VRF"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request, MAIN_VRF)
    yield tgen
    tgen.stop_topology()


def zebra_log(router):
    return router.run("cat %s/zebra.log" % router.gearlogdir)


def vrf_is(router, name, want):
    """A check: zebra's entry of the VRF name in show vrf json has the
    values of want; a key of want with the value None is absent."""

    def check():
        out = vtysh_json(router, "show vrf json")
        if out is None:
            return "zebra did not answer show vrf json"
        if name not in out:
            return "show vrf json has no VRF %s: %s" % (name, out)
        got = out[name]
        for key, value in want.items():
            if value is None and key in got:
                return "VRF %s: %s where no %s was due" % (name, got, key)
            if value is not None and got.get(key) != value:
                return "VRF %s: %s where %s was due" % (name, got, want)
        return None

    return check


def refused(table, reason):
    "The show vrf json values of a VRF that stays down for its table."
    return {
        "active": False,
        "table": None,
        "refusedTable": table,
        "refusal": reason,
    }


def taken(table):
    "The show vrf json values of a VRF that runs on its table."
    return {"active": True, "table": table, "refusedTable": None, "refusal": None}


def connected_routes(router, vrf, want):
    """A check: of the prefixes of want (prefix: True or False), zebra's
    table of the VRF vrf has a selected connected route of exactly those
    that are True."""

    def check():
        out = vtysh_json(router, "show ip route vrf %s connected json" % vrf)
        if out is None:
            return "zebra did not answer for the VRF %s" % vrf
        got = {
            prefix: any(
                route.get("protocol") == "connected" and route.get("selected")
                for route in out.get(prefix, [])
            )
            for prefix in want
        }
        if got == want:
            return None
        return "VRF %s: connected routes %s where %s was due" % (vrf, got, want)

    return check


def logged(router, line):
    "A check: zebra's log has line."

    def check():
        if line in zebra_log(router):
            return None
        return "zebra's log has no line %r" % line

    return check


def test_the_instances_run(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    up(tgen)


def test_a_vrf_on_the_main_table_stays_down(tgen):
    """mainvrf, made on table 254 before zebra started, stays down: show
    vrf says why in JSON and in text, and zebra logged it once."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    wait_for(vrf_is(r1, "mainvrf", refused(254, MAIN_REASON)), "mainvrf")
    text = r1.vtysh_cmd("show vrf")
    assert "vrf mainvrf inactive (%s)" % MAIN_REASON in text, text
    wait_for(logged(r1, "stays down: %s" % MAIN_REASON), "the refusal's log line")
    assert zebra_log(r1).count("stays down: %s" % MAIN_REASON) == 1, zebra_log(r1)


def test_the_default_vrf_routes_of_the_main_table(tgen):
    """The base instance redistributes connected and static: it has the
    default VRF's connected and static routes, not the address of
    mainvrf's dummy interface, and r2 has the static one."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    static_model.config(r1, "configure terminal\nip route %s blackhole\n" % STATIC)
    edit_ok(
        r1,
        "merge",
        BGP,
        {
            "frr-bgp:bgp": {
                "address-family": {
                    "ipv4-unicast": {
                        "redistribute": [
                            {"protocol": "connected"},
                            {"protocol": "static"},
                        ]
                    }
                }
            }
        },
    )
    wait_for(
        bgp_has(r1, None, {CONNECTED: [0], STATIC: [0], MAIN_CONNECTED: None}),
        "the base instance's routes of the main table",
    )
    wait_for(bgp_has(r2, None, {STATIC: [0]}), "the static route at r2")


def test_the_vrf_comes_up_on_a_free_table(tgen):
    """mainvrf made again on a free table comes up with its connected
    route, the default VRF's routes stay the base instance's."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    delete_vrf(r1, "mainvrf")
    make_vrf(r1, "mainvrf", FREE_TABLE, MAIN_VRF["mainvrf"][1])
    wait_for(vrf_is(r1, "mainvrf", taken(FREE_TABLE)), "mainvrf on a free table")
    wait_for(
        connected_routes(r1, "mainvrf", {MAIN_CONNECTED: True}),
        "mainvrf's connected route",
    )
    wait_for(
        bgp_has(r1, None, {CONNECTED: [0], STATIC: [0], MAIN_CONNECTED: None}),
        "the base instance's routes after mainvrf came up",
    )
    wait_for(bgp_has(r2, None, {STATIC: [0]}), "the static route at r2")


def test_the_first_of_two_vrfs_on_one_table_keeps_it(tgen):
    """first takes table 40, second on the same table stays down with
    first named as the table's owner, first keeps its connected route and
    gets none of second's."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    make_vrf(r1, FIRST[0], TWIN_TABLE, FIRST[1])
    wait_for(vrf_is(r1, FIRST[0], taken(TWIN_TABLE)), "first on its table")
    make_vrf(r1, SECOND[0], TWIN_TABLE, SECOND[1])
    reason = "table %d is the table of VRF %s" % (TWIN_TABLE, FIRST[0])
    wait_for(vrf_is(r1, SECOND[0], refused(TWIN_TABLE, reason)), "second")
    wait_for(logged(r1, "stays down: %s" % reason), "the refusal's log line")
    wait_for(
        connected_routes(
            r1, FIRST[0], {FIRST[1] + "/32": True, SECOND[1] + "/32": False}
        ),
        "first's connected routes",
    )
    wait_for(vrf_is(r1, FIRST[0], taken(TWIN_TABLE)), "first keeps its table")


def test_the_second_takes_the_table_when_the_first_goes(tgen):
    """first goes: second comes up on the table with its connected route,
    without a restart."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    delete_vrf(r1, FIRST[0])
    wait_for(vrf_is(r1, SECOND[0], taken(TWIN_TABLE)), "second on the table")
    wait_for(
        connected_routes(r1, SECOND[0], {SECOND[1] + "/32": True}),
        "second's connected route",
    )


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
