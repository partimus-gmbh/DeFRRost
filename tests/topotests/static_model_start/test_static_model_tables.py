#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
An explicit table of frr-static equal to the default VRF's own table, or
to the table of another VRF, is held inactive with its reason, also when
the VRF takes the table over from an installed route of the same prefix.

r1 and r2 share s1 (10.0.1.0/24) and s2 (10.0.2.0/24).
"""

import os
import time

import pytest
from lib import topotest
from lib.mgmt_edit import edit_ok, edits_ok
from lib.static_model import rib_static, static_reasons
from lib.topogen import Topogen

pytestmark = [pytest.mark.mgmtd, pytest.mark.staticd]

CWD = os.path.dirname(os.path.realpath(__file__))

SERVICES = "/frr-services:services"
ROUTES = SERVICES + "/l3vpn[name='default']/frr-static:static-routes"


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1", "r2"), "s2": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    for name in ("r1", "r2"):
        tgen.gears[name].load_frr_config(
            os.path.join(CWD, "tables/%s.conf" % name),
            daemons=["zebra", "staticd"] if name == "r1" else ["zebra"],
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
        if want is True:
            return None if got else got
        return None if got == want else got

    _, result = topotest.run_and_expect(test, None, count=40, wait=0.5)
    assert result is None, "%s: got %r" % (what, result)


def all_inactive_with_a_reason(node, prefix, table):
    """Whether every next hop of the route of prefix in table is inactive
    with a reason in show static routes json."""
    paths = static_reasons(node, prefix, table=table) or {}
    reasons = [r for rs in paths.values() for r in rs]
    return bool(reasons) and all(reasons) and "inactive" not in reasons


def set_static(node, tables):
    "The static routes of the default l3vpn become tables, in one commit."
    if tables:
        tree = {"frr-static:static-routes": {"table": tables}}
        edits_ok(node, [("replace", ROUTES, tree)])
    else:
        edits_ok(node, [("remove", ROUTES, None)])


def test_table_of_the_default_vrf(tgen):
    """A route in the explicit table 254, the default VRF's own table, is
    held inactive with its reason, nothing of it in zebra."""
    r1 = tgen.gears["r1"]
    p = "10.63.0.0/16"
    set_static(r1, [{"id": 254, "route": [{"prefix": p, "blackhole": {}}]}])
    expect(
        "its reason in show static routes",
        lambda: all_inactive_with_a_reason(r1, p, table=254),
        True,
    )
    expect("not in zebra's main table", lambda: rib_static(r1, p), [])
    expect("not in zebra's table 254", lambda: rib_static(r1, p, table=254), [])
    set_static(r1, [])


def test_table_of_another_vrf(tgen):
    """A route in the explicit table 10, the table of VRF red, is held
    inactive with its reason, nothing of it in red."""
    r1 = tgen.gears["r1"]
    p = "10.64.0.0/16"
    r1.cmd_raises("ip link add red type vrf table 10 && ip link set red up")
    try:
        expect(
            "zebra knows red",
            lambda: "red" in (r1.vtysh_cmd("show vrf") or ""),
            True,
        )
        set_static(r1, [{"id": 10, "route": [{"prefix": p, "blackhole": {}}]}])
        expect(
            "its reason in show static routes",
            lambda: all_inactive_with_a_reason(r1, p, table=10),
            True,
        )
        expect("not in red", lambda: rib_static(r1, p, vrf="red"), [])
        set_static(r1, [])
    finally:
        r1.run("ip link del red")


def kernel_has(node, prefix, table):
    "Whether the kernel's table holds a route of prefix."
    return prefix in node.run("ip -4 route show table %d %s" % (table, prefix))


def put_two_l3vpns(node, prefix):
    """The default l3vpn with a blackhole of prefix in the explicit table
    10 and tag 1, the l3vpn blue in VRF blue with a blackhole of prefix at
    the same distance and metric and tag 2: one commit."""
    tree = {
        "frr-services:services": {
            "l3vpn": [
                {
                    "name": "default",
                    "frr-static:static-routes": {
                        "table": [
                            {
                                "id": 10,
                                "route": [{"prefix": prefix, "blackhole": {"tag": 1}}],
                            }
                        ]
                    },
                },
                {
                    "name": "blue",
                    "vrf": "blue",
                    "frr-static:static-routes": {
                        "route": [{"prefix": prefix, "blackhole": {"tag": 2}}]
                    },
                },
            ]
        }
    }
    edits_ok(node, [("replace", SERVICES, tree)])


def stays(what, func, want, seconds=3):
    "func answers want now and for seconds."
    for _ in range(seconds * 2):
        got = func()
        assert got == want, "%s: got %r" % (what, got)
        time.sleep(0.5)


def test_a_vrf_takes_the_table_of_an_explicit_route(tgen):
    """The default VRF's route in the explicit table 10 is installed. VRF
    blue is made on table 10, its l3vpn has a route of the same prefix,
    distance and metric, which zebra keeps as one route with the explicit
    one: blue's route ends in zebra and in the kernel's table 10 and stays,
    the explicit route is held inactive with its reason. blue deleted: the
    explicit route is installed in table 10 again."""
    r1 = tgen.gears["r1"]
    p = "10.65.0.0/16"
    put_two_l3vpns(r1, p)
    expect(
        "the explicit route in zebra's table 10",
        lambda: rib_static(r1, p, table=10),
        [(1, ["blackhole"])],
    )
    expect("the explicit route in the kernel", lambda: kernel_has(r1, p, 10), True)
    try:
        r1.cmd_raises("ip link add blue type vrf table 10 && ip link set blue up")
        expect(
            "blue's route in zebra",
            lambda: rib_static(r1, p, vrf="blue"),
            [(1, ["blackhole"])],
        )
        stays(
            "blue's route in zebra",
            lambda: rib_static(r1, p, vrf="blue"),
            [(1, ["blackhole"])],
        )
        assert kernel_has(r1, p, 10)
        expect(
            "the explicit route's reason in show static routes",
            lambda: all_inactive_with_a_reason(r1, p, table=10),
            True,
        )
    finally:
        r1.run("ip link del blue")
    expect(
        "the explicit route in zebra's table 10 again",
        lambda: rib_static(r1, p, table=10),
        [(1, ["blackhole"])],
    )
    expect(
        "the explicit route in the kernel again", lambda: kernel_has(r1, p, 10), True
    )
    edit_ok(r1, "delete", SERVICES)


if __name__ == "__main__":
    import sys

    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
