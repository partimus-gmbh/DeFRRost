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
import re
import time

import pytest
from lib import topotest
from lib.mgmt_edit import edit_ok, edits_ok, vrf_edits, vrf_entries, vrf_list_edits
from lib.static_model import rib_static, static_reasons
from lib.topogen import Topogen

pytestmark = [pytest.mark.mgmtd, pytest.mark.staticd]

CWD = os.path.dirname(os.path.realpath(__file__))

VRF = "/frr-vrf:vrf"
ROUTES = "/frr-vrf:vrf[name='default']/frr-static:static-routes"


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
        met = bool(got) if want is True else got == want
        # in a tuple: an answer None is not the None of a test that passes
        return None if met else (got,)

    _, result = topotest.run_and_expect(test, None, count=40, wait=0.5)
    assert result is None, "%s: got %r" % (what, result)


def expect_reason(node, prefix, table, owner):
    """The one next hop of the route of prefix in table is inactive, and both
    forms of show static routes say that the table is owner's."""
    why = "table %d is the table of %s" % (table, owner)
    expect(
        "the reason of %s in show static routes json" % prefix,
        lambda: static_reasons(node, prefix, table=table),
        {1: [why]},
    )
    assert "inactive reason: %s\n" % why in node.vtysh_cmd("show static routes")


def set_static(node, tables):
    "The static routes of the vrf entry default become tables, in one commit."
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
    expect_reason(r1, p, 254, "the default VRF")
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
        expect_reason(r1, p, 10, "VRF red")
        expect("not in red", lambda: rib_static(r1, p, vrf="red"), [])
        set_static(r1, [])
    finally:
        r1.run("ip link del red")


def kernel_has(node, prefix, table):
    "Whether the kernel's table holds a route of prefix."
    return prefix in node.run("ip -4 route show table %d %s" % (table, prefix))


def put_two_vrfs(node, prefix):
    """The vrf entry default with a blackhole of prefix in the explicit table
    10 and tag 1, the vrf entry blue in VRF blue with a blackhole of prefix at
    the same distance and metric and tag 2: one commit."""
    tree = {
        "frr-vrf:vrf": [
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
                "linux-vrf": "blue",
                "frr-static:static-routes": {
                    "route": [{"prefix": prefix, "blackhole": {"tag": 2}}]
                },
            },
        ]
    }
    edits_ok(node, vrf_edits("replace", tree))


def stays(what, func, want, seconds=3):
    "func answers want now and for seconds."
    for _ in range(seconds * 2):
        got = func()
        assert got == want, "%s: got %r" % (what, got)
        time.sleep(0.5)


def test_a_vrf_takes_the_table_of_an_explicit_route(tgen):
    """The default VRF's route in the explicit table 10 is installed. VRF
    blue is made on table 10, its vrf entry has a route of the same prefix,
    distance and metric, which zebra keeps as one route with the explicit
    one: blue's route ends in zebra and in the kernel's table 10 and stays,
    the explicit route is held inactive with its reason. blue deleted: the
    explicit route is installed in table 10 again."""
    r1 = tgen.gears["r1"]
    p = "10.65.0.0/16"
    put_two_vrfs(r1, p)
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
        expect_reason(r1, p, 10, "VRF blue")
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
    edits_ok(r1, vrf_list_edits(vrf_entries(r1), []))


def test_a_vrf_without_routes_takes_the_table(tgen):
    """Routes by gateways of the default VRF are installed in table 100. VRF
    RED is made on it and has no route of its own: they leave the kernel, are
    not in RED, and say why. RED deleted: they are installed again, without a
    reason."""
    r1 = tgen.gears["r1"]
    gateways = {"10.77.0.0/24": "10.0.1.2", "2001:db8:77::/64": "2001:db8:1::2"}

    def kernel(prefix):
        "The gateway of the route in the kernel's table 100, None without one"
        family = "-6" if ":" in prefix else "-4"
        out = r1.cmd("ip %s route show table 100 %s" % (family, prefix))
        found = re.search(r"via (\S+) ", out)
        return found.group(1) if found else None

    def are_installed(when):
        for prefix, gateway in gateways.items():
            what = "%s, %s" % (prefix, when)
            expect("%s: kernel" % what, lambda: kernel(prefix), gateway)
            expect(
                "%s: no reason" % what,
                lambda: static_reasons(r1, prefix, table=100),
                {1: [""]},
            )

    routes = [
        {"prefix": prefix, "gateway": [{"address": gateway}]}
        for prefix, gateway in gateways.items()
    ]
    set_static(r1, [{"id": 100, "route": routes}])
    are_installed("before RED")
    try:
        r1.cmd_raises("ip link add RED type vrf table 100 && ip link set RED up")
        for prefix in gateways:
            expect_reason(r1, prefix, 100, "VRF RED")
            expect("%s: kernel" % prefix, lambda: kernel(prefix), None)
            expect("not in RED", lambda: rib_static(r1, prefix, vrf="RED"), [])
    finally:
        r1.run("ip link del RED")
    are_installed("RED is gone")
    set_static(r1, [])


if __name__ == "__main__":
    import sys

    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
