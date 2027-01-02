#!/usr/bin/env python
# SPDX-License-Identifier: ISC

# Copyright 2022 6WIND S.A.
# Copyright 2023 6WIND S.A.
# François Dumontet <francois.dumontet@6wind.com>
#


"""
test_bgp_color_extcommunity.py: Test the FRR BGP color extented
community feature
"""

import os
import sys
import json
import functools
import pytest

# Save the Current Working Directory to find configuration files.
CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
# Import topogen and topotest helpers
from lib import topotest
from lib.policy_statements import (
    POLICY,
    ROOT,
    found,
    listed,
    policy,
    running,
    written,
)
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger
from lib.mgmt_edit import edit_ok

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]


def build_topo(tgen):
    "Build function"

    for routern in range(1, 3):
        tgen.add_router("r{}".format(routern))

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])


def setup_module(mod):
    "Sets up the pytest environment"

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    logger.info("setup_module")

    router_list = tgen.routers()

    for rname, router in router_list.items():
        router.load_frr_config(
            os.path.join(CWD, "{}/frr.conf".format(rname)),
            daemons=["zebra", ("bgpd", "--model")],
        )

    # Initialize all routers.
    tgen.start_router()


def teardown_module(_mod):
    "Teardown the pytest environment"
    tgen = get_topogen()
    tgen.stop_topology()


def test_bgp_color_extended_communities():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    def _bgp_converge():
        output = json.loads(r1.vtysh_cmd("show bgp summary json"))
        expected = {
            "ipv4Unicast": {
                "peers": {
                    "192.168.1.2": {
                        "pfxSnt": 1,
                        "state": "Established",
                    },
                }
            }
        }
        return topotest.json_cmp(output, expected)

    test_func = functools.partial(_bgp_converge)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "Failed announcing 10.10.10.10/32 to r2"

    def _bgp_check_route(router, exists):
        output = json.loads(router.vtysh_cmd("show bgp ipv4 unicast 10.10.10.10 json"))
        if exists:
            expected = {
                "prefix": "10.10.10.0/24",
                "paths": [
                    {
                        "valid": True,
                        "extendedCommunity": {
                            "string": "RT:80:987 Color:01:100 Color:01:200 Color:01:55555"
                        },
                    }
                ],
            }
        else:
            expected = {}
        return topotest.json_cmp(output, expected)

    test_func = functools.partial(_bgp_check_route, r2, True)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert (
        result is None
    ), "10.10.10.0/24 ext community is correctly not installed, but SHOULD be"


COLORS = "extended-community-list"


def color_list(name, co_bits, value):
    "The list of one color. The word color says 00 as its bits, others are raw."
    if not co_bits:
        return listed(COLORS, name, color=[value])
    octets = "0x%04x%08x" % (co_bits << 14, value)
    raw = {"type": "0x03", "sub-type": "0x0b", "value": [octets]}
    return listed(COLORS, name, raw=[raw])


def test_bgp_color_extcommunity_list_config_roundtrip():
    "a color list keeps its Color-Only bits from mgmtd to bgpd and back"
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    edit_ok(
        r1,
        "merge",
        ROOT,
        policy(color_list("COLOR1", 0, 100), color_list("COLOR2", 3, 55555)),
    )

    def _held(name):
        "What bgpd shows of the list, its name left out."
        out = r1.vtysh_cmd("show bgp extcommunity-list {} detail".format(name))
        assert name in out, "bgpd does not hold {}: {}".format(name, out)
        return out.replace(name, "LIST")

    # 11 are the first two bits of a color's flags, 55555 is 0xd903
    for name, value in (
        ("COLOR1", "color 100"),
        ("COLOR2", "raw 0x03 0x0b 0xc0000000d903"),
    ):
        assert value in _held(name), "bgpd holds {} as {}".format(name, _held(name))

    # mgmtd's running data of a list, given back under a new name, makes
    # the same list in bgpd
    tree = running(r1)
    for name in ("COLOR1", "COLOR2"):
        got = found(tree, COLORS, name)
        assert got is not None, "running data of {}: {}".format(name, tree)
        again = dict(got, name="RT_{}".format(name))
        edit_ok(r1, "merge", ROOT, {POLICY: {COLORS: [again]}})
        assert _held(again["name"]) == _held(name)


def _r2_route_is(router, there):
    output = json.loads(router.vtysh_cmd("show bgp ipv4 unicast 10.10.10.0/24 json"))
    if not there:
        return None if "paths" not in output else output
    return topotest.json_cmp(output, {"prefix": "10.10.10.0/24", "paths": [{}]})


def test_bgp_color_extcommunity_list_matches_its_color_only_bits():
    "r2 takes the route only while its list's color has the route's bits"
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]

    # the color of the list changes in one commit
    for co_bits, there in ((0, False), (1, True), (2, False), (1, True)):
        edit_ok(r2, *written(color_list("COLOR_IN", co_bits, 100)))
        test_func = functools.partial(_r2_route_is, r2, there)
        _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
        assert result is None, "color {:02b}:100: r2 {} 10.10.10.0/24".format(
            co_bits, "lacks" if there else "still has"
        )


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
