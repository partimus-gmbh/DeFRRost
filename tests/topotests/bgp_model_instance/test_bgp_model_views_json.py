#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The name of a BGP view in the JSON of the classic shows.

r1 runs bgpd --model. The YANG takes a view name with a backslash, which
JSON escapes. The shows of all instances write each name as a key, the
show of a table writes it as vrfName: the output is JSON, with the name as
it is. A list key cannot hold a quote. The
other characters JSON escapes are in the unit test of %pSJ
(tests/lib/test_printfrr.c).
"""

import json

import pytest
from lib.mgmt_edit import edits_ok
from lib.topogen import Topogen
from munet.testing.util import retry

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

# the BGP of l3vpn default, the instance of the default VRF
BGP = "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp"
# the top of the model: the views and all-instances, never an instance
TOP = "/frr-bgp:bgp"
MODULE = "frr-bgp:bgp"
NAME = "q\\u"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def show_json(router, command):
    "The JSON of a show. Output that is no JSON fails the test."
    out = router.vtysh_cmd(command)
    try:
        return json.loads(out)
    except ValueError as error:
        raise AssertionError("%s: no JSON (%s):\n%s" % (command, error, out))


@retry(retry_timeout=30)
def wait_backend(router):
    out = router.vtysh_cmd("show mgmt backend-adapter all")
    return None if "bgpd" in out else "bgpd is no backend of mgmtd: %s" % out


@retry(retry_timeout=30)
def wait_view(router):
    out = router.vtysh_cmd("show bgp views")
    return None if "(AS65040)" in out else "no view with AS 65040: %s" % out


def test_bgpd_is_a_backend(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    assert wait_backend(tgen.gears["r1"]) is None


def test_a_view_with_a_backslash(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edits_ok(
        r1,
        [
            ("merge", BGP, {MODULE: {"autonomous-system": 65001}}),
            (
                "merge",
                TOP,
                {MODULE: {"view": [{"name": NAME, "autonomous-system": 65040}]}},
            ),
        ],
    )
    assert wait_view(r1) is None


# The shows of all instances, each with the name of every instance as a key.
ALL_INSTANCES = [
    "show ip bgp view all json",
    "show ip bgp view all summary json",
    "show bgp view all neighbors json",
    "show bgp view all nexthop json",
]


@pytest.mark.parametrize("command", ALL_INSTANCES)
def test_the_name_is_a_key_of_the_shows_of_all_instances(tgen, command):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    shown = show_json(r1, command)
    assert sorted(shown) == sorted(["default", NAME]), shown


def test_the_name_is_the_vrf_name_of_the_table(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    shown = show_json(r1, "show ip bgp view all json")
    assert shown[NAME].get("vrfName") == NAME, shown
    assert shown[NAME].get("localAS") == 65040, shown
