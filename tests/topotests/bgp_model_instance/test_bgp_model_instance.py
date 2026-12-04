#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The base BGP instance through the model.

r1 runs bgpd in model mode (bgpd --model): the instance is made and ended
by a commit of /frr-bgp:bgp, the classic `router bgp` is no command there
and bgpd writes no BGP text. r2 runs bgpd as before: the classic command
makes the instance and the running configuration shows it.
"""

import json

import pytest
from lib.mgmt_edit import config, edit_ok, edit_refused, vtysh_lines
from lib.topogen import Topogen
from munet.testing.util import retry

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

BGP = "/frr-bgp:bgp"
MODULE = "frr-bgp:bgp"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.gears["r2"].load_frr_config(extra_daemons=["bgpd"])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def local_as(router):
    "The AS of the base instance of router, None when it has none."
    try:
        return json.loads(router.vtysh_cmd("show ip bgp json")).get("localAS")
    except ValueError:
        return None


@retry(retry_timeout=30)
def wait_local_as(router, want):
    got = local_as(router)
    return None if got == want else "AS %s where %s was due" % (got, want)


@retry(retry_timeout=30)
def wait_backend(router):
    out = router.vtysh_cmd("show mgmt backend-adapter all")
    return None if "bgpd" in out else "bgpd is no backend of mgmtd: %s" % out


def test_bgpd_is_a_backend_in_model_mode(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    assert wait_backend(tgen.gears["r1"]) is None
    assert "bgpd" not in tgen.gears["r2"].vtysh_cmd("show mgmt backend-adapter all")


def test_the_classic_command_is_none_in_model_mode(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    _, out = vtysh_lines(r1, ["configure terminal", "router bgp 65001"])
    assert "Unknown command" in out, out
    assert local_as(r1) is None


def test_the_model_makes_the_instance(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_ok(r1, "merge", BGP, {MODULE: {"autonomous-system": 65001}})
    assert wait_local_as(r1, 65001) is None
    assert "router bgp" not in r1.vtysh_cmd("show running-config")


def test_another_as_is_refused_while_the_instance_runs(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_refused(
        r1,
        "merge",
        BGP,
        {MODULE: {"autonomous-system": 65002}},
        "The base instance runs with AS 65001",
        BGP,
        unchanged=lambda: wait_local_as(r1, 65001) is None,
    )
    assert local_as(r1) == 65001


def test_the_model_ends_the_instance_and_makes_another(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_ok(r1, "delete", BGP + "/autonomous-system")
    assert wait_local_as(r1, None) is None
    edit_ok(r1, "merge", BGP, {MODULE: {"autonomous-system": 65002}})
    assert wait_local_as(r1, 65002) is None


def test_the_classic_mode_is_as_before(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r2 = tgen.gears["r2"]
    config(r2, "configure terminal\nrouter bgp 65010\n")
    assert wait_local_as(r2, 65010) is None
    assert "router bgp 65010" in r2.vtysh_cmd("show running-config")
