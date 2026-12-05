#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The BGP of a tenant never
runs on the default VRF, whatever its name, and the rules of a tenant run
for a change of only its vrf leaf.

r1's zebra, mgmtd and bgpd (--model) run with --vrfdefaultname core: the
default VRF is called core. The YANG refuses only the name "default"; the
rules of frr-bgp refuse a tenant on the VRF of the process's default name
(bgpd/bgp_model_rules.c, in mgmtd and bgpd).

- A move of only the vrf leaf of the running tenant RED to core is
  refused: mgmtd runs the rules of frr-bgp for the vrf leaf of an l3vpn
  entry of frr-services (frr_bgp_cli_info.validate_on). RED runs on in red,
  linked, with its AS and router-id, and zebra runs RED in red.
- An l3vpn named core with BGP is refused the same.
- With bgpd stopped mgmtd refuses the same, and a bgpd started again takes
  mgmtd's running.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.mgmt_edit import config_loads_ok, edit_ok, edit_refused
from lib.topogen import Topogen
from tenant_lib import (
    BGP,
    SERVICES,
    backend,
    instance_is,
    l3vpn,
    linked,
    make_vrf,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

DEFAULT_NAME = "-o core"
ON_DEFAULT = (
    "VRF core: this is the default VRF, which runs the base instance: the BGP of "
    "a tenant needs a VRF of its own"
)


@pytest.fixture(scope="module")
def tgen(request):
    "r1 with the default VRF called core, bgpd --model, and the VRF red."
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    make_vrf(tgen.gears["r1"], "red", 10, "10.0.1.1")
    tgen.gears["r1"].load_frr_config(
        extra_daemons=[
            ("zebra", DEFAULT_NAME),
            ("mgmtd", DEFAULT_NAME),
            ("bgpd", "--model " + DEFAULT_NAME),
        ]
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def red_runs(router):
    "A check: RED runs in red, linked, with its AS and router-id."
    return instance_is(
        router, "red", linked(router, "red", routerId="10.0.1.9", **{"as": 65010})
    )


def red_unchanged(router):
    """For edit_refused(): RED runs on in red and zebra runs RED there. It
    asserts by itself."""

    def check():
        result = red_runs(router)()
        assert result is None, result
        out = router.vtysh_cmd(
            "show mgmt get-data %s/l3vpn[name='RED']/oper-vrf json" % SERVICES
        )
        entries = json.loads(out).get("frr-services:services", {}).get("l3vpn", [])
        assert [e.get("oper-vrf") for e in entries] == ["red"], out

    return check


def test_the_tenant_runs(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    config_loads_ok(r1)
    wait_for(backend(r1), "bgpd is no backend of mgmtd")
    edit_ok(r1, "merge", BGP, {"frr-bgp:bgp": {"autonomous-system": 65001}})
    edit_ok(
        r1,
        "merge",
        SERVICES,
        l3vpn("RED", "red", {"autonomous-system": 65010, "router-id": "10.0.1.9"}),
    )
    wait_for(red_runs(r1), "RED does not run in red")


def refusals(r1):
    edit_refused(
        r1,
        "merge",
        SERVICES,
        l3vpn("RED", "core"),
        "l3vpn RED: " + ON_DEFAULT,
        SERVICES,
        unchanged=red_unchanged(r1),
    )
    edit_refused(
        r1,
        "merge",
        SERVICES,
        l3vpn("core", bgp={"autonomous-system": 65011}),
        "l3vpn core: " + ON_DEFAULT,
        SERVICES,
        unchanged=red_unchanged(r1),
    )


def test_a_move_of_only_the_vrf_leaf_to_the_default_vrf(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    refusals(tgen.gears["r1"])


def test_the_same_refusals_while_bgpd_is_away(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    r1.net.killRouterDaemons(["bgpd"])
    wait_for(backend(r1, present=False), "bgpd did not stop")
    for data, name in (
        (l3vpn("RED", "core"), "RED"),
        (l3vpn("core", bgp={"autonomous-system": 65011}), "core"),
    ):
        edit_refused(
            r1, "merge", SERVICES, data, "l3vpn %s: %s" % (name, ON_DEFAULT), SERVICES
        )
    r1.net.startRouterDaemons(["bgpd"])
    config_loads_ok(r1)
    wait_for(backend(r1), "bgpd did not come back")
    wait_for(red_runs(r1), "the new bgpd does not run RED in red")


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
