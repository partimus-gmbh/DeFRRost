#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The default VRF is the vrf named "default", no other: the YANG of
frr-vrf refuses the Linux VRF default for any other vrf entry and a
linux-vrf in vrf default. The refusal reads the tree alone, not what zebra announces.

r1 runs bgpd --model, the BGP of vrf default and the VRF red.

- A move of only the vrf leaf of the running tenant RED to default is
  refused. RED runs on in red, linked, with its AS and router-id, and
  zebra runs RED in red.
- A linux-vrf in vrf default is refused the same.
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
from lib.mgmt_edit import (
    config_loads_ok,
    edit_ok,
    edit_refused,
    edits_refused,
    vrf_edits,
    vrf_xpath,
    edits_ok,
    typed_merge,
)
from lib.topogen import Topogen
from tenant_lib import (
    BGP,
    backend,
    instance_is,
    vrf_entry,
    linked,
    make_vrf,
    wait_for,
)

VRF = "/frr-vrf:vrf"

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

# the error-messages of the musts on the vrf entry's vrf (frr-services.yang)
VRF_IS_DEFAULT = "The default VRF is the vrf named 'default'."
DEFAULT_TAKES_NO_VRF = (
    "The vrf named 'default' is the default VRF and takes no linux-vrf."
)


@pytest.fixture(scope="module")
def tgen(request):
    "r1 with bgpd --model and the VRF red."
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    make_vrf(tgen.gears["r1"], "red", 10, "10.0.1.1")
    tgen.gears["r1"].load_frr_config(extra_daemons=[("bgpd", "--model")])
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
            "show mgmt get-data %s json" % vrf_xpath("RED", "/oper-vrf")
        )
        entries = json.loads(out).get("frr-vrf:vrf", [])
        assert [e.get("oper-vrf") for e in entries] == ["red"], out

    return check


def test_the_tenant_runs(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    config_loads_ok(r1)
    wait_for(backend(r1), "bgpd is no backend of mgmtd")
    edits_ok(
        r1, [typed_merge(r1, "default", {"frr-bgp:bgp": {"autonomous-system": 65001}})]
    )
    wait_for(
        instance_is(r1, "default", {"as": 65001}),
        "the BGP of vrf default does not run in the default VRF",
    )
    edit_ok(
        r1,
        "merge",
        vrf_xpath("RED"),
        vrf_entry("RED", "red", {"autonomous-system": 65010, "router-id": "10.0.1.9"}),
    )
    wait_for(red_runs(r1), "RED does not run in red")


# the edits onto the default VRF and the refusal of each
ONTO_DEFAULT = (
    (vrf_entry("RED", "default"), VRF_IS_DEFAULT),
    (vrf_entry("default", "blue"), DEFAULT_TAKES_NO_VRF),
)


def refusals(r1):
    for data, message in ONTO_DEFAULT:
        edits_refused(
            r1,
            vrf_edits("merge", data),
            message,
            [VRF],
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
    for data, message in ONTO_DEFAULT:
        edits_refused(r1, vrf_edits("merge", data), message, [VRF])
    r1.net.startRouterDaemons(["bgpd"])
    config_loads_ok(r1)
    wait_for(backend(r1), "bgpd did not come back")
    wait_for(red_runs(r1), "the new bgpd does not run RED in red")


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
