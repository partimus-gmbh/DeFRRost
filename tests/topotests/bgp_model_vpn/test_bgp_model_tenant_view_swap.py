#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A view takes the name
of a tenant's VRF in the commit that ends the tenant. bgpd validates the
view against the tree of the candidate, not against the tenant instance
that runs until the apply: the apply ends the departing tenants before it
makes the views (bgpd/bgp_model.c, bgp_model_tree_apply_held()).

r1 runs bgpd --model with a base instance (AS 65001). The VRF blue has no
Linux device: the tenant waits unlinked, and no VRF of bgpd takes the name.

- A service removed and a view of its VRF's name made in one commit: the
  commit is taken, the instance of the VRF ends, the view runs.
- The view removed and a tenant on the VRF of its name made in one commit
  (the other direction, which the apply order allows already).
- A service that moves to another VRF and a view of the old VRF's name in
  one commit: the move ends the instance of the old VRF too.
- The control: a view named after the VRF of a service that stays is
  refused (the YANG's rule, mgmtd refuses it before bgpd).
- The state of the live commits is the one of a restart of bgpd and of a
  cold start of r1.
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
    vrf_xpath,
    vtysh_lines,
    vtysh_ok,
    edits_ok,
    typed_merge,
)
from lib.topogen import Topogen
from tenant_lib import (
    BGP,
    TOP,
    NO_PEERS,
    UNLINKED,
    backend,
    blocks,
    cold_start,
    instance_is,
    vrf_entry,
    restart_bgpd,
    vrfs,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

L3VPN = "/frr-vrf:vrf[name='%s']"
VIEW = TOP + "/view[name='%s']"
# the error-message of the view's name in yang/frr-bgp.yang
NO_VIEW_NAME = "The name of a vrf or of its Linux VRF is no view name."


@pytest.fixture(scope="module")
def tgen(request):
    "r1 with bgpd --model, no VRF device."
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def view_as(name, number):
    "The merge data of the view name with AS number."
    return {"frr-bgp:bgp": {"view": [{"name": name, "autonomous-system": number}]}}


def one_commit(router, edits):
    """The edits (op, xpath, data) in one commit of the MD-CLI: it must
    succeed."""
    lines = ["/!md-cli", "edit-config exclusive"]
    for op, xpath, data in edits:
        line = "edit %s %s" % (op, xpath)
        if data is not None:
            line += " " + json.dumps(data, separators=(",", ":"))
        lines.append(line)
    lines += ["commit", "quit-config"]
    status, out = vtysh_lines(router, lines)
    vtysh_ok(router, "commit of %s" % (edits,), status, out)
    assert "error" not in out.lower(), out


def view_runs(router, name, number):
    "A check: bgpd runs the view name with AS number."

    def check():
        got = blocks(router).get("view %s" % name)
        want = "router bgp %d view %s" % (number, name)
        if got and got[0] == want:
            return None
        return "bgpd does not run %s: %s" % (want, got)

    return check


def no_view(router, name):
    "A check: bgpd runs no view name."

    def check():
        got = blocks(router).get("view %s" % name)
        return None if got is None else "bgpd runs the view %s: %s" % (name, got)

    return check


def running(router):
    """What bgpd runs: its instances of VRFs (None: no list printed) and its
    state text by instance."""
    instances = vrfs(router)
    return {
        "vrfs": instances
        and {
            name: {"as": got.get("as"), "vrfId": got.get("vrfId")}
            for name, got in instances.items()
        },
        "blocks": blocks(router),
    }


def same_running(router, want):
    def check():
        got = running(router)
        return None if got == want else "%s where %s was due" % (got, want)

    return check


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    config_loads_ok(r1)
    wait_for(backend(r1), "bgpd is no backend of mgmtd")
    edits_ok(
        r1, [typed_merge(r1, "default", {"frr-bgp:bgp": {"autonomous-system": 65001}})]
    )


def test_the_tenant_waits_unlinked(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_ok(
        r1,
        "merge",
        vrf_xpath("OLD"),
        vrf_entry("OLD", "blue", {"autonomous-system": 65010}),
    )
    wait_for(
        instance_is(r1, "blue", {"as": 65010, "vrfId": UNLINKED}),
        "the tenant OLD waits for blue",
    )


def test_a_view_of_a_staying_tenants_vrf_is_refused(tgen):
    "The control: the tenant stays, its VRF's name is no view name."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    def unchanged():
        assert no_view(r1, "blue")() is None, blocks(r1)
        assert instance_is(r1, "blue", {"as": 65010})() is None, vrfs(r1)

    edit_refused(r1, "merge", TOP, view_as("blue", 65010), NO_VIEW_NAME, TOP, unchanged)


def test_a_tenant_becomes_a_view_in_one_commit(tgen):
    """The service removed and the view blue with the tenant's AS made in
    one commit: taken, the instance of blue ends, the view runs."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    one_commit(
        r1,
        [
            ("remove", L3VPN % "OLD", None),
            ("merge", TOP, view_as("blue", 65010)),
        ],
    )
    wait_for(instance_is(r1, "blue", None), "the instance of blue stayed")
    wait_for(view_runs(r1, "blue", 65010), "the view blue")


def test_a_view_becomes_a_tenant_in_one_commit(tgen):
    """The other direction: the view removed and a tenant on the VRF of its
    name made in one commit."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    one_commit(
        r1,
        [
            ("remove", VIEW % "blue", None),
            (
                "merge",
                vrf_xpath("NEW"),
                vrf_entry("NEW", "blue", {"autonomous-system": 65020}),
            ),
        ],
    )
    wait_for(no_view(r1, "blue"), "the view blue stayed")
    wait_for(
        instance_is(r1, "blue", {"as": 65020, "vrfId": UNLINKED}),
        "the tenant NEW on blue",
    )


def test_a_tenant_moves_and_a_view_takes_its_old_vrf(tgen):
    """NEW moves from blue to green, the view blue is made in the same
    commit: the move ends the instance of blue, the view runs."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    one_commit(
        r1,
        [
            ("merge", vrf_xpath("NEW"), vrf_entry("NEW", "green")),
            ("merge", TOP, view_as("blue", 65030)),
        ],
    )
    wait_for(instance_is(r1, "blue", None), "the instance of blue stayed")
    wait_for(
        instance_is(r1, "green", {"as": 65020, "vrfId": UNLINKED}),
        "the tenant NEW on green",
    )
    wait_for(view_runs(r1, "blue", 65030), "the view blue")


def test_the_same_state_after_a_restart_and_a_cold_start(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    live = running(r1)
    assert sorted(live["vrfs"]) == ["default", "green"], live
    assert "view blue" in live["blocks"], live
    # r1 is alone in this topology: the checks read r1 itself
    restart_bgpd(r1, peers=NO_PEERS)
    wait_for(same_running(r1, live), "the state after a restart of bgpd")
    cold_start(
        r1, same_running(r1, live), "the state after a cold start", peers=NO_PEERS
    )


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
