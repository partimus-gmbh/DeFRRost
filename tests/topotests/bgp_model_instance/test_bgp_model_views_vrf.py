#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A BGP view of the model and a Linux VRF of its name that appears later.

r1 runs bgpd --model. A view lives in the default VRF, whatever its name:
a VRF of the same name that is made, set up, set down and deleted after
the view does not take the view into it, and its end does not end the
view. zebra enables a VRF when the kernel device appears and disables it
when the device goes; up and down are events of its interface.

bgpd has heard of a VRF event once it refuses a view named after a VRF
that was made after the event (zebra tells bgpd in the order of the
kernel's events): each step is followed by such a VRF of its own.
"""

import json

import pytest
from lib.mgmt_edit import datastore, edit_ok, vtysh_lines
from lib.topogen import Topogen
from munet.testing.util import retry

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

BGP = "/frr-bgp:bgp"
MODULE = "frr-bgp:bgp"
VIEW = BGP + "/view[name='%s']"
ZEBRA_ID = "192.0.2.1"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def view_as(name, number):
    return {MODULE: {"view": [{"name": name, "autonomous-system": number}]}}


def show_json(router, command):
    "The JSON of a show. Output that is no JSON fails the test."
    out = router.vtysh_cmd(command)
    try:
        return json.loads(out)
    except ValueError as error:
        raise AssertionError("%s: no JSON (%s):\n%s" % (command, error, out))


def commit_status(router, op, xpath, data):
    "An edit committed in an exclusive session: vtysh's exit status and output."
    line = "edit %s %s %s" % (op, xpath, json.dumps(data, separators=(",", ":")))
    return vtysh_lines(
        router, ["/!md-cli", "edit-config exclusive", line, "commit", "quit-config"]
    )


@retry(retry_timeout=30)
def wait_backend(router):
    out = router.vtysh_cmd("show mgmt backend-adapter all")
    return None if "bgpd" in out else "bgpd is no backend of mgmtd: %s" % out


@retry(retry_timeout=30)
def wait_vrf_known(router, name):
    """bgpd knows the VRF name: it refuses a view of that name. A commit
    that bgpd took before it knew is taken back."""
    _, out = commit_status(router, "merge", BGP, view_as(name, 65099))
    if "The view %s takes the name of a VRF" % name in out:
        return None
    running = datastore(router, "running", BGP).get(MODULE, {})
    if any(entry.get("name") == name for entry in running.get("view", [])):
        edit_ok(router, "remove", VIEW % name)
    return "a view named %s was not refused: %s" % (name, out)


def heard(router, step):
    "bgpd has heard of all VRF events before this one: a VRF of the step's own."
    name = "mark%d" % step
    router.cmd_raises("ip link add %s type vrf table %d" % (name, 20 + step))
    assert wait_vrf_known(router, name) is None


def assert_view_stays(router):
    "The view blue runs in the default VRF with its AS and zebra's router ID."
    table = show_json(router, "show ip bgp view blue json")
    assert table.get("vrfId") == 0, table
    assert table.get("vrfName") == "blue", table
    assert table.get("localAS") == 65030, table
    assert table.get("routerId") == ZEBRA_ID, table
    out = router.vtysh_cmd("show bgp views")
    assert "blue (AS65030)" in out, out
    out = router.vtysh_cmd("show bgp state-text")
    assert "router bgp 65030 view blue" in out.splitlines(), out


@retry(retry_timeout=30)
def wait_view(router):
    table = show_json(router, "show ip bgp view blue json")
    if table.get("localAS") == 65030 and table.get("routerId") == ZEBRA_ID:
        return None
    return "the view blue does not run with AS 65030 and %s: %s" % (ZEBRA_ID, table)


def test_bgpd_is_a_backend(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    assert wait_backend(tgen.gears["r1"]) is None


def test_the_view_first(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_ok(r1, "merge", BGP, {MODULE: {"autonomous-system": 65001}})
    edit_ok(r1, "merge", BGP, view_as("blue", 65030))
    assert wait_view(r1) is None
    assert_view_stays(r1)


# The steps of the VRF blue after the view: the command in r1 and what it
# is to zebra.
STEPS = [
    ("ip link add blue type vrf table 11", "made-and-enabled"),
    ("ip link set blue up", "up"),
    ("ip link set blue down", "down"),
    ("ip link del blue", "disabled-and-deleted"),
]


@pytest.mark.parametrize(
    "step,command",
    [(at, command) for at, (command, _) in enumerate(STEPS, 1)],
    ids=[what for _, what in STEPS],
)
def test_the_vrf_of_the_views_name_leaves_the_view_alone(tgen, step, command):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    r1.cmd_raises(command)
    heard(r1, step)
    assert_view_stays(r1)


def test_the_view_ends_and_is_made_again(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_ok(r1, "delete", VIEW % "blue")
    edit_ok(r1, "merge", BGP, view_as("blue", 65030))
    assert wait_view(r1) is None
    assert_view_stays(r1)
    for step in range(1, len(STEPS) + 1):
        r1.cmd_raises("ip link del mark%d" % step)
