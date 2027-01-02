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

bgpd has heard of a VRF event once it holds the VRFs made after the event
(zebra tells bgpd in the order of the kernel's events): each step is
followed by two VRFs of its own, and bgpd's count of VRFs (its memory
statistics) reaches the count after the step only once it has heard all.
"""

import json

import pytest
from lib.mgmt_edit import edit_ok
from lib.topogen import Topogen
from munet.testing.util import retry

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

# the BGP of l3vpn default, the instance of the default VRF
BGP = "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp"
# the top of the model: the views and all-instances, never an instance
TOP = "/frr-bgp:bgp"
MODULE = "frr-bgp:bgp"
VIEW = TOP + "/view[name='%s']"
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


@retry(retry_timeout=30)
def wait_backend(router):
    out = router.vtysh_cmd("show mgmt backend-adapter all")
    return None if "bgpd" in out else "bgpd is no backend of mgmtd: %s" % out


def bgpd_vrfs(router):
    """How many VRFs router's bgpd holds (its memory statistics, the
    libfrr group)."""
    memory = show_json(router, "show memory bgpd json")
    groups = memory.get("bgpd", {})
    for memtype in groups.get("libfrr", []) if isinstance(groups, dict) else []:
        if memtype.get("name") == "VRF":
            return memtype.get("currentAllocations")
    return None


@retry(retry_timeout=30)
def wait_vrfs(router, count):
    got = bgpd_vrfs(router)
    return None if got == count else "bgpd holds %s VRFs, not %d" % (got, count)


def marks(step):
    "The two VRFs that follow the step."
    return ["mark%d%s" % (step, half) for half in ("a", "b")]


def heard(router, step, before, change):
    """bgpd has heard of all VRF events before the two VRFs of the step.
    before: the VRFs bgpd held before the step, change: what the step does
    to them (1 made, -1 deleted, 0 up or down). The counts on the way (the
    step heard, one VRF of the step heard) are all below the one waited
    for."""
    for at, name in enumerate(marks(step)):
        router.cmd_raises(
            "ip link add %s type vrf table %d" % (name, 20 + 2 * step + at)
        )
    assert wait_vrfs(router, before + change + 2) is None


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
    edit_ok(r1, "merge", TOP, view_as("blue", 65030))
    assert wait_view(r1) is None
    assert_view_stays(r1)


# The steps of the VRF blue after the view: the command in r1, what it
# is to zebra, and what it does to the VRFs bgpd holds.
STEPS = [
    ("ip link add blue type vrf table 11", "made-and-enabled", 1),
    ("ip link set blue up", "up", 0),
    ("ip link set blue down", "down", 0),
    ("ip link del blue", "disabled-and-deleted", -1),
]


@pytest.mark.parametrize(
    "step,command,change",
    [(at, command, change) for at, (command, _, change) in enumerate(STEPS, 1)],
    ids=[what for _, what, _ in STEPS],
)
def test_the_vrf_of_the_views_name_leaves_the_view_alone(tgen, step, command, change):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    before = bgpd_vrfs(r1)
    assert before is not None, "bgpd shows no count of VRFs"
    r1.cmd_raises(command)
    heard(r1, step, before, change)
    assert_view_stays(r1)


def test_the_view_ends_and_is_made_again(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_ok(r1, "delete", VIEW % "blue")
    edit_ok(r1, "merge", TOP, view_as("blue", 65030))
    assert wait_view(r1) is None
    assert_view_stays(r1)
    for step in range(1, len(STEPS) + 1):
        for name in marks(step):
            r1.cmd_raises("ip link del %s" % name)
