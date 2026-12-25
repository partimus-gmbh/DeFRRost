#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What a BGP view of the model takes from zebra and what it does not send.

r1 runs bgpd --model. zebra's router ID of the default VRF is the one of
every instance in it, the base instance and each view, whenever the
instance was made and whether the base instance runs or not. A view has
no RIB of its own: the graceful-restart rib-stale-time, which only tells
zebra how long to keep the routes of the default VRF, is no setting of a
view.

zebra's router ID is the address of r1-eth0, 192.0.2.1, and the one of a
loopback address while lo has one.
"""

import json

import pytest
from lib.mgmt_edit import edit_ok, edit_refused
from lib.topogen import Topogen
from munet.testing.util import retry

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

# the BGP of l3vpn default, the instance of the default VRF
BGP = "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp"
# the top of the model: the views and all-instances, never an instance
TOP = "/frr-bgp:bgp"
MODULE = "frr-bgp:bgp"
VIEW = TOP + "/view[name='%s']"
# the key of the base instance
BASE = ""
ZEBRA_ID = "192.0.2.1"
LOOPBACK_ID = "198.51.100.9"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def view_as(name, number, **leaves):
    "The JSON of a merge of a view at /frr-bgp:bgp, its leaves by their JSON."
    entry = {"name": name, "autonomous-system": number}
    entry.update(leaves)
    return {MODULE: {"view": [entry]}}


def show_json(router, command):
    "The JSON of a show. Output that is no JSON fails the test."
    out = router.vtysh_cmd(command)
    try:
        return json.loads(out)
    except ValueError as error:
        raise AssertionError("%s: no JSON (%s):\n%s" % (command, error, out))


def table(router, name):
    "The classic show of the table of an instance (BASE: the base instance)."
    if name == BASE:
        return show_json(router, "show ip bgp json")
    return show_json(router, "show ip bgp view %s json" % name)


@retry(retry_timeout=30)
def wait_backend(router):
    out = router.vtysh_cmd("show mgmt backend-adapter all")
    return None if "bgpd" in out else "bgpd is no backend of mgmtd: %s" % out


@retry(retry_timeout=30)
def wait_router_ids(router, names, want):
    "Each instance of names runs, with the router ID want."
    got = {}
    for name in names:
        shown = table(router, name)
        got[name] = (shown.get("localAS"), shown.get("routerId"))
    bad = {name: ids for name, ids in got.items() if ids[0] is None or ids[1] != want}
    return "router IDs %s where %s was due" % (bad, want) if bad else None


def blocks(router):
    """The instances of the state text: the view name (BASE for the base
    instance) to the lines of its block, each line stripped."""
    out = router.vtysh_cmd("show bgp state-text")
    found = {}
    current = None
    for line in out.splitlines():
        line = line.rstrip()
        if line.startswith("router bgp "):
            words = line.split()
            key = words[words.index("view") + 1] if "view" in words else BASE
            current = found.setdefault(key, [])
            current.append(line)
        elif line == "exit":
            current = None
        elif current is not None:
            current.append(line.strip())
    return found


def block(router, name):
    got = blocks(router)
    assert name in got, "no instance %r in the state text: %s" % (name, got)
    return got[name]


def test_bgpd_is_a_backend(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    assert wait_backend(tgen.gears["r1"]) is None


def test_a_view_without_the_base_instance_has_zebras_router_id(tgen):
    "No instance registered with zebra: bgpd asks for the router ID itself."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_ok(r1, "merge", TOP, view_as("v1", 65010))
    assert wait_router_ids(r1, ["v1"], ZEBRA_ID) is None


def test_a_recreated_view_has_zebras_router_id(tgen):
    "zebra told the router ID before the view was made again."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_ok(r1, "merge", BGP, {MODULE: {"autonomous-system": 65001}})
    edit_ok(r1, "merge", TOP, view_as("v2", 65020))
    assert wait_router_ids(r1, [BASE, "v1", "v2"], ZEBRA_ID) is None
    edit_ok(r1, "delete", VIEW % "v1")
    edit_ok(r1, "merge", TOP, view_as("v1", 65010))
    assert wait_router_ids(r1, [BASE, "v1", "v2"], ZEBRA_ID) is None


def test_a_recreated_base_instance_has_zebras_router_id(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_ok(r1, "delete", BGP + "/autonomous-system")
    edit_ok(r1, "merge", BGP, {MODULE: {"autonomous-system": 65001}})
    assert wait_router_ids(r1, [BASE, "v1", "v2"], ZEBRA_ID) is None


def test_a_change_reaches_the_views_after_the_base_instance_ended(tgen):
    """The end of the base instance ends its registration with zebra: the
    views still hear of a new router ID, and a view made then has it."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_ok(r1, "delete", BGP + "/autonomous-system")
    r1.cmd_raises("ip address add %s/32 dev lo" % LOOPBACK_ID)
    assert wait_router_ids(r1, ["v1", "v2"], LOOPBACK_ID) is None
    edit_ok(r1, "merge", TOP, view_as("v3", 65030))
    assert wait_router_ids(r1, ["v1", "v2", "v3"], LOOPBACK_ID) is None
    r1.cmd_raises("ip address del %s/32 dev lo" % LOOPBACK_ID)
    assert wait_router_ids(r1, ["v1", "v2", "v3"], ZEBRA_ID) is None
    edit_ok(r1, "delete", VIEW % "v3")
    edit_ok(r1, "merge", BGP, {MODULE: {"autonomous-system": 65001}})
    assert wait_router_ids(r1, [BASE, "v1", "v2"], ZEBRA_ID) is None


RIB_STALE = "bgp graceful-restart rib-stale-time"
NO_RIB_STALE = (
    "a view installs no routes in the RIB and has no graceful-restart/rib-stale-time"
)


def rib_stale_lines(router, name):
    return [line for line in block(router, name) if line.startswith(RIB_STALE)]


def test_the_rib_stale_time_of_all_instances_does_not_reach_a_view(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    for name in (BASE, "v1", "v2"):
        assert rib_stale_lines(r1, name) == [], block(r1, name)
    edit_ok(
        r1,
        "merge",
        TOP,
        {MODULE: {"all-instances": {"graceful-restart": {"rib-stale-time": 17}}}},
    )
    assert rib_stale_lines(r1, BASE) == [RIB_STALE + " 17"], block(r1, BASE)
    for name in ("v1", "v2"):
        assert rib_stale_lines(r1, name) == [], block(r1, name)
    edit_ok(r1, "delete", TOP + "/all-instances/graceful-restart/rib-stale-time")
    for name in (BASE, "v1", "v2"):
        assert rib_stale_lines(r1, name) == [], block(r1, name)


def no_rib_stale_time(router):
    "A check for edit_refused(): no instance has a rib-stale-time of its own."

    def check():
        for name in (BASE, "v1", "v2"):
            assert rib_stale_lines(router, name) == [], block(router, name)
        assert "v3" not in blocks(router)

    return check


def test_the_rib_stale_time_of_a_running_view_is_refused(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_refused(
        r1,
        "merge",
        TOP,
        {
            MODULE: {
                "view": [{"name": "v1", "graceful-restart": {"rib-stale-time": 17}}]
            }
        },
        NO_RIB_STALE,
        TOP,
        unchanged=no_rib_stale_time(r1),
    )


def test_the_rib_stale_time_of_a_view_is_refused_in_the_commit_that_makes_it(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_refused(
        r1,
        "merge",
        TOP,
        view_as("v3", 65030, **{"graceful-restart": {"rib-stale-time": 17}}),
        NO_RIB_STALE,
        TOP,
        unchanged=no_rib_stale_time(r1),
    )
