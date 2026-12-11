#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
BGP views through the model (/frr-bgp:bgp/view[name]).

r1 runs bgpd --model. A view is made, changed and ended by commits of
/frr-bgp:bgp, independent of the base instance (the BGP of l3vpn
default). bgpd's state is read from `show bgp state-text`, where each
instance is a block of its own from its `router bgp AS [view NAME]` line
to its `exit`, and from the classic `show bgp views` and
`show ip bgp view NAME json`.

r1 has a Linux VRF "red": a view of its name runs in the default VRF.

Routes in a view are not tested: the model has no neighbors yet.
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
# the key of the base instance in blocks()
BASE = ""


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].cmd_raises("ip link add red type vrf table 10")
    tgen.gears["r1"].cmd_raises("ip link set red up")
    tgen.gears["r1"].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def nested(path, value):
    "The JSON of a leaf path below an instance."
    out = value
    for part in reversed(path.split("/")):
        out = {part: out}
    return out


def view(name, **leaves):
    "The JSON of a merge of a view at /frr-bgp:bgp, its leaves by their JSON."
    entry = {"name": name}
    entry.update(leaves)
    return {MODULE: {"view": [entry]}}


def view_as(name, number, **leaves):
    leaves["autonomous-system"] = number
    return view(name, **leaves)


def blocks(router):
    """The instances of the state text: the view name (BASE for the base
    instance) to the lines of its block, its `router bgp` line first, each
    line stripped."""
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


def views_listed(router):
    "The views of the classic `show bgp views`, as 'NAME (ASnumber)'."
    out = router.vtysh_cmd("show bgp views")
    return sorted(line.strip() for line in out.splitlines() if "(AS" in line)


def show_json(router, command):
    """The JSON of a show. Output that is no JSON fails the test: read as
    {}, it would pass a check that something is absent."""
    out = router.vtysh_cmd(command)
    try:
        return json.loads(out)
    except ValueError as error:
        raise AssertionError("%s: no JSON (%s):\n%s" % (command, error, out))


def local_as(router):
    "The AS of the base instance of router, None when it has none."
    return show_json(router, "show ip bgp json").get("localAS")


def view_local_as(router, name):
    "The AS of a view as the classic show of its table says, None for none."
    return show_json(router, "show ip bgp view %s json" % name).get("localAS")


@retry(retry_timeout=30)
def wait_backend(router):
    out = router.vtysh_cmd("show mgmt backend-adapter all")
    return None if "bgpd" in out else "bgpd is no backend of mgmtd: %s" % out


@retry(retry_timeout=30)
def wait_instances(router, base, views):
    """The base instance runs with AS base (None: none runs), and the views
    are views, a name to its AS: in the state text, in `show bgp views` and
    in the classic show of each table."""
    got = blocks(router)
    want = {
        name: "router bgp %s view %s" % (number, name) for name, number in views.items()
    }
    if base is not None:
        want[BASE] = "router bgp %s" % base
    heads = {name: lines[0] for name, lines in got.items()}
    if heads != want:
        return "state text %s where %s was due" % (heads, want)
    listed = sorted("%s (AS%s)" % (name, number) for name, number in views.items())
    if base is not None:
        listed = sorted(listed + ["(null) (AS%s)" % base])
    if views_listed(router) != listed:
        return "show bgp views %s where %s was due" % (views_listed(router), listed)
    if local_as(router) != base:
        return "base AS %s where %s was due" % (local_as(router), base)
    for name, number in views.items():
        if view_local_as(router, name) != number:
            return "view %s with AS %s where %s was due" % (
                name,
                view_local_as(router, name),
                number,
            )
    return None


def test_bgpd_is_a_backend(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    assert wait_backend(tgen.gears["r1"]) is None


def test_a_view_runs_without_the_base_instance(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert wait_instances(r1, None, {}) is None
    edit_ok(r1, "merge", TOP, view_as("v1", 65010))
    assert wait_instances(r1, None, {"v1": 65010}) is None


def test_two_views_and_the_base_instance_side_by_side(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_ok(r1, "merge", TOP, view_as("v2", 65020))
    assert wait_instances(r1, None, {"v1": 65010, "v2": 65020}) is None
    edit_ok(r1, "merge", BGP, {MODULE: {"autonomous-system": 65001}})
    assert wait_instances(r1, 65001, {"v1": 65010, "v2": 65020}) is None


def test_each_view_ends_alone(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_ok(r1, "delete", VIEW % "v1")
    assert wait_instances(r1, 65001, {"v2": 65020}) is None
    edit_ok(r1, "merge", TOP, view_as("v1", 65010))
    assert wait_instances(r1, 65001, {"v1": 65010, "v2": 65020}) is None
    edit_ok(r1, "delete", VIEW % "v2")
    assert wait_instances(r1, 65001, {"v1": 65010}) is None
    edit_ok(r1, "merge", TOP, view_as("v2", 65020))
    assert wait_instances(r1, 65001, {"v1": 65010, "v2": 65020}) is None


def test_the_base_instance_ends_while_the_views_stay(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_ok(r1, "delete", BGP + "/autonomous-system")
    assert wait_instances(r1, None, {"v1": 65010, "v2": 65020}) is None
    edit_ok(r1, "merge", BGP, {MODULE: {"autonomous-system": 65001}})
    assert wait_instances(r1, 65001, {"v1": 65010, "v2": 65020}) is None


# A setting of each kind in a view: the leaf, the start of the classic line
# bgpd shows for it, and the values committed one after the other with the
# line shown for each (None: no line).
SETTINGS = [
    # an on/off row
    (
        "best-path/compare-router-id",
        "bgp bestpath compare-routerid",
        [(True, "bgp bestpath compare-routerid"), (False, None)],
    ),
    # a number row
    (
        "default-local-preference",
        "bgp default local-preference",
        [
            (250, "bgp default local-preference 250"),
            (300, "bgp default local-preference 300"),
        ],
    ),
    # a choice row
    (
        "neighbor-defaults/admin-state",
        "bgp default shutdown",
        [("disable", "bgp default shutdown"), ("enable", None)],
    ),
    # settings with a function of their own
    (
        "router-id",
        "bgp router-id",
        [
            ("10.9.9.9", "bgp router-id 10.9.9.9"),
            ("10.9.9.8", "bgp router-id 10.9.9.8"),
        ],
    ),
    (
        "route-reflection/cluster-id",
        "bgp cluster-id",
        [
            ("10.8.8.8", "bgp cluster-id 10.8.8.8"),
            ("10.8.8.7", "bgp cluster-id 10.8.8.7"),
        ],
    ),
]


@pytest.mark.parametrize("path,start,steps", SETTINGS)
def test_a_setting_reaches_its_view_only(tgen, path, start, steps):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    def shown(name):
        return [line for line in block(r1, name) if line.startswith(start)]

    def nowhere_else():
        assert shown("v2") == [], block(r1, "v2")
        assert shown(BASE) == [], block(r1, BASE)

    assert shown("v1") == [], block(r1, "v1")
    nowhere_else()
    for value, line in steps:
        edit_ok(r1, "merge", TOP, view("v1", **nested(path, value)))
        assert shown("v1") == ([line] if line else []), block(r1, "v1")
        nowhere_else()
    # removed: the default, which bgpd does not show
    edit_ok(r1, "delete", "%s/%s" % (VIEW % "v1", path))
    assert shown("v1") == [], block(r1, "v1")
    nowhere_else()


def test_the_classic_show_of_a_view_has_its_settings(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_ok(
        r1,
        "merge",
        TOP,
        view("v1", **{"router-id": "10.9.9.9", "default-local-preference": 250}),
    )
    table = show_json(r1, "show ip bgp view v1 json")
    assert table.get("routerId") == "10.9.9.9", table
    assert table.get("defaultLocPrf") == 250, table
    for command in ("show ip bgp json", "show ip bgp view v2 json"):
        table = show_json(r1, command)
        assert table.get("defaultLocPrf") == 100, table
        assert table.get("routerId") != "10.9.9.9", table
    edit_ok(r1, "delete", VIEW % "v1" + "/router-id")
    edit_ok(r1, "delete", VIEW % "v1" + "/default-local-preference")
    assert show_json(r1, "show ip bgp view v1 json").get("defaultLocPrf") == 100


def test_a_view_inherits_from_all_instances(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    start = "bgp graceful-restart restart-time"

    def shown(name):
        return [line for line in block(r1, name) if line.startswith(start)]

    for name in ("v1", "v2", BASE):
        assert shown(name) == [], block(r1, name)
    # for all instances: every view and the base instance, none writes one
    edit_ok(
        r1,
        "merge",
        TOP,
        {MODULE: {"all-instances": {"graceful-restart": {"restart-time": 99}}}},
    )
    for name in ("v1", "v2", BASE):
        assert shown(name) == [start + " 99"], block(r1, name)
    # the view's own value wins, in that view only
    edit_ok(r1, "merge", TOP, view("v1", **{"graceful-restart": {"restart-time": 77}}))
    assert shown("v1") == [start + " 77"], block(r1, "v1")
    for name in ("v2", BASE):
        assert shown(name) == [start + " 99"], block(r1, name)
    # the view writes none any more: the one of all instances again
    edit_ok(r1, "delete", VIEW % "v1" + "/graceful-restart/restart-time")
    assert shown("v1") == [start + " 99"], block(r1, "v1")
    edit_ok(r1, "delete", TOP + "/all-instances/graceful-restart/restart-time")
    for name in ("v1", "v2", BASE):
        assert shown(name) == [], block(r1, name)


def test_advertise_after_fib_install_of_all_instances_does_not_reach_a_view(tgen):
    "A view installs no routes: the setting of all instances reaches the base only."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    line = "bgp suppress-fib-pending"
    edit_ok(
        r1,
        "merge",
        TOP,
        {MODULE: {"all-instances": {"advertise-after-fib-install": True}}},
    )
    assert line in block(r1, BASE), block(r1, BASE)
    for name in ("v1", "v2"):
        assert line not in block(r1, name), block(r1, name)
    edit_ok(r1, "delete", TOP + "/all-instances/advertise-after-fib-install")
    assert line not in block(r1, BASE), block(r1, BASE)


def unchanged_instances(router):
    "A check for edit_refused(): the instances are as the tests above left them."

    def check():
        assert wait_instances(router, 65001, {"v1": 65010, "v2": 65020}) is None

    return check


def test_another_as_of_a_running_view_is_refused(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_refused(
        r1,
        "merge",
        TOP,
        view_as("v1", 65011),
        "The view v1 runs with AS 65010: remove it before giving it AS 65011",
        TOP,
        unchanged=unchanged_instances(r1),
    )


# Names a view cannot have, with the text of the YANG that refuses each.
RESERVED = [
    ("default", "'default' is reserved"),
    ("all", "'all' is reserved"),
]


@pytest.mark.parametrize("name,message", RESERVED, ids=[name for name, _ in RESERVED])
def test_a_reserved_view_name_is_refused(tgen, name, message):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_refused(
        r1,
        "merge",
        TOP,
        view_as(name, 65030),
        message,
        TOP,
        unchanged=unchanged_instances(r1),
    )


def test_a_view_named_as_a_vrf_runs_in_the_default_vrf(tgen):
    """The view red is made while r1 has the VRF red: it runs in the
    default VRF, as a view does whose VRF of the same name appears later
    (test_bgp_model_views_vrf.py). It ends again."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_ok(r1, "merge", TOP, view_as("red", 65030))
    views = {"v1": 65010, "v2": 65020, "red": 65030}
    assert wait_instances(r1, 65001, views) is None
    table = show_json(r1, "show ip bgp view red json")
    assert table.get("vrfId") == 0, table
    assert table.get("vrfName") == "red", table
    edit_ok(r1, "delete", VIEW % "red")
    assert wait_instances(r1, 65001, {"v1": 65010, "v2": 65020}) is None


def test_a_view_named_base_runs(tgen):
    "base names no instance: a view of that name runs. It ends again."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_ok(r1, "merge", TOP, view_as("base", 65030))
    views = {"v1": 65010, "v2": 65020, "base": 65030}
    assert wait_instances(r1, 65001, views) is None
    edit_ok(r1, "delete", VIEW % "base")
    assert wait_instances(r1, 65001, {"v1": 65010, "v2": 65020}) is None


# What the base instance is refused, refused of a view: the JSON of the
# leaves of the view and the text of the refusal.
TOO_LONG = "é" * 128
INSTANCE_REFUSALS = [
    ({"router-id": "0.0.0.0"}, "remove router-id to let zebra choose one"),
    ({"shutdown-message": TOO_LONG}, "Shutdown message size exceeded 255"),
    ({"srv6": {"locator": "loc1"}}, "is not built yet"),
    # a view does not have it
    (
        {"advertise-after-fib-install": True},
        "a view installs no routes in the RIB and has no advertise-after-fib-install",
    ),
    (
        {"advertise-after-fib-install-delay": 2000},
        "a view installs no routes in the RIB and has no advertise-after-fib-install-delay",
    ),
]


@pytest.mark.parametrize("leaves,message", INSTANCE_REFUSALS)
def test_a_running_view_is_refused_what_the_base_instance_is(tgen, leaves, message):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_refused(
        r1,
        "merge",
        TOP,
        view("v1", **leaves),
        message,
        TOP,
        unchanged=unchanged_instances(r1),
    )


@pytest.mark.parametrize("leaves,message", INSTANCE_REFUSALS)
def test_a_view_is_refused_in_the_commit_that_makes_it(tgen, leaves, message):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_refused(
        r1,
        "merge",
        TOP,
        view_as("v3", 65030, **leaves),
        message,
        TOP,
        unchanged=unchanged_instances(r1),
    )


def test_the_update_delay_pair_of_a_view_and_all_instances(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_ok(r1, "merge", TOP, view("v1", **{"update-delay": {"establish-wait": 20}}))
    edit_ok(
        r1,
        "merge",
        TOP,
        {MODULE: {"all-instances": {"update-delay": {"maximum-delay": 90}}}},
    )
    assert "update-delay 90 20" in block(r1, "v1"), block(r1, "v1")
    assert "update-delay 90" in block(r1, "v2"), block(r1, "v2")

    def kept():
        assert "update-delay 90 20" in block(r1, "v1"), block(r1, "v1")

    # a change for all instances that makes the view's wait longer than the delay
    edit_refused(
        r1,
        "merge",
        TOP,
        {MODULE: {"all-instances": {"update-delay": {"maximum-delay": 10}}}},
        "update-delay less than the establish-wait",
        TOP,
        unchanged=kept,
    )
    edit_ok(r1, "delete", VIEW % "v1" + "/update-delay")
    edit_ok(r1, "delete", TOP + "/all-instances/update-delay")
    for name in ("v1", "v2"):
        assert not [line for line in block(r1, name) if line.startswith("update-delay")]


@retry(retry_timeout=30)
def wait_lines(router, name, lines):
    got = blocks(router).get(name, [])
    missing = [line for line in lines if line not in got]
    return "%r does not show %s: %s" % (name, missing, got) if missing else None


def test_the_views_are_there_after_a_restart(tgen):
    "write memory keeps the views, a restart of the router makes them again."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_ok(r1, "merge", TOP, view("v1", **{"router-id": "10.9.9.9"}))
    edit_ok(r1, "merge", TOP, view("v2", **{"default-local-preference": 222}))
    v1_lines = ["router bgp 65010 view v1", "bgp router-id 10.9.9.9"]
    v2_lines = ["router bgp 65020 view v2", "bgp default local-preference 222"]
    assert wait_lines(r1, "v1", v1_lines) is None
    assert wait_lines(r1, "v2", v2_lines) is None
    assert "[OK]" in r1.vtysh_cmd("write memory")
    r1.stop()
    r1.start()
    assert wait_backend(r1) is None
    assert wait_instances(r1, 65001, {"v1": 65010, "v2": 65020}) is None
    assert wait_lines(r1, "v1", v1_lines) is None
    assert wait_lines(r1, "v2", v2_lines) is None
    assert show_json(r1, "show ip bgp view v2 json").get("defaultLocPrf") == 222
