# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Check the F_NB_CB_FINISH_OBJECT reconcile contract in a backend.

mgmtd_testc marks frr-test-config test-object and its nested child list
as objects. Each object reconcile prints one line, "#FINISH=<what>:
<xpath>" with what = created, changed or deleted. The frr-test-config
container keeps a plain apply_finish that prints "#VIEW=", which must
not run for changes that an object owns.

Each edit is followed by a barrier edit of test-value. The output up to
the barrier's own view is the output of the edit under test.
"""

import json
import os
import re

import pytest
from lib.topogen import Topogen
from munet.base import Timeout
from munet.testing.util import readline, retry

pytestmark = [pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))
BE_CLIENT = "/usr/lib/frr/mgmtd_testc"
ROOT = "/frr-test-config:frr-test-config"
MODULE = "frr-test-config:frr-test-config"
OBJ = ROOT + "/test-object[name='%s']"
CHILD = OBJ + "/child[id='%d']"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"

    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        router.load_frr_config()
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@retry(retry_timeout=30)
def _check_client_connected(r1):
    out = r1.vtysh_cmd("show mgmt backend-adapter all")
    return None if "mgmtd-testc" in out else "mgmtd-testc not connected"


@pytest.fixture(scope="module")
def be(tgen):
    "The running mgmtd_testc process."
    r1 = tgen.gears["r1"]
    rc, _, _ = r1.net.cmd_status(BE_CLIENT + " --help")
    if rc:
        pytest.skip("No mgmtd_testc")
    p = r1.net.popen([BE_CLIENT, "--log=file:mgmtd-testc.log"])
    assert _check_client_connected(r1) is None, "mgmtd_testc did not connect"
    yield p
    p.kill()


def _edit(r1, op, xpath, data=None):
    "Apply a mgmt edit and commit it, return the vtysh output."
    xpath = xpath.replace("'", '"')
    cmd = f"mgmt edit {op} {xpath} lock commit"
    if data is not None:
        cmd += " " + json.dumps(data, separators=(",", ":"))
    out = r1.net.cmd_raises(f"vtysh -c 'conf term' -c '{cmd}'")
    assert "error" not in out.lower(), out
    return out


BARRIER = [0]


def _finishes(r1, p):
    """Commit a barrier and return the object reconciles seen before it, in
    order. Fail if the container's own apply_finish ran before the barrier."""
    BARRIER[0] += 1
    token = "barrier-%d" % BARRIER[0]
    _edit(r1, "merge", ROOT, {MODULE: {"test-value": token}})
    finishes = []
    to = Timeout(30)
    while not to.is_expired():
        line = readline(p.stdout, timeout=to.remaining())
        if not line:
            break
        line = line.rstrip("\n")
        m = re.match(r"#FINISH=(\w+): (.*)$", line)
        if m:
            finishes.append((m.group(1), m.group(2)))
            continue
        if line.startswith("#VIEW="):
            view = json.loads(line[len("#VIEW=") :])
            if view.get(MODULE, {}).get("test-value") == token:
                return finishes
            assert False, "container apply_finish ran for an object change"
    assert False, "backend never applied %s" % token


def _obj(name, value=None, children=None):
    o = {"name": name}
    if value is not None:
        o["value"] = value
    if children:
        o["child"] = [{"id": i, "value": v} for i, v in children.items()]
    return o


def test_barrier_baseline(tgen, be):
    "Drain the initial output so later tests see only their own edits."
    _finishes(tgen.gears["r1"], be)


def test_create_reconciles_each_object_once(tgen, be):
    "A new object with a child: one created reconcile for each."
    r1 = tgen.gears["r1"]
    _edit(r1, "merge", ROOT, {MODULE: {"test-object": [_obj("a", "x", {1: "c1"})]}})
    got = _finishes(r1, be)
    assert sorted(got) == sorted(
        [("created", OBJ % "a"), ("created", CHILD % ("a", 1))]
    ), got


def test_change_reconciles_only_the_owner(tgen, be):
    "A leaf change reconciles the object that owns the leaf, nothing else."
    r1 = tgen.gears["r1"]
    _edit(r1, "merge", ROOT, {MODULE: {"test-object": [_obj("a", "y")]}})
    assert _finishes(r1, be) == [("changed", OBJ % "a")]

    _edit(r1, "merge", ROOT, {MODULE: {"test-object": [_obj("a", None, {1: "c2"})]}})
    assert _finishes(r1, be) == [("changed", CHILD % ("a", 1))]


def test_mixed_edit(tgen, be):
    "One edit that changes one object and creates another."
    r1 = tgen.gears["r1"]
    _edit(
        r1,
        "merge",
        ROOT,
        {MODULE: {"test-object": [_obj("a", "z"), _obj("b", "w")]}},
    )
    got = _finishes(r1, be)
    assert sorted(got) == sorted([("changed", OBJ % "a"), ("created", OBJ % "b")]), got


def test_delete_child(tgen, be):
    "Deleting a nested object reconciles it as deleted, its parent sees nothing."
    r1 = tgen.gears["r1"]
    _edit(r1, "remove", CHILD % ("a", 1))
    assert _finishes(r1, be) == [("deleted", CHILD % ("a", 1))]


def test_delete_parent_after_children(tgen, be):
    """Deleting an object whose destroy recurses reconciles every deleted
    nested object first, then the object itself."""
    r1 = tgen.gears["r1"]
    _edit(r1, "merge", ROOT, {MODULE: {"test-object": [_obj("a", None, {2: "c"})]}})
    assert _finishes(r1, be) == [("created", CHILD % ("a", 2))]

    _edit(r1, "remove", OBJ % "a")
    assert _finishes(r1, be) == [
        ("deleted", CHILD % ("a", 2)),
        ("deleted", OBJ % "a"),
    ]
