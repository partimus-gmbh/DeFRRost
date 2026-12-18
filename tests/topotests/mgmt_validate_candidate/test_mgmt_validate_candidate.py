# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Check the validate_candidate hook that mgmtd runs on the whole candidate.

mgmtd's frr-test-config module refuses two test-object entries with the
same value. The check lives in mgmtd, so it needs no backend. A refused
commit must leave mgmtd's running datastore unchanged.
"""

import json
import os

import pytest
from lib.topogen import Topogen

pytestmark = [pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))
BE_CLIENT = "/usr/lib/frr/mgmtd_testc"
ROOT = "/frr-test-config:frr-test-config"
MODULE = "frr-test-config:frr-test-config"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"

    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        router.load_frr_config()
    tgen.start_router()
    r1 = tgen.gears["r1"]
    rc, _, _ = r1.net.cmd_status(BE_CLIENT + " --help")
    if rc:
        tgen.stop_topology()
        pytest.skip("No mgmtd_testc, mgmtd has no frr-test-config")
    yield tgen
    tgen.stop_topology()


def _edit(r1, data):
    "Merge data into frr-test-config and commit, return the vtysh output."
    cmd = "mgmt edit merge %s lock commit %s" % (
        ROOT,
        json.dumps({MODULE: data}, separators=(",", ":")),
    )
    return r1.net.cmd_nostatus(f"vtysh -c 'conf term' -c '{cmd}'")


def _objects(r1):
    out = r1.vtysh_cmd(f"show mgmt get-data {ROOT} datastore running only-config json")
    objs = json.loads(out).get(MODULE, {}).get("test-object", [])
    return {o["name"]: o.get("value") for o in objs}


def test_unique_values_commit(tgen):
    "Distinct values pass the hook."
    r1 = tgen.gears["r1"]
    _edit(
        r1,
        {"test-object": [{"name": "x", "value": "1"}, {"name": "y", "value": "2"}]},
    )
    assert _objects(r1) == {"x": "1", "y": "2"}


def test_duplicate_value_refused(tgen):
    "A duplicate value is refused with the hook's message and not committed."
    r1 = tgen.gears["r1"]
    out = _edit(r1, {"test-object": [{"name": "y", "value": "1"}]})
    assert 'test-object value "1" is used by "x" and "y"' in out, out
    assert _objects(r1) == {"x": "1", "y": "2"}


def test_commit_after_refusal(tgen):
    "After a refusal, a valid change commits normally."
    r1 = tgen.gears["r1"]
    _edit(r1, {"test-object": [{"name": "y", "value": "3"}]})
    assert _objects(r1) == {"x": "1", "y": "3"}
