# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# July 13 2023, Christian Hopps <chopps@labn.net>
#
# Copyright (c) 2023, LabN Consulting, L.L.C.
#
"""
Test mgmtd regressions

"""
import json
import os

import pytest
from lib import topotest
from lib.mgmt_edit import native_edit_ok
from lib.policy_statements import (
    ACCESS,
    ACCESS_LISTS,
    ROOT,
    access_list,
    access_lists,
    at_access_list,
    at_statement,
    entry,
    found,
    policy,
    running,
    statement,
)
from lib.topogen import Topogen

pytestmark = [pytest.mark.staticd, pytest.mark.mgmtd]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"

    topodef = {"s1": ("r1",)}
    tgen = Topogen(topodef, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config()
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def case_policy(metric):
    "The policy case with an entry that changes the metric by metric."
    return policy(statement("case", entry("a", {}, {"metric": metric})))


def case_list(source, destination):
    "The access list case with an entry of those leaves."
    return access_lists(
        access_list("ipv4", "case", (1, "permit", {**source, **destination}))
    )


def test_choice_case_switch(tgen):
    """An edit that moves a list entry to the other case of a YANG choice
    replaces the old case, as a native edit and in the section of a file
    loaded with vtysh -f: the metric of a policy from set to add, an
    access-list entry from a destination network to any."""
    r1 = tgen.gears["r1"]
    native_edit_ok(r1, "merge", ROOT, case_policy({"set": 5}))
    native_edit_ok(r1, "merge", ROOT, case_policy({"add": 7}))
    held = found(running(r1), "policy-statement", "case", "a")
    assert held["action"] == {"type": "accept", "metric": {"add": 7}}

    any_source = {"source-any": [None]}
    network = {"address": "10.10.10.0", "mask": "0.0.0.255"}
    native_edit_ok(
        r1,
        "merge",
        ACCESS_LISTS,
        case_list(any_source, {"destination-network": network}),
    )
    any_any = case_list(any_source, {"destination-any": [None]})
    section = json.dumps(any_any, indent=2)
    fname = topotest.get_file("yang-config json\n" + section + "\n")
    try:
        _, out, err = r1.net.cmd_status("vtysh -f " + fname, warn=False)
    finally:
        os.unlink(fname)
    assert "%" not in out + err and "rror" not in out + err, out + err
    assert running(r1, ACCESS) == any_any[ACCESS]
    native_edit_ok(r1, "remove", at_statement("case"))
    native_edit_ok(r1, "remove", at_access_list("ipv4", "case"))
