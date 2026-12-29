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
from lib import policy_model
from lib.mgmt_edit import datastore, native_edit_ok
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


def case_list(kind, entry):
    "The list case of kind (prefix-list, access-list) with entry, as model data."
    return policy_model.of_kind(
        kind, policy_model.filter_list(kind, "ipv4", "case", entry)
    )


def case_xpath(kind):
    return policy_model.at_filter_list(kind, "ipv4", "case")


def case_entries(router, kind):
    "The entries of the list case of kind in mgmtd's running datastore."
    tree = datastore(router, "running", case_xpath(kind))
    lists = policy_model.listed(tree, kind)
    assert len(tree) == 1 and len(lists) == 1, "no %s case: %s" % (kind, tree)
    return policy_model.entries(tree, kind, "case")


def test_choice_case_switch(tgen):
    """An edit that moves a list entry to the other case of a YANG choice
    replaces the old case, as a native edit and in the section of a file
    loaded with vtysh -f: a prefix-list entry from a prefix to any, an
    access-list entry from a destination network to any."""
    r1 = tgen.gears["r1"]
    prefix = policy_model.prefix(10, "permit", "10.0.0.0/8")
    native_edit_ok(r1, "merge", "/", case_list("prefix-list", prefix))
    deny_any = policy_model.prefix(10, "deny", "any")
    native_edit_ok(r1, "merge", "/", case_list("prefix-list", deny_any))
    assert case_entries(r1, "prefix-list") == [deny_any]

    network = {"address": "10.10.10.0", "mask": "0.0.0.255"}
    native_edit_ok(
        r1,
        "merge",
        "/",
        case_list(
            "access-list",
            policy_model.entry(
                1, "permit", source_any=[None], destination_network=network
            ),
        ),
    )
    any_any = policy_model.entry(1, "permit", source_any=[None], destination_any=[None])
    section = json.dumps(case_list("access-list", any_any), indent=2)
    fname = topotest.get_file("yang-config json\n" + section + "\n")
    try:
        _, out, err = r1.net.cmd_status("vtysh -f " + fname, warn=False)
    finally:
        os.unlink(fname)
    assert "%" not in out + err and "rror" not in out + err, out + err
    assert case_entries(r1, "access-list") == [any_any]
    native_edit_ok(r1, "remove", case_xpath("prefix-list"))
    native_edit_ok(r1, "remove", case_xpath("access-list"))
