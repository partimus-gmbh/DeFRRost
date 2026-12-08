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


def test_regression_issue_13920(tgen):
    """Issue #13920

    ubuntu2204# conf t
    ubuntu2204(config)# ip route 3.2.4.0/24 6.5.5.11 loop3
    ubuntu2204(config)# nexthop-group nh2
    ubuntu2204(config-nh-group)# nexthop 6.5.5.12
    ubuntu2204(config-nh-group)# exi
    ubuntu2204(config)# ip route 3.22.4.0/24 6.5.5.12
    crash
    """

    r1 = tgen.gears["r1"]
    r1.vtysh_multicmd(
        """
    conf t
    nexthop-group nh2
    exit
    ip route 3.22.4.0/24 6.5.5.12
    """
    )
    output = r1.net.checkRouterCores()
    assert not output.strip()


# a prefix-list and an access-list named case, with one entry each
PLIST = "/frr-filter:lib/prefix-list[type='ipv4'][name='case']"
ACL = "/frr-filter:lib/access-list[type='ipv4'][name='case']"


def case_list(kind, entry):
    "The list case of kind (prefix-list, access-list) with entry, as model data."
    return {
        "frr-filter:lib": {kind: [{"type": "ipv4", "name": "case", "entry": [entry]}]}
    }


def case_entries(router, xpath):
    "The entries of the list at xpath in mgmtd's running datastore."
    tree = datastore(router, "running", xpath)
    kinds = ("frr-filter:prefix-list", "frr-filter:access-list")
    lists = [v for k, v in tree.items() if k in kinds]
    assert len(lists) == 1 and len(lists[0]) == 1, "no list at %s: %s" % (xpath, tree)
    return lists[0][0]["entry"]


def test_choice_case_switch(tgen):
    """An edit that moves a list entry to the other case of a YANG choice
    replaces the old case, as a native edit and in the section of a file
    loaded with vtysh -f: a prefix-list entry from a prefix to any, an
    access-list entry from a destination network to any."""
    r1 = tgen.gears["r1"]
    prefix = {"sequence": 10, "action": "permit", "ipv4-prefix": "10.0.0.0/8"}
    native_edit_ok(r1, "merge", "/", case_list("prefix-list", prefix))
    deny_any = {"sequence": 10, "action": "deny", "any": [None]}
    native_edit_ok(r1, "merge", "/", case_list("prefix-list", deny_any))
    assert case_entries(r1, PLIST) == [deny_any]

    network = {"address": "10.10.10.0", "mask": "0.0.0.255"}
    entry = {"sequence": 1, "action": "permit", "source-any": [None]}
    native_edit_ok(
        r1,
        "merge",
        "/",
        case_list("access-list", dict(entry, **{"destination-network": network})),
    )
    any_any = dict(entry, **{"destination-any": [None]})
    section = json.dumps(case_list("access-list", any_any), indent=2)
    fname = topotest.get_file("yang-config json\n" + section + "\n")
    try:
        _, out, err = r1.net.cmd_status("vtysh -f " + fname, warn=False)
    finally:
        os.unlink(fname)
    assert "%" not in out + err and "rror" not in out + err, out + err
    assert case_entries(r1, ACL) == [any_any]
    native_edit_ok(r1, "remove", PLIST)
    native_edit_ok(r1, "remove", ACL)
