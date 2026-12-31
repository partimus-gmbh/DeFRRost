#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Edits whose data holds no node. The data of a create, a merge or a replace
is an instance of what it writes (RFC 8040 sections 4.4.1 and 4.5): {} and
an XML text without an element are refused with a message that names the
XPath, by the MD-CLI's edit and by mgmtd's native edit, whatever the XPath
names. A leaf-list value named by its predicate is no parent of anything:
create takes it from the leaf-list's parent. The candidate and running stay
as they were and mgmtd goes on.
"""

import json
import os

import pytest
from lib.md_cli import md, md_ok
from lib.mgmt_edit import datastore, mgmtd_sound, native_edit_refused
from lib.topogen import Topogen

pytestmark = [pytest.mark.mgmtd, pytest.mark.staticd]

CWD = os.path.dirname(os.path.realpath(__file__))

ROOT = "/frr-services:services"
MODULE = "frr-services:services"
VPLS = ROOT + "/vpls[name='A']"
DNS = VPLS + "/irb/router-advertisement/dns"
SERVER = DNS + "/server[.='2001:db8::1']"

TARGETS = {
    "container": ROOT,
    "nested-container": DNS,
    "list-entry": VPLS,
    "leaf": VPLS + "/vrf",
    "leaf-list-value": SERVER,
}
WORDS = ["create", "merge", "replace"]
NOTHING = [("json", "{}"), ("xml", "<!-- nothing -->")]


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "r1/frr.conf"), daemons=["zebra", "staticd"]
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


def services(node, name):
    return datastore(node, name, ROOT).get(MODULE, {})


def entry_there(node):
    "running holds the bridge domain A and nothing else of the services."
    want = {"vpls": [{"name": "A"}]}
    if services(node, "running") != want:
        md_ok(
            node,
            [
                "edit-config exclusive",
                "edit replace %s %s" % (ROOT, json.dumps({MODULE: want})),
                "commit",
                "quit-config",
            ],
        )
    assert services(node, "running") == want


@pytest.mark.parametrize("fmt,data", NOTHING, ids=["json", "xml"])
@pytest.mark.parametrize("word", WORDS)
@pytest.mark.parametrize("target", TARGETS)
def test_edit_without_a_node(tgen, target, word, fmt, data):
    "The MD-CLI refuses the edit and names its XPath."
    r1 = tgen.gears["r1"]
    entry_there(r1)
    before = services(r1, "running")
    xpath = TARGETS[target]
    out = md(
        r1,
        [
            "edit-config exclusive",
            "edit %s %s %s %s" % (word, xpath, fmt, data),
            "commit",
            "quit-config",
        ],
    )
    refusals = [line for line in out.splitlines() if xpath in line]
    assert refusals and refusals[0].startswith("%"), out
    assert services(r1, "running") == before
    assert services(r1, "candidate") == before
    mgmtd_sound(r1)


@pytest.mark.parametrize("word", WORDS)
@pytest.mark.parametrize("target", TARGETS)
def test_native_edit_without_a_node(tgen, target, word):
    "mgmtd's native edit refuses it too, in JSON and in XML."
    r1 = tgen.gears["r1"]
    entry_there(r1)
    xpath = TARGETS[target]
    native_edit_refused(r1, word, xpath, {}, xpath, [ROOT])
    native_edit_refused(r1, word, xpath, "<!-- nothing -->", xpath, [ROOT], fmt="xml")
    mgmtd_sound(r1)


def test_leaf_list_value_is_created_below_its_parent(tgen):
    "A value named by its predicate is refused as a parent, this is its create."
    r1 = tgen.gears["r1"]
    entry_there(r1)
    data = {"frr-services:server": ["2001:db8::1"]}
    out = md_ok(
        r1,
        [
            "edit-config exclusive",
            "edit create %s %s" % (DNS, json.dumps(data)),
            "compare",
            "discard",
            "quit-config",
        ],
    )
    assert "2001:db8::1" in out, out
    assert services(r1, "candidate") == {"vpls": [{"name": "A"}]}


if __name__ == "__main__":
    import sys

    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
