#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A native edit of the root with its commit is admitted for the modules of
both engines, and it commits those of the engines it changes. A change an
MD-CLI session has not committed yet stays pending when the edit names
model-driven data that it does not change: neither the edit that changes
nothing at all nor the one that changes a legacy module only commits it.
"""

import json
import os
import shlex

import pytest
from lib.md_cli import terminal
from lib.mgmt_edit import FE_CLIENT, datastore
from lib.topogen import Topogen

pytestmark = [pytest.mark.mgmtd, pytest.mark.staticd]

CWD = os.path.dirname(os.path.realpath(__file__))

KEY_CHAINS = "/frr-key-chain:key-chains"
LO = "/frr-interface:lib/interface[name='lo']"
COMMITTED = {"frr-key-chain:key-chains": {"key-chain": [{"name": "KA"}]}}
LO_TEXT = {
    "frr-interface:lib": {"interface": [{"name": "lo", "description": "edited"}]}
}
SHOW = "vtysh -c 'show mgmt datastore-contents %s xpath %s json'"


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


def root_merge(node, name, data):
    "The shell line of a native merge of data at the root with its commit."
    path = os.path.join(node.gearlogdir, "root-merge-%s.json" % name)
    with open(path, "w", encoding="utf-8") as out:
        json.dump(data, out)
    return "%s --edit merge / --data %s" % (FE_CLIENT, shlex.quote(path))


def chains(text):
    "The names of the key chains in the output of a SHOW."
    tree = json.loads(text)
    found = tree.get("frr-key-chain:key-chains", {}).get("key-chain", [])
    return sorted(entry["name"] for entry in found)


def test_pending_change_stays_pending(tgen):
    r1 = tgen.gears["r1"]
    running = {"shell": SHOW % ("running", KEY_CHAINS)}
    candidate = {"shell": SHOW % ("candidate", KEY_CHAINS)}
    res = terminal(
        r1,
        [
            {"send": "/!md-cli"},
            {"send": "edit-config global"},
            {"send": '/configure key-chains key-chain "KA"'},
            {"send": "commit"},
            running,
            {"send": '/configure key-chains key-chain "KB"'},
            {"shell": root_merge(r1, "nothing", COMMITTED)},
            running,
            candidate,
            {"shell": root_merge(r1, "legacy", dict(COMMITTED, **LO_TEXT))},
            running,
            candidate,
            {"send": "commit"},
            running,
            {"send": "edit remove " + KEY_CHAINS},
            {"send": "commit"},
            {"send": "quit-config"},
        ],
    )
    assert chains(res[4]) == ["KA"], res[4]

    # the edit repeats what running has
    assert chains(res[7]) == ["KA"], res[7]
    assert chains(res[8]) == ["KA", "KB"], res[8]
    assert res[6].split()[0] == "UNCHANGED", res[6]

    # the edit changes the legacy engine and repeats the rest
    assert chains(res[10]) == ["KA"], res[10]
    assert chains(res[11]) == ["KA", "KB"], res[11]
    assert res[9].split()[0] == "CHANGED", res[9]
    assert '"edited"' in json.dumps(datastore(r1, "running", LO))

    # the session's own commit takes its change
    assert chains(res[13]) == ["KA", "KB"], res[13]
