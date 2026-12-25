#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The types of a neighbor's BFD leaves are frr-bfd's: detect-multiplier 1
to 255, receive-interval and transmit-interval 10 to 4294967 ms. The
lowest and the highest value of each reach r1's bfdd unchanged (show bfd
peers json of its session to r2), a value outside is refused. r2 runs BGP
without BFD: r1's BFD session stays down and keeps its values.

A profile name is one of frr-bfd's: 1 to 63 characters of ASCII letters,
digits, '.', '_' and '-', the first a letter or a digit. A name with any
other character, or of 64 characters, is refused by the schema, from the
neighbor and from its group, also while BFD is not enabled.
"""

import json
import os
import sys

import pytest
from lib.mgmt_edit import edit_refused
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from neighbor_lib import (
    BGP,
    INSTANCE,
    MODULE,
    R1,
    R2,
    commit,
    established,
    loads_ok,
    peer,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd, pytest.mark.bfdd]

LOWEST = {"detect-multiplier": 1, "receive-interval": 10, "transmit-interval": 10}
HIGHEST = {
    "detect-multiplier": 255,
    "receive-interval": 4294967,
    "transmit-interval": 4294967,
}
NAMES = [
    ("neighbor", "é" * 32, "Unsatisfied pattern"),
    ("neighbor", "p" * 64, "Unsatisfied length"),
    ("group", "-p", "Unsatisfied pattern"),
    ("group", "p" * 64, "Unsatisfied length"),
]
OUTSIDE = [
    ("detect-multiplier", 0),
    ("receive-interval", 9),
    ("receive-interval", 4294968),
    ("transmit-interval", 9),
    ("transmit-interval", 4294968),
]


@pytest.fixture(scope="module")
def tgen(request):
    "r1 (bgpd --model, bfdd) and r2 (bgpd --model) on one switch."
    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(extra_daemons=[("bgpd", "--model"), "bfdd"])
    tgen.gears["r2"].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def bfd_peer(router, address):
    "router's bfdd session to address (show bfd peers json), {} if none."
    for entry in json.loads(router.vtysh_cmd("show bfd peers json")):
        if entry.get("peer") == address:
            return entry
    return {}


def runs(r1, wanted):
    "A check: r1's bfdd runs its session to r2 with each value of wanted."

    def check():
        got = bfd_peer(r1, R2)
        if not got:
            return "r1's bfdd has no session to r2"
        wrong = {
            key: got.get(key) for key, value in wanted.items() if got.get(key) != value
        }
        return "r1's session to r2 runs %s, not %s" % (wrong, wanted) if wrong else None

    return check


def neighbor_bfd(values):
    return {MODULE: {"neighbor": [{"address": R2, "bfd": values}]}}


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    peer(r2, 65002)
    tree = dict(INSTANCE)
    tree["neighbor"] = [
        {
            "address": R2,
            "remote-as": 65002,
            "timers": {"connect-retry": 1},
            "bfd": {"enabled": True},
        }
    ]
    commit(r1, tree)
    wait_for(established(r2, R1), "r2 never reached r1")
    wait_for(
        runs(r1, {"detect-multiplier": 3, "receive-interval": 300}),
        "no BFD session with the defaults",
    )


@pytest.mark.parametrize("values", [LOWEST, HIGHEST], ids=["lowest", "highest"])
def test_reaches_bfdd(tgen, values):
    "Each value as it is set, at r1's bfdd."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    commit(r1, {"neighbor": [{"address": R2, "bfd": values}]})
    wait_for(runs(r1, values), "the values did not reach bfdd")


@pytest.mark.parametrize(
    "leaf,value", OUTSIDE, ids=["%s-%d" % (leaf, value) for leaf, value in OUTSIDE]
)
def test_outside_refused(tgen, leaf, value):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_refused(
        r1,
        "merge",
        BGP,
        neighbor_bfd({leaf: value}),
        "Unsatisfied range",
        BGP,
        unchanged=runs(r1, HIGHEST),
    )


@pytest.mark.parametrize(
    "where,name,message",
    NAMES,
    ids=["%s-%s" % (where, message.split()[1]) for where, _, message in NAMES],
)
def test_profile_name_refused(tgen, where, name, message):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    if where == "neighbor":
        data = neighbor_bfd({"profile": name})
    else:
        data = {MODULE: {"group": [{"name": "G", "bfd": {"profile": name}}]}}
    edit_refused(r1, "merge", BGP, data, message, BGP, unchanged=runs(r1, HIGHEST))
