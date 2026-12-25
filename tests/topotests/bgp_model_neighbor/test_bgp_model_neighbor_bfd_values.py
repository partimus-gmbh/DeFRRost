#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A neighbor's BFD values as r1's bfdd runs them: a leaf the neighbor sets
is set, also where it equals bfdd's default, and a leaf it leaves unset
takes the profile's value, else the default ("Unset: the profile's value,
else 3", frr-bgp's bfd container).

For each of detect-multiplier, receive-interval and transmit-interval:
the neighbor leaves it unset, sets it to the default and sets it to
another value, each under the profile P of frr-bfd, which sets all three
to values of its own, and under no profile. r1's bfdd shows the values its
session to r2 runs with (show bfd peers json). r2 runs BGP without BFD:
r1's BFD session stays down and keeps its values.
"""

import json
import os
import sys

import pytest
from lib.mgmt_edit import edits_ok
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

NEIGHBOR = "/neighbor[address='%s']" % R2
BFD = "/frr-bfd:bfd"

# Each value: bfdd's default, the profile's value, the neighbor's other.
VALUES = {
    "detect-multiplier": (3, 5, 7),
    "receive-interval": (300, 700, 900),
    "transmit-interval": (300, 800, 1000),
}
PROFILE = {"name": "P"}
PROFILE.update({leaf: values[1] for leaf, values in VALUES.items()})

CELLS = ["unset", "default", "other"]
CASES = [
    (leaf, cell, profile)
    for profile in (True, False)
    for leaf in VALUES
    for cell in CELLS
]
IDS = [
    "%s-%s-%s" % (leaf, cell, "under-the-profile" if profile else "without-profile")
    for leaf, cell, profile in CASES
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


def runs(r1, **wanted):
    """A check: r1's bfdd runs its session to r2 with each value of wanted
    (detect-multiplier=3 as detect_multiplier=3)."""

    def check():
        got = bfd_peer(r1, R2)
        if not got:
            return "r1's bfdd has no session to r2"
        for name, value in wanted.items():
            key = name.replace("_", "-")
            if got.get(key) != value:
                return "r1's session to r2 runs %s %s, not %s: %s" % (
                    key,
                    got.get(key),
                    value,
                    got,
                )
        return None

    return check


def set_bfd(r1, bfd):
    "The neighbor's bfd container becomes bfd, in one commit."
    edits_ok(
        r1,
        [
            ("remove", BGP + NEIGHBOR + "/bfd", None),
            ("merge", BGP, {MODULE: {"neighbor": [{"address": R2, "bfd": bfd}]}}),
        ],
    )


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)


def test_session_with_the_profile(tgen):
    """The profile P in frr-bfd, r1's neighbor r2 with BFD under P: the
    session runs P's values."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    edits_ok(r1, [("merge", BFD, {"frr-bfd:bfd": {"profile": [PROFILE]}})])
    peer(r2, 65002)
    tree = dict(INSTANCE)
    tree["neighbor"] = [
        {
            "address": R2,
            "remote-as": 65002,
            "timers": {"connect-retry": 1},
            "bfd": {"enabled": True, "profile": "P"},
        }
    ]
    commit(r1, tree)
    wait_for(established(r2, R1), "r2 never reached r1")
    wanted = {leaf.replace("-", "_"): values[1] for leaf, values in VALUES.items()}
    wait_for(runs(r1, **wanted), "the session does not run the profile's values")


@pytest.mark.parametrize("leaf,cell,profile", CASES, ids=IDS)
def test_value(tgen, leaf, cell, profile):
    """leaf left unset, set to the default or set to another value, under
    P or without a profile. Set: its own value. Unset: P's value, else the
    default. The other two values are unset: P's, else the defaults."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    bfd = {"enabled": True}
    if profile:
        bfd["profile"] = "P"
    default, of_profile, other = VALUES[leaf]
    if cell == "default":
        bfd[leaf] = default
    elif cell == "other":
        bfd[leaf] = other
    set_bfd(r1, bfd)

    wanted = {}
    for name, values in VALUES.items():
        unset = values[1] if profile else values[0]
        if name != leaf or cell == "unset":
            wanted[name.replace("-", "_")] = unset
        else:
            wanted[name.replace("-", "_")] = bfd[name]
    wait_for(
        runs(r1, **wanted),
        "%s %s %s" % (leaf, cell, "under P" if profile else "without a profile"),
        count=20,
    )
