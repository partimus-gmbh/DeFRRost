#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The cost of a commit with many interface neighbors
(test_bgp_model_neighbor_cost for address neighbors): with 10, 100 and 1000
interface neighbors in one peer-group, one commit of an unrelated leaf of the
instance. Each pass of a commit (the departures, the release, the apply)
resolves every interface neighbor by its interface name, a hash lookup
(peer_lookup_by_conf_if(), bgpd/bgpd.c) and not a walk over the instance's list
of peers (Theta(N^2) per pass).

The test logs, for each size, the time of the whole commit as vtysh sees
it and the time bgpd logs for its apply with the release ("BGP model: the
commit applied in N us", bgpd/bgp_model.c). It asserts only that the
commits succeed and that both times are there: a measurement, not a limit.

The neighbors are on interfaces that do not exist, so they have no address
and no session work runs beside the commits. They are added 50 to a
commit, so that no line of vtysh grows large.
"""

import os
import re
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.topolog import logger
from neighbor_lib import (
    INSTANCE,
    backend,
    commit,
    loads_ok,
    log_length,
    log_since,
    start,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

SIZES = [10, 100, 1000]
BATCH = 50
APPLIED = re.compile(r"BGP model: the commit applied in (\d+) us")


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request, ("r1",))
    yield tgen
    tgen.stop_topology()


def interface(index):
    "The name of the interface of the neighbor index; no such interface exists."
    return "nx%d" % index


def add_neighbors(r1, have, want):
    "Add the interface neighbors have to want - 1 in G, BATCH to a commit."
    for first in range(have, want, BATCH):
        last = min(first + BATCH, want)
        commit(
            r1,
            {
                "interface-neighbor": [
                    {"interface": interface(index), "peer-group": "G"}
                    for index in range(first, last)
                ]
            },
        )


def bgpd_time(r1, at):
    "A check: bgpd logged the time of a commit after the log length at."
    found = []

    def check():
        found[:] = [
            int(match.group(1))
            for match in (APPLIED.search(line) for line in log_since(r1, at))
            if match
        ]
        return None if found else "bgpd logged no time of the commit"

    return check, found


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_an_unrelated_commit_by_the_number_of_interface_neighbors(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    tree = dict(INSTANCE)
    tree["peer-group"] = [
        {"name": "G", "remote-as": "external", "transport": {"passive-mode": True}}
    ]
    commit(r1, tree)
    have = 0
    for size in SIZES:
        add_neighbors(r1, have, size)
        have = size
        at = log_length(r1)
        started = time.monotonic()
        commit(r1, {"update-group-coalesce-time": 1000 + size})
        whole = time.monotonic() - started
        check, found = bgpd_time(r1, at)
        wait_for(check, "bgpd logged no time for %d interface neighbors" % size)
        logger.info(
            "Commit cost: %d interface neighbors, an unrelated commit: %.1f ms at "
            "vtysh, bgpd's apply with the release %.1f ms",
            size,
            whole * 1000,
            found[-1] / 1000.0,
        )
