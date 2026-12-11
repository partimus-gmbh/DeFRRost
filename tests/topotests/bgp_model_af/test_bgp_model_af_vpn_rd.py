#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The VPN networks of one RD in a model bgpd live in a table of their own
below the RD (bgp_af_network_set(), bgp_af_network_unset(), called by
the rd lists of the family). That table goes with the RD's last network:
the tree's entries of an RD made, their label changed and removed leave
no table behind. The count of bgpd's tables is read from r1's memory
statistics ("BGP table").

- An rd-as2 65007:7 entry with label 10, then 20 and 30 (in place), then
  removed: r1 holds fewer tables than with it (the RD's table went).
- The same once more: no table more than after the first removal.

The RD's table of the RIB (the route r1 sends) is not counted on: bgpd
keeps it after the last route of the RD.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lists_lib import start, up, vtysh_json
from scalars_lib import commit, family, remove, wait_for

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

NAMES = ("r1", "r3")
PREFIX = "10.61.1.0/24"
RD = "65007:7"
ENTRY_PATH = (
    "ipv4-vpn/network/rd-as2[administrator='65007'][assigned-number='7']"
    "[prefix='%s']" % PREFIX
)


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request, NAMES)
    yield tgen
    tgen.stop_topology()


def bgp_tables(router):
    """How many tables router's bgpd holds (its memory statistics). vtysh
    answers {"bgpd": {"bgpd": [...], "libfrr": [...]}}: the daemon, then
    its memory groups (tests/topotests/show_memory_json)."""
    memory = vtysh_json(router, "show memory bgpd json")
    groups = memory.get("bgpd", {})
    for memtype in groups.get("bgpd", []) if isinstance(groups, dict) else []:
        if memtype.get("name") == "BGP table":
            return memtype.get("currentAllocations")
    return None


def r3_label_is(r3, label):
    "A check: r3 has r1's route of PREFIX in RD with label (None: no route)."

    def check():
        route = vtysh_json(r3, "show bgp ipv4 vpn rd %s %s json" % (RD, PREFIX))
        got = [path.get("remoteLabels") for path in route.get(RD, {}).get("paths", [])]
        want = [[label]] if label is not None else []
        if got != want:
            return "r3 has %s %s with %s, not %s" % (RD, PREFIX, got, want)
        return None

    return check


def entry_cycle(tgen):
    """The entry made, its label changed twice and removed. The count of
    tables with the entry and after its removal."""
    r1, r3 = tgen.gears["r1"], tgen.gears["r3"]
    for label in (10, 20, 30):
        entry = {
            "administrator": 65007,
            "assigned-number": 7,
            "prefix": PREFIX,
            "label": label,
        }
        commit(r1, family("ipv4-vpn", {"network": {"rd-as2": [entry]}}))
        wait_for(r3_label_is(r3, label), "label %d at r3" % label)
    with_entry = bgp_tables(r1)
    remove(r1, ENTRY_PATH)
    wait_for(r3_label_is(r3, None), "the network gone from r3")
    return with_entry, bgp_tables(r1)


def test_the_sessions_come_up(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    up(tgen, NAMES)
    assert bgp_tables(tgen.gears["r1"]) is not None, "no table count of r1's bgpd"


def test_the_rd_table_goes_with_its_last_network(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    with_entry, after = entry_cycle(tgen)
    assert after < with_entry, "%d tables with the entry, %d after it" % (
        with_entry,
        after,
    )

    again_with, again_after = entry_cycle(tgen)
    assert (
        again_after == after
    ), "%d tables after the first removal, %d after the second" % (
        after,
        again_after,
    )
    assert again_with == with_entry, "%d tables with the entry, then %d" % (
        with_entry,
        again_with,
    )
