#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What leaf does when somebody else changes its next hops and groups, when the
kernel refuses one, and when the peers of a segment change, for both forms of
its VXLAN device. See l2_nhg_common.py for the topology. Each test starts from
the state at rest.
"""

import os
import sys

import pytest
from lib import topotest
from lib.mgmt_edit import config_loads_ok

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from l2_nhg_common import (  # noqa: E402
    COUNT,
    H1,
    H2,
    LO,
    ROUTERS,
    carrier,
    delete_next_hop,
    expect,
    expect_reached,
    kernel_peers,
    known_at_both,
    next_hop_to,
    next_hops,
    number_of,
    reach,
    rest,
    run,
    segment_is,
    speak,
    start,
    zebra_peers,
    zebra_segment,
)

# a change by another program is repaired within this many seconds
REPAIR = 15


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = start(request.module, request.module.MODE)
    yield tgen
    tgen.stop_topology()


@pytest.fixture
def leaf(tgen):
    "leaf, at rest."
    rest(tgen)
    return tgen.gears["leaf"]


def test_the_configuration_loads(tgen):
    "Every router takes its configuration."
    for name in ROUTERS:
        config_loads_ok(tgen.gears[name])


def test_frames_go_to_one_peer(leaf):
    "Each frame to a segment's host goes to one of the segment's peers."
    reach(leaf, H1, "pe1", "pe2")
    reach(leaf, H2, "pe1", "pe2")


def test_the_show_has_the_kernels_word(leaf):
    "The groups and the next hops stand, and the show says how many groups have each."
    for segment in ("es1", "es2"):
        state = zebra_segment(leaf, segment)["nexthopGroupState"]
        assert state["state"] == "stands" and "errno" not in state, state
        assert "answeredSecondsAgo" in state and "nextTryMsecs" not in state, state
    shown = {
        nh["vtep"]: (nh["nexthopState"]["state"], nh["refCnt"], nh["namedBy"])
        for nh in leaf.vtysh_cmd("show evpn l2-nh json", isjson=True)
    }
    assert shown == {LO["pe1"]: ("stands", 2, 2), LO["pe2"]: ("stands", 2, 2)}


def test_a_peer_comes_and_goes(tgen, leaf):
    """pe3 joins es1 and leaves it: the group changes in place, so H1's row is not
    written, and frames follow the peers."""
    path = os.path.join(leaf.gearlogdir, "fdb-monitor.log")
    with open(path, "w", encoding="utf-8") as out:
        monitor = leaf.popen(["bridge", "monitor", "fdb"], stdout=out)
        try:
            number = number_of(leaf, "es1")
            carrier(tgen.gears["pe3"], "es1", True)
            expect(segment_is(leaf, "es1", "pe1", "pe2", "pe3"), "pe3 joins")
            reach(leaf, H1, "pe1", "pe2", "pe3")
            carrier(tgen.gears["pe3"], "es1", False)
            expect(segment_is(leaf, "es1", "pe1", "pe2"), "pe3 leaves")
            reach(leaf, H1, "pe1", "pe2")
            assert number_of(leaf, "es1") == number
            # one message that has to be there: the monitor listens
            row = "00:00:5e:00:53:77 dev p1 vlan 10 master static"
            run(leaf, "bridge fdb add %s" % row, "bridge fdb del %s" % row)

            def heard():
                with open(path, encoding="utf-8") as got:
                    return None if "53:77" in got.read() else "nothing"

            expect(heard, "the monitor's messages")
        finally:
            monitor.terminate()
            monitor.wait(timeout=30)
    with open(path, encoding="utf-8") as got:
        lines = [line for line in got if H1 in line and "nhid" in line]
    assert not lines, "H1's row was written: %s" % lines


def test_a_group_is_deleted(leaf):
    """Another program deletes es1's group, H1's row goes with it. Both come back,
    and frames go to one peer again."""
    delete_next_hop(leaf, number_of(leaf, "es1"))
    whole = segment_is(leaf, "es1", "pe1", "pe2")
    expect_reached(whole, "es1 is whole again", leaf, H1, "pe1", "pe2", count=REPAIR)


def test_everything_is_deleted(leaf):
    "Another program deletes all FDB next hops and groups: all of them come back."
    things = {i: t for i, t in next_hops(leaf).items() if "fdb" in t}
    # a group goes with its last member, so the groups first
    delete_next_hop(leaf, *sorted(things, key=lambda i: "gateway" in things[i]))
    for segment, mac in (("es1", H1), ("es2", H2)):
        what = "%s is whole again" % segment
        whole = segment_is(leaf, segment, "pe1", "pe2")
        expect_reached(whole, what, leaf, mac, "pe1", "pe2", count=REPAIR)


def test_a_next_hop_is_deleted(leaf):
    "Another program deletes the next hop to pe1: both groups have it again."
    delete_next_hop(leaf, next_hop_to(leaf, "pe1"))
    for segment in ("es1", "es2"):
        what = "%s is whole again" % segment
        expect(segment_is(leaf, segment, "pe1", "pe2"), what, REPAIR)


def test_a_peer_comes_after_a_next_hop_was_deleted(tgen, leaf):
    "The next hop to pe1 was deleted by another program. pe3 joins and is used."
    delete_next_hop(leaf, next_hop_to(leaf, "pe1"))
    carrier(tgen.gears["pe3"], "es1", True)

    def joined():
        known = zebra_peers(leaf, "es1")
        return None if LO["pe3"] in known else "zebra has %s" % known

    expect(joined, "zebra has pe3 as a peer of es1")

    def used():
        there = kernel_peers(leaf, "es1") or []
        return None if LO["pe3"] in there else "the kernel's group has %s" % there

    expect(used, "es1's group has the new peer", REPAIR)
    expect(segment_is(leaf, "es1", "pe1", "pe2", "pe3"), "es1 is whole", REPAIR)


def test_a_peer_goes_after_a_next_hop_was_deleted(tgen, leaf):
    """The next hop to pe1 was deleted by another program. pe2 leaves es1 and stays
    in es2: es1's group does not have it any more."""
    delete_next_hop(leaf, next_hop_to(leaf, "pe1"))
    carrier(tgen.gears["pe2"], "es1", False)

    def left():
        known = zebra_peers(leaf, "es1")
        return None if known == [LO["pe1"]] else "zebra has %s" % known

    expect(left, "zebra has pe1 alone as a peer of es1")

    def unused():
        there = kernel_peers(leaf, "es1") or []
        return "the kernel's group has %s" % there if LO["pe2"] in there else None

    expect_reached(unused, "es1's group has lost pe2", leaf, H1, "pe1", count=REPAIR)
    expect(segment_is(leaf, "es1", "pe1"), "es1 has pe1", REPAIR)


@pytest.fixture
def taken(tgen, leaf):
    """es2 has ended, and another program has next hops, which are no groups, at the
    first numbers that no group has. Then es2 starts again. Gives those numbers."""
    kind = number_of(leaf, "es1") & ~COUNT
    for name in ("pe1", "pe2"):
        carrier(tgen.gears[name], "es2", False)

    def ended():
        return "leaf has es2" if zebra_segment(leaf, "es2") else None

    expect(ended, "es2 ends", 60)
    numbers = [kind | i for i in range(1, 25) if kind | i not in next_hops(leaf)]
    run(leaf, *("ip nexthop add id %d blackhole" % i for i in numbers))
    for name in ("pe1", "pe2"):
        carrier(tgen.gears[name], "es2", True)

    def peers():
        speak(tgen.gears["pe1"], "es2", H2)
        known = zebra_peers(leaf, "es2")
        if known != [LO["pe1"], LO["pe2"]]:
            return "zebra has %s" % known
        # what H2 says while the port comes up is lost
        shown = leaf.vtysh_cmd("show evpn mac vni 100 mac %s json" % H2, isjson=True)
        return None if shown.get(H2, {}).get("type") == "remote" else "H2: %s" % shown

    expect(peers, "es2 has its peers and its host at zebra")
    yield numbers
    give_back(leaf, numbers)


def give_back(leaf, numbers):
    "The other program deletes those of its next hops that are still there."
    there = next_hops(leaf)
    left = [i for i in numbers if there.get(i, {}).get("blackhole", 0) is None]
    delete_next_hop(leaf, *left)


def test_another_program_has_the_free_numbers(leaf, taken):
    "zebra's group gets a number that nobody has, and the other program keeps its own."
    whole = segment_is(leaf, "es2", "pe1", "pe2")
    expect_reached(whole, "es2 is whole", leaf, H2, "pe1", "pe2", count=REPAIR)
    assert number_of(leaf, "es2") not in taken
    there = next_hops(leaf)
    lost = [i for i in taken if there.get(i, {}).get("blackhole", 0) is not None]
    assert not lost, "the other program has lost %s" % lost


@pytest.fixture
def replaced(leaf):
    """Another program has deleted es2's group and has a next hop at its number, which
    is no group. Gives the number."""
    number = number_of(leaf, "es2")
    batch = "nexthop del id %d\\nnexthop add id %d blackhole\\n" % (number, number)

    def replace():
        # zebra can be faster, and has its group there again
        status, out, _ = leaf.net.cmd_status(
            "printf '%s' | ip -batch - 2>&1" % batch, warn=False
        )
        return out if status else None

    expect(replace, "a next hop at the number of es2's group", REPAIR)
    yield number
    give_back(leaf, [number])


def test_a_foreign_next_hop_has_the_number(leaf, replaced):
    "zebra's group takes the place of what another program has put at its number."
    whole = segment_is(leaf, "es2", "pe1", "pe2")
    expect_reached(whole, "es2 is whole", leaf, H2, "pe1", "pe2", count=REPAIR)


@pytest.mark.usefixtures("replaced")
def test_a_refused_group_is_not_active(leaf):
    "zebra calls the group active if the kernel has it, and only then."

    def agree():
        flags = zebra_segment(leaf, "es2").get("flags", [])
        there = kernel_peers(leaf, "es2")
        if ("nexthopGroupActive" in flags) == isinstance(there, list):
            return None
        return "zebra's flags %s, the kernel has %s" % (flags, there)

    expect(agree, "zebra says what the kernel has", REPAIR)


def test_a_refused_group_is_tried_again(leaf, replaced):
    "The other program gives the number back: es2 gets its group."
    give_back(leaf, [replaced])
    expect(segment_is(leaf, "es2", "pe1", "pe2"), "es2 is whole", REPAIR)


def test_the_group_of_the_own_segment_is_deleted(tgen, leaf):
    """pe1 has H1 on its own es1, and pe2 has it too. pe1's port goes down, H1's row
    points to pe1's group for es1. Another program deletes that: it comes back."""
    pe1, pe2 = tgen.gears["pe1"], tgen.gears["pe2"]
    expect(known_at_both(pe1, pe2, "es1"), "pe1 has H1 and knows that pe2 has it")
    carrier(pe1, "es1", False)
    expect(segment_is(pe1, "es1", "pe2"), "pe1 has H1 behind pe2")
    delete_next_hop(pe1, number_of(pe1, "es1"))
    whole = segment_is(pe1, "es1", "pe2")
    expect_reached(whole, "es1 is whole again at pe1", pe1, H1, "pe2", count=REPAIR)
