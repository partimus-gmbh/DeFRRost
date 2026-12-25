#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Who forwards the broadcast of each VLAN to an Ethernet segment, when a member of
it sends the routes an SR OS sends. The settings of our leaves are the ones of
today, see election_lab.py for the topology.
"""

import json
import os
import sys

import pytest
from lib import topotest
from lib.evpn_df_election import AC_DF, HIGHEST, HRW, LOWEST, MODULO, say
from lib.evpn_segment import no_segment_ok

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

import election_lab as lab
import recorded
from election_lab import ALL, LO, NONE, ONE, OTHER, PAIR, PEER, SOON, SROS1, SROS2

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    yield from lab.lab(request)


def ours(leaf1=200, leaf2=100):
    "What the routes of our leaves say with these preferences."
    return {
        "leaf1": lab.own_say("leaf1", preference=leaf1),
        "leaf2": lab.own_say("leaf2", preference=leaf2),
    }


def both(leaf1, leaf2):
    "Ports for ONE beside those of the segment nobody touches."
    return {("leaf1", "h1"): leaf1, ("leaf2", "h1"): leaf2, **OTHER}


def joined(tgen, originator, leaves=PAIR):
    "The route of the member is at the leaves of the segment."
    for name in leaves:
        topotest.expect_within(
            lambda leaf=tgen.gears[name]: lab.has_es_route(leaf, originator),
            None,
            20,
            "the route",
        )


def test_two_leaves(tgen):
    "The higher preference forwards every VLAN, for each segment its own one."
    lab.start(tgen)
    got = lab.copies(tgen)
    assert got == {host: dict.fromkeys(lab.VLANS, 1) for host in ("h1", "h2")}


@pytest.mark.parametrize("leaves", (("leaf1",), PAIR), ids=("one", "two"))
@pytest.mark.parametrize("name", ("MODULO", "MODULO_NO_AC_DF"))
def test_peer_with_modulo_leaves_us_our_part(tgen, name, leaves):
    """The peer has modulo, the default of SR OS, our leaves say preference: all
    use modulo, over the VLAN ID and the originators as numbers. Without the
    capability AC-DF it sends no community at all, which is modulo too."""
    lab.start(tgen)
    if "leaf2" not in leaves:
        no_segment_ok(tgen.gears["leaf2"], ONE.port)
    body = getattr(recorded, name)
    lab.announce(tgen, *lab.member(lab.recorded_route(body)))
    joined(tgen, SROS1, leaves)
    says = ours()
    members = {leaf: says[leaf] for leaf in leaves}
    members[SROS1] = lab.said(body)
    want = {**lab.elected(members), **OTHER}
    assert all(want[(leaf, "h1")] not in (ALL, NONE) for leaf in leaves)
    lab.opened(tgen, want, "modulo of %d members" % len(members))
    # and back to the preference when it goes
    lab.announce(tgen)
    alone = lab.elected({leaf: says[leaf] for leaf in leaves})
    lab.opened(tgen, {**alone, **OTHER}, "the peer has gone")


@pytest.mark.parametrize(
    "communities",
    (
        [say(MODULO)],
        [say(HRW)],
        [say(LOWEST, 0, 100)],
        [say(5, 0, 100)],
        [say(31, 0, 100)],
        [say(HIGHEST, 0, 300), say(HIGHEST, 0, 300)],
    ),
    ids=("modulo", "hrw", "lowest", "unassigned", "experimental", "twice"),
)
def test_another_algorithm(tgen, communities):
    "Each algorithm that is not ours, and two communities, end in modulo for all."
    lab.start(tgen)
    lab.announce(tgen, *lab.member(lab.scripted_route(SROS1, *communities)))
    joined(tgen, SROS1)
    want = {**lab.elected({**ours(), SROS1: communities}), **OTHER}
    lab.opened(tgen, want, "modulo of three members")


@pytest.mark.parametrize(
    "name",
    (
        "PREFERENCE",
        "PREFERENCE_NO_AC_DF",
        "NON_REVERTIVE",
        "PREFERENCE_300",
        "NON_REVERTIVE_500",
    ),
)
def test_peer_with_preference(tgen, name):
    """The preference decides, whatever other bits the peer has: no unequal bitmap
    is a reason for modulo, and do not preempt is none against a higher one."""
    lab.start(tgen)
    body = getattr(recorded, name)
    lab.announce(tgen, *lab.member(lab.recorded_route(body)))
    joined(tgen, SROS2 if name == "NON_REVERTIVE_500" else SROS1)
    higher = name in ("PREFERENCE_300", "NON_REVERTIVE_500")
    want = both(NONE if higher else ALL, NONE)
    lab.opened(tgen, want, "the preference of the peer")
    lab.stays(tgen, want, "the preference of the peer")


def test_equal_preference_goes_to_do_not_preempt(tgen):
    "The peer has the higher address, our preference and the bit: it forwards."
    lab.start(tgen)
    lab.edit_segment(tgen.gears["leaf1"], ONE, preference=100)
    lab.announce(tgen, *lab.member(lab.recorded_route(recorded.NON_REVERTIVE)))
    joined(tgen, SROS1)
    lab.opened(tgen, both(NONE, NONE), "the peer is not to be preempted")


def test_only_the_bits_change(tgen):
    "The peer sends its route again, with do not preempt set and taken away."
    lab.start(tgen)
    lab.edit_segment(tgen.gears["leaf1"], ONE, preference=100)
    lab.announce(tgen, *lab.member(lab.recorded_route(recorded.PREFERENCE)))
    joined(tgen, SROS1)
    lab.opened(tgen, both(ALL, NONE), "equal in all, the lowest address")
    lab.announce(tgen, *lab.member(lab.recorded_route(recorded.NON_REVERTIVE)))
    lab.opened(tgen, both(NONE, NONE), "the bit is set")
    lab.announce(tgen, *lab.member(lab.recorded_route(recorded.PREFERENCE)))
    lab.opened(tgen, both(ALL, NONE), "the bit is taken away")


@pytest.mark.parametrize(
    "originator, nexthop, want",
    ((SROS1, PEER, ALL), (PEER, SROS1, NONE)),
    ids=("above", "below"),
)
def test_member_is_its_originator(tgen, originator, nexthop, want):
    """The preference is equal, a policy gave the peer's route another next hop: the
    lower originator forwards, on both sides."""
    lab.start(tgen)
    lab.edit_segment(tgen.gears["leaf1"], ONE, preference=100)
    community = lab.said(recorded.PREFERENCE)
    lab.announce(
        tgen, *lab.member(lab.scripted_route(originator, *community, nexthop=nexthop))
    )
    joined(tgen, originator)
    lab.opened(
        tgen, both(want, NONE), "leaf1 is %s, the peer %s" % (LO["leaf1"], originator)
    )
    lab.stays(tgen, both(want, NONE), "the order of the originators")


def test_a_vlan_comes_to_the_port(tgen):
    "One VLAN leaves the port of the segment and comes back to it at both leaves."
    lab.start(tgen)
    vlan = lab.VLANS[3]
    for name in PAIR:
        lab.run(tgen.gears[name], "bridge vlan del vid %d dev %s" % (vlan, ONE.port))
    lab.opened(tgen, both(ALL - {vlan}, NONE), "the VLAN is not at the port")
    for name in PAIR:
        lab.run(tgen.gears[name], "bridge vlan add vid %d dev %s" % (vlan, ONE.port))
    lab.opened(tgen, both(ALL, NONE), "the VLAN is back")
    lab.stays(tgen, both(ALL, NONE), "the VLAN is back")


def test_no_preference_of_a_segment_that_left(tgen):
    "The entry of leaf1 goes and leaf2 stays a member: no old preference is shown."
    lab.start(tgen)
    leaf = tgen.gears["leaf1"]
    no_segment_ok(leaf, ONE.port)

    def remote():
        flags = lab.zebra_segment(leaf).get("flags", [])
        return None if "remote" in flags and "local" not in flags else flags

    topotest.expect_within(remote, None, 20, "the segment is a remote one")
    assert "election" not in lab.bgp_segment(leaf), "bgpd shows the old one"
    assert "dfPreference" not in lab.zebra_segment(leaf), "zebra shows one"


def test_a_mismatch_is_told(tgen):
    """What the members say differs, by one bit and then by the algorithm: a line in
    the log at each change, and the show has it as long as it lasts."""
    lab.start(tgen)
    leaf = tgen.gears["leaf1"]
    before = len(lab.log_lines(leaf, ONE.esi, "mismatch"))
    assert "mismatch" not in lab.bgp_segment(leaf)

    def shown(*words):
        have = json.dumps(lab.bgp_segment(leaf).get("mismatch"))
        return None if all(word in have for word in words) else "mismatch: %s" % have

    def told(count, *words):
        lines = lab.log_lines(leaf, ONE.esi, "mismatch")[before:]
        assert len(lines) == count, "%d lines and not %d: %s" % (
            len(lines),
            count,
            lines,
        )
        assert all(word in lines[-1] for word in words), lines[-1]

    lab.announce(tgen, *lab.member(lab.recorded_route(recorded.PREFERENCE_NO_AC_DF)))
    joined(tgen, SROS1)
    topotest.expect_within(
        lambda: shown(SROS1, "AC-DF"), None, SOON, "the bit is shown"
    )
    told(1, SROS1, "AC-DF")
    listed = leaf.vtysh_cmd("show bgp l2vpn evpn es json", isjson=True)
    assert {es["esi"]: "mismatch" in es for es in listed} == {
        ONE.esi: True,
        lab.TWO.esi: False,
    }

    # nothing new: the same UPDATE once more, and our port for a moment
    lab.say_again(tgen, recorded.PREFERENCE_NO_AC_DF)
    host = tgen.gears["h1"]
    lab.run(host, "ip link set h1-eth0 down")
    lab.opened(tgen, both(NONE, ALL), "leaf1's port is down")
    lab.run(host, "ip link set h1-eth0 up")
    lab.opened(tgen, both(ALL, NONE), "leaf1's port is back", lab.START)
    told(1)

    lab.announce(tgen, *lab.member(lab.recorded_route(recorded.MODULO)))
    topotest.expect_within(
        lambda: shown(SROS1, "modulo"), None, SOON, "the algorithm is shown"
    )
    told(2, SROS1, "modulo")
    lab.announce(tgen, *lab.member(lab.recorded_route(recorded.PREFERENCE)))
    topotest.expect_within(
        lambda: "mismatch" in lab.bgp_segment(leaf), False, SOON, "all say the same"
    )
    told(3)


def test_what_our_routes_say(tgen):
    "With nothing set but the preference: algorithm 2, AC-DF, the preference."
    lab.start(tgen)
    for name in PAIR:
        for segment in (ONE, lab.TWO):
            want = [say(HIGHEST, AC_DF, lab.PREFERENCE[segment][name])]
            topotest.expect_within(
                lambda at=(name, segment): lab.sent(tgen, *at),
                want,
                SOON,
                "the community",
            )
