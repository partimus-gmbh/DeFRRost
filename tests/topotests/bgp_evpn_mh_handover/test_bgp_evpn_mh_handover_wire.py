#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What the nodes of a single-active segment say of a VLAN in their Ethernet A-D per
EVI routes, and what a leaf knows of it: each node with each path of its route, over
two reflectors, whether the next hop resolves or not. Nothing decides by it here.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import evpn_wire as wire
from lib import topotest
from lib.mgmt_edit import edits_ok

from handover_lab import (
    ASN,
    ES_PORT,
    ESI,
    LO,
    MEMBERS,
    NODE,
    REFLECTORS,
    VLANS,
    announce,
    answer_ec,
    differs,
    domain_path,
    es_evi,
    handover,
    lab,
    member,
    merge,
    number,
    paths,
    question_ec,
    run,
    says,
    segment,
    sessions,
    stays,
    text,
    way_to_node,
    within,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

OPEN, CLOSED, BACKUP = wire.L2_PRIMARY, 0, wire.L2_BACKUP
RD = NODE + ":10"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    yield from lab(request)


@pytest.fixture(autouse=True)
def quiet(tgen):
    "The peers say nothing and no leaf has a way to NODE, before and after."
    within(90, sessions(tgen), "the sessions of the reflectors")
    yield
    for name in tgen.peers:
        announce(tgen, name)
    for name in MEMBERS:
        tgen.gears[name].run("ip route del %s/32" % NODE)

    def gone():
        left = [n for n in MEMBERS if member(tgen.gears[n], 10, NODE)]
        return "%s still have %s" % (left, NODE) if left else None

    within(20, gone, "nothing of the node is left")


def roles(tgen, vni):
    "A check: leaf1 is open, leaf2 the backup, and each says so to each."

    def check():
        for name in MEMBERS:
            shown = handover(tgen.gears[name], vni)
            if shown is None:
                return "%s shows no handover for VNI %d" % (name, vni)
            wrong = differs(
                shown["says"], {"primary": name == "leaf1", "backup": name == "leaf2"}
            )
            if wrong:
                return "%s says %s" % (name, wrong)
            for other in MEMBERS:
                if other == name:
                    continue
                found = paths(tgen.gears[name], vni, LO[other])
                if sorted(rr for rr, _ in found) != sorted(REFLECTORS):
                    return "%s has of %s: %s" % (name, other, sorted(found))
                for path in found.values():
                    wrong = differs(
                        path,
                        {
                            "layer2Attributes": "one",
                            "primary": other == "leaf1",
                            "backup": other == "leaf2",
                            "mark": True,
                            "ignored": False,
                            "nextHopResolved": True,
                            "stale": False,
                        },
                    )
                    if wrong:
                        return "%s has of %s: %s" % (name, other, wrong)
        return None

    return check


def test_word_of_a_member_in_the_show(tgen):
    within(90, roles(tgen, VLANS[0]), "each leaf knows what the others say")
    within(30, roles(tgen, VLANS[-1]), "of the last VLAN too")
    leaf2 = tgen.gears["leaf2"]
    assert member(leaf2, 10, LO["leaf1"])["primary"] is True
    assert member(leaf2, 10, LO["leaf3"])["primary"] is False
    assert member(leaf2, 10, LO["leaf2"]) is None, "a node is no member for itself"
    # a leaf without a port at the segment only imports the routes
    assert handover(tgen.gears["leaf4"], 10) is None


def ecs_of(tgen, leaf, vni):
    "The extended communities of the leaf's route for the VNI as rr1 sends it."
    for route in tgen.peers["peer1"].rib(LO["rr1"]).values():
        if (
            route.get("type") == 1
            and route.get("etag") == 0
            and route.get("label1") == vni
            and route.get("nexthop") == LO[leaf]
        ):
            return wire.ext_communities(route["attrs"][16][1])
    return None


def test_question_names_its_evi(tgen):
    leaf1, leaf2 = tgen.gears["leaf1"], tgen.gears["leaf2"]

    def named(vni, v):
        def check():
            found = paths(leaf2, vni, LO["leaf1"])
            # the last six digits are the count of the questions
            asked = {path.get("question", "")[:7] for path in found.values()}
            return None if asked == {text(number(v))[:7]} else "%d: %s" % (vni, found)

        return check

    for vni in VLANS:
        within(30, named(vni, vni), "the question of VNI %d" % vni)

    def on_the_wire(v):
        def check():
            ecs = ecs_of(tgen, "leaf1", 10) or []
            ours = [ec[:5] for ec in ecs if ec[0] == 0x8D]
            return None if ours == [question_ec(number(v))[:5]] else "%s" % ecs

        return check

    within(20, on_the_wire(10), "one question and no answer in the route")

    edits_ok(leaf1, [("replace", domain_path(10) + "/evi", {"frr-services:evi": 1010})])
    within(20, named(10, 1010), "the question behind another evi")
    within(20, on_the_wire(1010), "the same in the route")
    # an EVI of that number is not here, so the route is a word about VNI 10
    assert len(paths(leaf2, 10, LO["leaf1"])) == 2
    edits_ok(leaf1, [("remove", domain_path(10) + "/evi", None)])
    within(20, named(10, 10), "the question of before")
    within(20, on_the_wire(10), "the route of before")


def both_say(tgen, *communities):
    for name in tgen.peers:
        announce(tgen, name, says(10, *communities))


def node_is(leaf, count, want):
    "A check: NODE is a member with so many paths, all of them have want."

    def check():
        found = paths(leaf, 10, NODE)
        if len(found) != count:
            return "%s has %d paths of the node: %s" % (leaf.name, len(found), found)
        for path in found.values():
            wrong = differs(path, want)
            if wrong:
                return "%s: %s" % (leaf.name, wrong)
        return None

    return check


def remote_node(leaf):
    "The bridge domain has NODE as a node of the segment."
    vteps = es_evi(leaf, 10).get("vteps", [])
    return any(vtep["vtep_ip"] == NODE for vtep in vteps)


def test_member_not_resolved_from_the_start(tgen):
    leaf2 = tgen.gears["leaf2"]
    both_say(tgen, wire.l2_attr_ec(OPEN), question_ec(number(10)))
    want = {"primary": True, "mark": True, "nextHopResolved": False}
    within(20, node_is(leaf2, 2, want), "a member without a way to it")
    assert member(leaf2, 10, NODE)["primary"] is True
    assert not remote_node(leaf2), "the bridge domain takes no such route"

    way_to_node(leaf2, True)
    want["nextHopResolved"] = True
    within(20, node_is(leaf2, 2, want), "the same member with a way to it")
    within(20, lambda: None if remote_node(leaf2) else "no VTEP", "the import")


def test_next_hop_is_lost(tgen):
    leaf2 = tgen.gears["leaf2"]
    way_to_node(leaf2, True)
    both_say(tgen, wire.l2_attr_ec(OPEN), question_ec(number(10)))
    want = {"primary": True, "nextHopResolved": True}
    within(20, node_is(leaf2, 2, want), "a member with a way to it")

    way_to_node(leaf2, False)
    want["nextHopResolved"] = False
    within(20, node_is(leaf2, 2, want), "the way is lost, the member is not")
    stays(10, node_is(leaf2, 2, want), "the member without a way to it")


def test_route_without_communities(tgen):
    "It is for nobody. The leaf has it in the table, and goes on."
    leaf2 = tgen.gears["leaf2"]
    bare = says(10)
    del bare["ecom"]
    table = "show bgp l2vpn evpn rd %s:10 json" % NODE
    announce(tgen, "peer1", bare)
    within(
        20,
        lambda: (
            None
            if bare["rd"] in json.dumps(leaf2.vtysh_cmd(table, isjson=True))
            else "not in the table"
        ),
        "the route",
    )
    stays(2, node_is(leaf2, 0, {}), "a member by it")
    announce(tgen, "peer1", says(10, wire.l2_attr_ec(CLOSED)))
    within(20, node_is(leaf2, 1, {"mark": False}), "one with a route target behind it")
    announce(tgen, "peer1", bare)
    within(20, node_is(leaf2, 0, {}), "and without it again")
    announce(tgen, "peer1")


def test_two_reflectors_differ(tgen):
    leaf2 = tgen.gears["leaf2"]
    question = number(10, 0x1007)

    def tell(first, second, want, by_path, what):
        "What the node says by each peer, as a member and by each path."
        announce(tgen, "peer1", *first)
        announce(tgen, "peer2", *second)

        def check():
            wrong = differs(member(leaf2, 10, NODE), want)
            if wrong:
                return wrong
            found = paths(leaf2, 10, NODE)
            if set(found) != set(by_path):
                return "paths %s" % sorted(found)
            for key, path_want in by_path.items():
                wrong = differs(found[key], path_want)
                if wrong:
                    return "%s: %s" % (key, wrong)
            return None

        within(20, check, what)

    one, two = ("rr1", RD), ("rr2", RD)
    opened = says(10, wire.l2_attr_ec(OPEN), question_ec(number(10)))
    closed = says(10, wire.l2_attr_ec(CLOSED), question_ec(number(10)))
    asks = says(10, wire.l2_attr_ec(CLOSED), question_ec(question))
    asks_later = says(10, wire.l2_attr_ec(CLOSED), question_ec(question + 0x1000))

    tell(
        [opened],
        [closed],
        {"primary": True, "mark": True},
        {one: {"primary": True}, two: {"primary": False}},
        "open by one path and closed by the other",
    )
    tell(
        [closed],
        [opened],
        {"primary": True, "mark": True},
        {one: {"primary": False}, two: {"primary": True}},
        "the other way round",
    )
    tell(
        [asks_later],
        [asks],
        {"primary": False, "question": text(question + 0x1000)},
        {
            one: {"question": text(question + 0x1000)},
            two: {"question": text(question)},
        },
        "two questions, the later one counts",
    )
    other = NODE + ":77"
    tell(
        [
            opened,
            says(10, wire.l2_attr_ec(CLOSED), question_ec(number(10)), rd=other),
        ],
        [],
        {"primary": True},
        {one: {"primary": True}, ("rr1", other): {"primary": False}},
        "under two RDs",
    )
    tell(
        [says(10, wire.l2_attr_ec(CLOSED))],
        [closed],
        {"primary": False, "mark": True},
        {one: {"mark": False}, two: {"mark": True}},
        "one path without the community",
    )
    tell([], [closed], {"mark": True}, {two: {"mark": True}}, "one path ends")


def test_a_vlan_is_attached_beside_a_forwarder(tgen):
    leaf3 = tgen.gears["leaf3"]
    vni = VLANS[-1]
    within(60, roles(tgen, vni), "all is as at the start")
    run(leaf3, "bridge vlan del vid %d dev %s" % (vni, ES_PORT))
    within(
        20,
        lambda: "still there" if handover(leaf3, vni) else None,
        "the VLAN left the port",
    )
    run(leaf3, "bridge vlan add vid %d dev %s" % (vni, ES_PORT))
    seen = []

    def there():
        shown = handover(leaf3, vni)
        if shown is None:
            return "not at the port"
        seen.append(shown)
        return None

    within(20, there, "the VLAN is back", wait=0.05)
    first = {m["nextHop"]: m for m in seen[0]["members"]}
    assert LO["leaf1"] in first, "the first look has no forwarder: %s" % seen[0]
    assert first[LO["leaf1"]]["primary"] is True
    assert len(first[LO["leaf1"]]["paths"]) == 2
    within(60, roles(tgen, vni), "all is as before")


def warnings(leaf):
    with open(
        os.path.join(leaf.gearlogdir, "bgpd.log"), encoding="utf-8", errors="replace"
    ) as log:
        return [line for line in log if "take the same route targets" in line]


def test_same_route_targets_warn(tgen):
    leaf2 = tgen.gears["leaf2"]
    path = domain_path(20) + "/route-target"
    sharing = {"firstVnis": [10, 20], "vnis": 2}
    # leaf1 has the VLAN 20 too, and what it says of VLAN 10 is not taken for that
    within(60, roles(tgen, 20), "all is as at the start")
    assert "sameRouteTargets" not in segment(leaf2)["handover"]
    before = len(warnings(leaf2))

    targets = [{"global-admin": ASN, "local-admin": t} for t in (10, 20)]
    data = {"frr-services:route-target": {"import": {"as2": targets}}}
    edits_ok(leaf2, [("replace", path, data)])
    within(
        20,
        lambda: differs(segment(leaf2)["handover"], {"sameRouteTargets": sharing}),
        "the line in the show",
    )
    for vni in (10, 20):
        within(20, roles(tgen, vni), "each member once for VNI %d" % vni)
        members = [m["nextHop"] for m in handover(leaf2, vni)["members"]]
        assert members == [LO["leaf1"], LO["leaf3"]]
    assert len(warnings(leaf2)) == before + 1, "one warning"

    # a node that names no EVI can mean either
    announce(tgen, "peer1", says(10, wire.l2_attr_ec(OPEN)))

    def for_both():
        lacks = [vni for vni in (10, 20) if not member(leaf2, vni, NODE)]
        return "not for %s" % lacks if lacks else None

    within(20, for_both, "a path without a question counts for both")
    announce(tgen, "peer1", says(10, wire.l2_attr_ec(OPEN), question_ec(number(10))))

    def for_one():
        has = [vni for vni in (10, 20) if member(leaf2, vni, NODE)]
        return None if has == [10] else "for %s" % has

    within(20, for_one, "a path that names an EVI counts for that one")

    edits_ok(leaf2, [("remove", path, None)])
    within(
        20,
        lambda: (
            "still there" if "sameRouteTargets" in segment(leaf2)["handover"] else None
        ),
        "the line goes",
    )
    assert len(warnings(leaf2)) == before + 1, "no other warning"


Q7, Q8 = question_ec(number(10, 7)), question_ec(number(10, 8))
A7, A8 = answer_ec(number(10, 7)), answer_ec(number(10, 8))
L2, L2_OPEN = wire.l2_attr_ec(CLOSED), wire.l2_attr_ec(OPEN)
NOTHING = {"mark": False, "question": None, "answer": None}

# what the route has, what is read of it, and whether something in it is ignored
ROWS = [
    ("no attributes", (Q7, A8), dict(NOTHING, layer2Attributes="none"), True),
    (
        "attributes that differ",
        (L2, L2_OPEN, Q7),
        dict(NOTHING, layer2Attributes="several", primary=False),
        True,
    ),
    (
        "equal attributes twice",
        (L2_OPEN, L2_OPEN, Q7),
        {"layer2Attributes": "one", "primary": True, "mark": True},
        False,
    ),
    (
        "both flags clear",
        (L2,),
        dict(NOTHING, layer2Attributes="one", primary=False, backup=False),
        False,
    ),
    (
        "a question that asks nothing",
        (L2, question_ec(number(10))),
        {"mark": True, "question": text(number(10)), "answer": None},
        False,
    ),
    (
        "an answer with the count 0",
        (L2, Q7, answer_ec(number(10))),
        {"mark": True, "question": text(number(10, 7)), "answer": None},
        True,
    ),
    ("one question twice", (L2, Q7, Q7, A8), NOTHING, True),
    ("two questions", (L2, Q7, Q8), NOTHING, True),
    (
        "one answer twice",
        (L2, Q7, A8, A8),
        {"mark": True, "question": text(number(10, 7)), "answer": None},
        True,
    ),
    ("an answer without a question", (L2, A8), NOTHING, True),
    (
        "an answer beside open",
        (L2_OPEN, Q7, A8),
        {"primary": True, "mark": True, "answer": None},
        True,
    ),
    (
        "an answer beside the last question",
        (L2, Q7, A8),
        {
            "mark": True,
            "question": text(number(10, 7)),
            "answer": text(number(10, 8)),
        },
        False,
    ),
    (
        "a sub-type that is not known",
        (L2, Q7, b"\x8d\x03" + bytes(6)),
        {"mark": True, "question": text(number(10, 7))},
        False,
    ),
]


@pytest.mark.parametrize(
    "communities,want,ignored", [r[1:] for r in ROWS], ids=[r[0] for r in ROWS]
)
def test_what_is_not_accepted(tgen, communities, want, ignored):
    "By one reflector: the number of equal communities has to come through it."
    leaf2 = tgen.gears["leaf2"]
    within(60, roles(tgen, 10), "all is as at the start")
    before = segment(leaf2)["handover"]["ignored"]
    announce(tgen, "peer1", says(10, *communities))
    want = dict(want, ignored=ignored)
    within(20, node_is(leaf2, 1, want), "what is read of the route")
    counted = segment(leaf2)["handover"]["ignored"] - before
    assert counted == (1 if ignored else 0)


def test_what_is_not_a_word_of_a_member(tgen):
    "The route for all EVIs, and one with the targets of a VLAN that is not here."
    leaf2 = tgen.gears["leaf2"]
    announce(
        tgen,
        "peer1",
        says(10, L2_OPEN, Q7, etag=5),
        says(10, L2_OPEN, Q7, rd=NODE + ":99", targets=(99,)),
        says(11, L2_OPEN, question_ec(number(11))),
    )
    within(
        20,
        lambda: None if member(leaf2, 11, NODE) else "VNI 11 has no such member",
        "the last route is there",
    )
    assert member(leaf2, 10, NODE) is None


def test_all_active_carries_nothing(tgen):
    "The octets of an all-active segment are what they were without all of this."
    want = sorted([wire.rt_ec(ASN, 10), wire.encap_ec()])
    try:
        for name in MEMBERS:
            merge(tgen.gears[name], mode="all-active")

        def plain():
            for name in MEMBERS:
                ecs = ecs_of(tgen, name, 10)
                if ecs is None or sorted(ecs) != want:
                    return "%s: %s" % (name, ecs)
                if handover(tgen.gears[name], 10) is not None:
                    return "%s shows a handover" % name
                if "handover" in segment(tgen.gears[name]):
                    return "%s shows a handover of the segment" % name
            return None

        within(30, plain, "the encapsulation and the route target alone")
        topotest.logger.info("%s is all-active", ESI)
    finally:
        for name in MEMBERS:
            merge(tgen.gears[name], mode="single-active")
    within(90, roles(tgen, 10), "the words are back with the mode")
