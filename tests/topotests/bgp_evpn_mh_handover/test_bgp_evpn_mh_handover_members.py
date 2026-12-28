#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Members of a single-active segment that do not see the election the same way, or do
not say the communities of a handover: the VLAN is not opened beside one that has it.
"""

import os
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import evpn_wire as wire
from lib.mgmt_edit import edits_ok, native_edit_ok

from handover_events import (
    GONE,
    ONE_HANDOVER,
    asks,
    begin,
    end,
    leaf1_forwards,
    prefer,
)
from handover_frames import Frames
from handover_lab import (
    ASN,
    ES_PORT,
    ESI,
    LO,
    MEMBERS,
    NODE,
    REFLECTORS,
    SEGMENT,
    VLANS,
    announce,
    domain_path,
    handover,
    lab,
    member,
    merge,
    paths,
    run,
    says,
    segment,
    stays,
    way_to_node,
    within,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    yield from lab(request)


@pytest.fixture(autouse=True)
def start(tgen):
    leaf1_forwards(tgen)


ALL_EVIS = {"start": VLANS[0], "end": VLANS[-1]}
RANGE = SEGMENT + "/df-election/evi-range[start='%d']" % VLANS[0]
# a VLAN that waits for so long counts in the show
LONG = 10


def waiting(leaf):
    "How many EVIs of the segment wait for longer than LONG."
    return segment(leaf).get("handover", {}).get("waitsLong")


def counted(leaf, count):
    "A check: so many EVIs of the leaf wait for long."

    def check():
        got = waiting(leaf)
        return None if got == count else "%s: %s wait" % (leaf.name, got)

    return check


def told_of_long(leaf):
    "How often bgpd of the leaf warned of VNIs that wait for long, and said it is over."
    log = leaf.net.getLog("log", "bgpd")
    return [log.count(line) for line in ("VNIs wait to be opened here", "no VNI waits")]


def lowest_wins(leaf, on):
    "In all EVIs of the leaf the lowest preference is to forward. It is not announced."
    if on:
        merge(leaf, **{"df-election": {"evi-range": [ALL_EVIS]}})
    else:
        edits_ok(leaf, [("remove", RANGE, None)])


def test_settings_differ(tgen):
    """By the settings of leaf3 it wins itself, by those of the others leaf1 does.
    leaf1 is open and stays it, leaf3 asks and says so. Then all are the same."""
    leaf3 = tgen.gears["leaf3"]
    before = told_of_long(leaf3)
    try:
        with Frames(tgen) as frames:
            within(20, frames.open_at("leaf1"), "leaf1 forwards")
            lowest_wins(leaf3, True)
            within(20, asks(leaf3), "leaf3 asks")
            within(LONG + 10, counted(leaf3, len(VLANS)), "leaf3 waits for long")
            still = frames.open_at("leaf1")()
            for name in ("leaf1", "leaf2"):
                lowest_wins(tgen.gears[name], True)
            within(20, frames.open_at("leaf3"), "leaf3 forwards when all agree")
            within(20, counted(leaf3, 0), "and waits no more")
        frames.one_forwarder(ONE_HANDOVER)
        assert still is None, still
        # one line for all VLANs
        lines = [now - then for now, then in zip(told_of_long(leaf3), before)]
        assert lines == [1, 1], "the log has %s more" % lines
    finally:
        for name in MEMBERS:
            lowest_wins(tgen.gears[name], False)


def test_settings_differ_from_the_start(tgen):
    """The same with nobody open: leaf1 and leaf3 each win by their own settings. Both
    ask, none opens beside the other, and one of them does when they agree."""
    leaf1, leaf3 = tgen.gears["leaf1"], tgen.gears["leaf3"]
    lowest_wins(leaf3, True)
    try:
        for name in MEMBERS:
            end(tgen, name, "bgpd")
        with Frames(tgen) as frames:
            for name in MEMBERS:
                begin(tgen, name, "bgpd")
            time.sleep(LONG + 30)
            lowest_wins(leaf3, False)
            within(30, frames.open_at("leaf1"), "leaf1 forwards when all agree")
        assert not frames.two_open(), str(frames)
        within(20, counted(leaf1, 0), "nobody waits")
    finally:
        # there to be removed, also when the block above has done it
        lowest_wins(leaf3, True)
        lowest_wins(leaf3, False)


def numbers_differ(leaf, v):
    "The number of the EVI of the first VLAN at this leaf alone, None: the VNI."
    path = domain_path(VLANS[0]) + "/evi"
    if v is None:
        edits_ok(leaf, [("remove", path, None)])
    else:
        edits_ok(leaf, [("replace", path, {"frr-services:evi": v})])


def elects(tgen, **election):
    "How the members elect, all alike."
    for name in MEMBERS:
        merge(tgen.gears[name], **{"df-election": election})


def member_names(leaf, vni, name, number):
    "A check: the EVI of the VNI has this number at the member name, as the leaf hears it."

    def check():
        found = member(leaf, vni, LO[name]) or {"paths": []}
        got = {path.get("question", "").replace(".", "")[:6] for path in found["paths"]}
        return None if got == {"%06x" % number} else "%s: %s" % (leaf.name, got)

    return check


def kept_closed(leaf, vni, name, number, own):
    "A check: the leaf keeps the VNI closed, for name has this number and it has own."
    want = {"nextHop": LO[name], "number": number, "ownNumber": own}

    def check():
        got = (handover(leaf, vni) or {}).get("keptClosedByNumber")
        return None if got == want else "%s: %s, want %s" % (leaf.name, got, want)

    return check


def told_of_kept(leaf):
    "How often bgpd of the leaf warned of VNIs that are kept closed, and said it is over."
    log = leaf.net.getLog("log", "bgpd")
    return [log.count(line) for line in ("VNIs are kept closed", "no VNI is kept")]


@pytest.mark.parametrize("by", ("modulo", "range"))
def test_number_of_the_evi_differs(tgen, by):
    """leaf1 has another number for the EVI, and the number elects. With modulo 10 gives
    the VLAN to leaf2 of three nodes, and 1011 to leaf1. With a range that has 10 alone
    in it the lowest preference has it by 10, leaf3, and the highest by 1011, leaf1. So
    two nodes elect themselves for as long as that is so: none opens."""
    leaf1 = tgen.gears["leaf1"]
    vlan = VLANS[0]
    winner = "leaf2" if by == "modulo" else "leaf3"
    try:
        with Frames(tgen, vlans=(vlan,), every=4) as frames:
            within(20, frames.open_at("leaf1"), "leaf1 forwards")
            numbers_differ(leaf1, 1011)
            for name in MEMBERS:
                if by == "modulo":
                    merge(tgen.gears[name], **{"df-election": {"algorithm": by}})
                else:
                    lowest_wins(tgen.gears[name], True)
            within(10, frames.open_at(None), "nobody forwards")
            stays(LONG, frames.open_at(None), "nobody forwards")
            within(5, kept_closed(leaf1, vlan, "leaf2", vlan, 1011), "leaf1")
            for name in ("leaf2", "leaf3"):
                leaf = tgen.gears[name]
                within(5, kept_closed(leaf, vlan, "leaf1", 1011, vlan), name)
            numbers_differ(leaf1, None)
            within(20, frames.open_at(winner), winner + " forwards when all agree")
        both = frames.two_open()
        assert not both, "two leaves were open: %s" % frames
    finally:
        for name in MEMBERS:
            lowest_wins(tgen.gears[name], False)
        elects(tgen, algorithm="preference")
        # there to be removed, also when the block above has done it
        numbers_differ(leaf1, 1011)
        numbers_differ(leaf1, None)


def bridged_in(leaf, vlans):
    "The VLANs of the first two VNIs at the leaf, None: it has none."
    for vlan in VLANS[:2]:
        # there to be removed
        run(
            leaf,
            "bridge vlan add vid %d dev vxlan0" % vlan,
            "bridge vlan del vid %d dev vxlan0" % vlan,
        )
    for vni, vlan in zip(VLANS, vlans[:2]):
        if vlan is None:
            continue
        run(
            leaf,
            "bridge vlan add vid %d dev vxlan0" % vlan,
            "bridge vlan add vid %d dev vxlan0 tunnel_info id %d" % (vlan, vni),
        )


@pytest.mark.parametrize("vlans", ((11, None), (11, 10)), ids=("one", "swapped"))
def test_vlan_of_the_vni_differs(tgen, vlans):
    """Two nodes, no ``evi``. leaf1 has VNI 10 in VLAN 10 and leaf2 has it in VLAN 11, so
    with modulo each of them elects itself. None opens, and the log has one line however
    many VNIs there are."""
    leaf1, leaf2, leaf3 = (tgen.gears[name] for name in MEMBERS)
    vni = VLANS[0]
    before = told_of_kept(leaf1)
    try:
        run(leaf3, "ip link set %s down" % ES_PORT)
        bridged_in(leaf2, vlans)
        within(
            20, member_names(leaf1, vni, "leaf2", vlans[0]), "leaf1 hears of VLAN 11"
        )
        with Frames(tgen, vlans=(vni,), every=4) as frames:
            within(20, frames.open_at("leaf1"), "leaf1 forwards by its preference")
            for leaf in (leaf1, leaf2):
                merge(leaf, **{"df-election": {"algorithm": "modulo"}})
            within(10, frames.open_at(None), "nobody forwards")
            stays(LONG, frames.open_at(None), "nobody forwards")
            within(5, kept_closed(leaf1, vni, "leaf2", vlans[0], vni), "leaf1")
            within(5, kept_closed(leaf2, vni, "leaf1", vni, vlans[0]), "leaf2")
            bridged_in(leaf2, VLANS)
            within(20, frames.open_at("leaf1"), "leaf1 forwards when both agree")
        both = frames.two_open()
        assert not both, "two leaves were open: %s" % frames
        lines = [now - then for now, then in zip(told_of_kept(leaf1), before)]
        assert lines == [1, 1], "the log has %s more" % lines
    finally:
        bridged_in(leaf2, VLANS)
        elects(tgen, algorithm="preference")
        run(leaf3, "ip link set %s up" % ES_PORT)


def test_number_differs_and_the_election_agrees(tgen):
    """The VLAN ID of a VNI is each leaf's own matter, and it numbers the EVI. leaf2 has
    another number, and neither hears the question of the other. So the VLAN moves
    behind the wait for a member that says nothing of a handover."""
    leaf2 = tgen.gears["leaf2"]
    vlan = VLANS[0]
    try:
        numbers_differ(leaf2, 1010)
        with Frames(tgen, vlans=(vlan,), every=5) as frames:
            within(20, frames.open_at("leaf1"), "leaf1 forwards")
            prefer(leaf2, 400)
            within(10, frames.open_at("leaf2"), "leaf2 forwards")
            prefer(leaf2, 200)
            within(10, frames.open_at("leaf1"), "leaf1 forwards again")
        frames.one_forwarder(GONE + ONE_HANDOVER)
    finally:
        # there to be removed, also when the block above has done it
        numbers_differ(leaf2, 1010)
        numbers_differ(leaf2, None)


#
# a member that does not say the communities
#


def sros(preference):
    """NODE as a member that says no word of a handover, as SR OS does: its Ethernet
    Segment route and its Ethernet A-D routes."""
    esi = wire.esi_bytes(ESI)
    rd = NODE + ":7"
    es_import = wire.es_import_ec(":".join("%02x" % octet for octet in esi[1:7]))
    segment_route = {
        "rd": rd,
        "nlri": wire.type4_nlri(rd, esi, NODE).hex(),
        "ecom": (es_import + wire.df_election_ec(2, preference)).hex(),
        "nexthop": NODE,
    }
    targets = b"".join(wire.rt_ec(ASN, vni) for vni in VLANS)
    label = wire.encap_ec() + wire.esi_label_ec(single_active=True)
    per_es = {
        "rd": rd,
        "nlri": wire.type1_nlri(rd, esi, wire.MAX_ET, 0).hex(),
        "ecom": (targets + label).hex(),
        "nexthop": NODE,
    }
    return [segment_route, per_es] + [says(v, wire.l2_attr_ec()) for v in VLANS]


def test_peer_without_the_mark(tgen):
    """A member that says no mark takes over: leaf1 closes at once, for that one opens
    3 s behind our words whatever we do. It gives back: leaf1 waits for 3 s."""
    try:
        for name in MEMBERS:
            way_to_node(tgen.gears[name], True)
        for name in tgen.peers:
            announce(tgen, name, *sros(50))
        within(
            20,
            lambda: None if member(tgen.gears["leaf1"], 10, NODE) else "not there",
            "the node is a member",
        )
        with Frames(tgen) as frames:
            within(20, frames.open_at("leaf1"), "leaf1 forwards beside it")
            for name in tgen.peers:
                announce(tgen, name, *sros(400))
            closed = within(10, frames.open_at(None), "nobody of us forwards")
            for name in tgen.peers:
                announce(tgen, name, *sros(50))
            opened = within(20, frames.open_at("leaf1"), "leaf1 forwards again")
        assert not frames.two_open(), str(frames)
        # beside the time in which open_at() sees that no frame comes any more
        assert closed < 2.5, "closed after %.1f s" % closed
        assert GONE - 0.5 < opened < GONE + 2.5, "open after %.1f s" % opened
    finally:
        for name in tgen.peers:
            announce(tgen, name)
        for name in MEMBERS:
            tgen.gears[name].run("ip route del %s/32" % NODE)


def without_the_words(leaf, direction, on):
    "bgpd of the leaf takes the communities of a handover out of the routes."
    neighbors = [
        "/frr-vrf:vrf[name='default'][type='underlay']/frr-bgp:bgp"
        "/neighbor[address='%s']/address-family/l2vpn-evpn/%s-route-map"
        % (LO[name], direction)
        for name in REFLECTORS
    ]
    policy = "/frr-bgp-policy:bgp-policy"
    if not on:
        for neighbor in neighbors:
            native_edit_ok(leaf, "remove", neighbor)
        native_edit_ok(leaf, "remove", "/frr-route-map:lib/route-map[name='WORDS']")
        native_edit_ok(
            leaf, "remove", policy + "/extended-community-list[name='WORDS']"
        )
        return
    entry = {
        "sequence": 10,
        "action": "permit",
        "set-action": [
            {
                "action": "frr-bgp-route-map:extended-comm-list-delete",
                "rmap-set-action": {"frr-bgp-route-map:comm-list-name": "WORDS"},
            }
        ],
    }
    family = {"l2vpn-evpn": {direction + "-route-map": "WORDS"}}
    tree = {
        "frr-bgp-policy:bgp-policy": {
            "extended-community-list": [
                {
                    "name": "WORDS",
                    "type": "expanded",
                    "entry": [
                        {"sequence": 5, "action": "permit", "regex": "^handover-"}
                    ],
                }
            ]
        },
        "frr-route-map:lib": {"route-map": [{"name": "WORDS", "entry": [entry]}]},
        "frr-vrf:vrf": [
            {
                "name": "default",
                "frr-bgp:bgp": {
                    "neighbor": [
                        {"address": LO[name], "address-family": family}
                        for name in REFLECTORS
                    ]
                },
            }
        ],
    }
    native_edit_ok(leaf, "merge", "/", tree)


@pytest.mark.parametrize("direction", ["import", "export"])
def test_the_words_are_taken_out(tgen, direction):
    """A route map of leaf1 takes the communities out of what it hears, or says.
    leaf2 takes over and gives back, and never are two open. A missing answer costs a
    wait of 30 s at most."""
    leaf1, leaf2 = tgen.gears["leaf1"], tgen.gears["leaf2"]
    reads, of = (leaf1, "leaf2") if direction == "import" else (leaf2, "leaf1")

    def marks(there):
        def check():
            found = paths(reads, 10, LO[of]).values()
            wrong = len(found) != 2 or any(path["mark"] != there for path in found)
            return "%s" % list(found) if wrong else None

        return check

    without_the_words(leaf1, direction, True)
    try:
        within(30, marks(False), "the words are out")
        with Frames(tgen) as frames:
            within(20, frames.open_at("leaf1"), "leaf1 forwards")
            prefer(leaf2, 400)
            within(50, frames.open_at("leaf2"), "leaf2 forwards")
            prefer(leaf2, 200)
            within(50, frames.open_at("leaf1"), "leaf1 forwards again")
            time.sleep(2)
        frames.one_forwarder(30 + GONE)
    finally:
        without_the_words(leaf1, direction, False)
        within(30, marks(True), "the words are back")


#
# what is about one VLAN
#


def test_equal_targets_change_hands(tgen):
    "Two VLANs with the same route targets go to leaf2, each by its own question."
    path = domain_path(20) + "/route-target"
    both = [{"global-admin": ASN, "local-admin": target} for target in (10, 20)]
    data = {
        "frr-services:route-target": {"import": {"as2": both}, "export": {"as2": both}}
    }
    try:
        for name in MEMBERS:
            edits_ok(tgen.gears[name], [("replace", path, data)])
        time.sleep(5)
        with Frames(tgen, vlans=(10, 20), every=2) as frames:
            within(20, frames.open_at("leaf1"), "leaf1 forwards")
            prefer(tgen.gears["leaf2"], 400)
            within(20, frames.open_at("leaf2"), "leaf2 forwards")
            time.sleep(2)
        frames.one_forwarder(ONE_HANDOVER)
    finally:
        for name in MEMBERS:
            edits_ok(tgen.gears[name], [("remove", path, None)])


def test_filter_of_somebody_else(tgen):
    """A filter that is not ours lets every frame pass in front of ours. leaf1 cannot
    show that it closed, so it says "open" and nobody opens beside it."""
    leaf1, leaf2 = tgen.gears["leaf1"], tgen.gears["leaf2"]
    rule = "dev %s %s pref 1 protocol all matchall"
    try:
        with Frames(tgen) as frames:
            within(20, frames.open_at("leaf1"), "leaf1 forwards")
            for hook in ("ingress", "egress"):
                run(leaf1, "tc filter add %s action ok" % (rule % (ES_PORT, hook)))
            prefer(leaf2, 400)
            time.sleep(8)
            still = frames.open_at("leaf1")()
            for hook in ("ingress", "egress"):
                run(leaf1, "tc filter del %s" % (rule % (ES_PORT, hook)))
            within(30, frames.open_at("leaf2"), "leaf2 forwards")
        frames.one_forwarder(GONE + ONE_HANDOVER)
        assert still is None, still
    finally:
        for hook in ("ingress", "egress"):
            leaf1.run("tc filter del %s" % (rule % (ES_PORT, hook)))


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
