#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A node counts for an EVI of a segment only while both its Ethernet A-D routes for it
are there, as soon as one node of the segment says so (AC-DF, RFC 8584 section 4). See
election_lab.py for the topology.
"""

import ipaddress
import json
import os
import sys

import pytest
from lib import topotest
from lib.evpn_df_election import HIGHEST, MODULO, say
from lib.mgmt_edit import edit_ok, edits_ok

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

import election_lab as lab
from election_lab import ALL, LO, NONE, ONE, OTHER, PAIR, SOON, SROS1, VLANS

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

SERVICES = "/frr-services:services"
SEND = SERVICES + "/domain[name='dc']/evpn/multihoming/ead-evi-send"
AC_DF = 0x4000
LONE = VLANS[4]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    yield from lab.lab(request)


def ports(leaf1, leaf2):
    "The VLANs that the leaves let out to h1, h2 has all of its own all the time."
    return {("leaf1", "h1"): leaf1, ("leaf2", "h1"): leaf2, **OTHER}


def peer(*communities, vlans=VLANS, per_es=True):
    "The routes of a member with the address SROS1."
    return [lab.scripted_route(SROS1, *communities)] + lab.ad_routes(
        SROS1, vlans, per_es
    )


def is_member(tgen):
    for name in PAIR:
        topotest.expect_within(
            lambda leaf=tgen.gears[name]: lab.has_es_route(leaf, SROS1),
            None,
            20,
            "the route of the peer at " + name,
        )


def vlan_at_port(leaf, vlan, there):
    what = "add" if there else "del"
    lab.run(leaf, "bridge vlan %s vid %d dev %s" % (what, vlan, ONE.port))


def ead_evi_send(leaf, on):
    if on:
        edit_ok(leaf, "remove", SEND)
        return
    multihoming = {"multihoming": {"ead-evi-send": "disable"}}
    content = {
        "frr-services:services": {"domain": [{"name": "dc", "evpn": multihoming}]}
    }
    edit_ok(leaf, "merge", SERVICES, content)


def ac_influenced(leaf, segment=ONE, **election):
    lab.edit_segment(leaf, segment, **{"ac-influenced": False, **election})


def test_vlan_of_one_leaf_is_forwarded_there(tgen):
    """A VLAN is on the port of leaf2 only, which has the lower preference: it
    forwards that VLAN, and leaf1 has the others as before."""
    lab.start(tgen)
    leaf = tgen.gears["leaf1"]
    vlan_at_port(leaf, LONE, False)
    try:
        lab.opened(tgen, ports(ALL - {LONE}, {LONE}), "the VLAN is at leaf2 alone")
        got = lab.copies(tgen)
        assert got == {host: dict.fromkeys(VLANS, 1) for host in ("h1", "h2")}
    finally:
        vlan_at_port(leaf, LONE, True)
    lab.opened(tgen, ports(ALL, NONE), "the VLAN is back at leaf1")


def test_peer_counts_when_its_ad_routes_are_here(tgen):
    """The peer has the best preference. Its Ethernet Segment route is first, the A-D
    routes come later: until then leaf1 goes on, for each EVI on its own."""
    lab.start(tgen)
    best = [say(HIGHEST, AC_DF, 300)]
    some = frozenset(VLANS[:10])
    lab.announce(tgen, *peer(*best, vlans=(), per_es=False))
    is_member(tgen)
    lab.stays(tgen, ports(ALL, NONE), "no A-D route is here", seconds=5)
    lab.announce(tgen, *peer(*best, vlans=()))
    lab.stays(tgen, ports(ALL, NONE), "the A-D route per ES is alone", seconds=2)
    lab.announce(tgen, *peer(*best, vlans=some))
    lab.opened(tgen, ports(ALL - some, NONE), "the peer has half of the VLANs")
    lab.announce(tgen, *peer(*best))
    lab.opened(tgen, ports(NONE, NONE), "the peer has all VLANs")
    lab.announce(tgen, *peer(*best, per_es=False))
    lab.opened(tgen, ports(ALL, NONE), "the A-D route per ES has gone")


def test_peer_withdraws_one_evi(tgen):
    "The peer forwards, and withdraws the A-D route of one VLAN: leaf1 has it then."
    lab.start(tgen)
    best = [say(HIGHEST, AC_DF, 300)]
    lab.announce(tgen, *peer(*best))
    is_member(tgen)
    lab.opened(tgen, ports(NONE, NONE), "the peer forwards")
    lab.announce(tgen, *peer(*best, vlans=ALL - {LONE}))
    lab.opened(tgen, ports({LONE}, NONE), "the VLAN is not at the peer")
    lab.announce(tgen, *peer(*best))
    lab.opened(tgen, ports(NONE, NONE), "it is back")


def test_no_ead_evi_beside_a_peer_with_the_bit(tgen):
    """Our leaves send no A-D routes per EVI. The peer goes by them and forwards
    every VLAN: ours forward none of them beside it."""
    lab.start(tgen)
    try:
        for name in PAIR:
            ead_evi_send(tgen.gears[name], False)
        lab.announce(tgen, *peer(say(MODULO, AC_DF)))
        is_member(tgen)
        lab.opened(tgen, ports(NONE, NONE), "the peer alone stands")
        lab.stays(tgen, ports(NONE, NONE), "the peer alone stands")
    finally:
        lab.announce(tgen)
        for name in PAIR:
            ead_evi_send(tgen.gears[name], True)


def test_no_ead_evi_on_all(tgen):
    """No leaf sends A-D routes per EVI, and none asks the others for them: one of
    each broadcast, as with them."""
    lab.start(tgen)
    try:
        for name in lab.LEAVES:
            ead_evi_send(tgen.gears[name], False)
        lab.opened(tgen, ports(ALL, NONE), "leaf1 forwards")
        lab.stays(tgen, ports(ALL, NONE), "leaf1 forwards")
        got = lab.copies(tgen)
        assert got == {host: dict.fromkeys(VLANS, 1) for host in ("h1", "h2")}
    finally:
        for name in lab.LEAVES:
            ead_evi_send(tgen.gears[name], True)


def test_modulo_counts_who_has_the_vlan(tgen):
    """Three members with modulo, the peer has the first ten VLANs only: these are
    divided by three and the others by two."""
    lab.start(tgen)
    has = frozenset(VLANS[:10])
    for name in PAIR:
        lab.edit_segment(tgen.gears[name], ONE, algorithm="modulo")
    community = say(MODULO, AC_DF)
    lab.announce(tgen, *peer(community, vlans=has))
    is_member(tgen)
    two = {name: [community] for name in PAIR}
    by_three = lab.elected({**two, SROS1: [community]})
    by_two = lab.elected(two)
    want = {
        port: (by_three[port] & has) | (by_two[port] - has)
        for port in (("leaf1", "h1"), ("leaf2", "h1"))
    }
    assert want != by_three and want != by_two
    lab.opened(tgen, {**want, **OTHER}, "modulo of those that have the VLAN")


@pytest.mark.parametrize("members", (2, 3))
@pytest.mark.parametrize("algorithm", ("preference", "modulo"))
def test_ac_df_mismatch_is_told(tgen, algorithm, members):
    """leaf2 does not say AC-DF, the others do: both leaves show who does not, tell it
    once in the log, and once that it is over. AC-DF stays in use. With modulo and
    three members a node that does not follow it can forward beside another."""
    lab.start(tgen)
    for name in PAIR:
        lab.edit_segment(tgen.gears[name], ONE, algorithm=algorithm)
    if members == 3:
        alg = MODULO if algorithm == "modulo" else HIGHEST
        lab.announce(tgen, *peer(say(alg, AC_DF, 50 if alg else 0)))
        is_member(tgen)

    def mismatch(leaf):
        return lab.bgp_segment(leaf).get("mismatch")

    def settled():
        "Three routes that come one behind the other can differ for a moment."
        have = {name: mismatch(tgen.gears[name]) for name in PAIR}
        return None if not any(have.values()) else json.dumps(have)

    topotest.expect_within(settled, None, SOON, "all say AC-DF")
    before = {
        name: len(lab.log_lines(tgen.gears[name], ONE.esi, "mismatch")) for name in PAIR
    }

    def lines(name):
        return lab.log_lines(tgen.gears[name], ONE.esi, "mismatch")[before[name] :]

    ac_influenced(tgen.gears["leaf2"], algorithm=algorithm)
    others = [LO["leaf1"]] + ([SROS1] if members == 3 else [])
    want = {
        "capabilities": [
            {
                "capability": "AC-DF",
                "saidBy": sorted(others, key=ipaddress.ip_address),
                "notSaidBy": [LO["leaf2"]],
            }
        ],
        "inUse": algorithm,
        "fallback": False,
        "acDfInUse": True,
        "twoForwardersPossible": algorithm == "modulo" and members == 3,
    }
    for name in PAIR:
        leaf = tgen.gears[name]
        topotest.expect_within(
            lambda at=leaf: mismatch(at), want, SOON, "the mismatch at " + name
        )
        listed = leaf.vtysh_cmd("show bgp l2vpn evpn es json", isjson=True)
        assert {es["esi"]: "mismatch" in es for es in listed} == {
            ONE.esi: True,
            lab.TWO.esi: False,
        }
        assert len(lines(name)) == 1, lines(name)
        assert LO["leaf2"] in lines(name)[0] or name == "leaf2", lines(name)
        assert "AC-DF" in lines(name)[0], lines(name)
        assert ("two nodes can forward" in lines(name)[0]) == want[
            "twoForwardersPossible"
        ], lines(name)

    lab.edit_segment(tgen.gears["leaf2"], ONE, algorithm=algorithm)
    for name in PAIR:
        topotest.expect_within(
            lambda at=name: mismatch(tgen.gears[at]), None, SOON, "all say it again"
        )
        assert len(lines(name)) == 2, lines(name)
        assert "over" in lines(name)[1], lines(name)


NEW = range(1001, 1201)


def new_vlans(tgen, vpls):
    "VLANs of a commit at both leaves: their devices are there, bgpd is not told yet."
    vids = "%d-%d" % (NEW[0], NEW[-1])
    vnis = "%d-%d" % (NEW[0] + 5000, NEW[-1] + 5000)
    for name in PAIR:
        leaf = tgen.gears[name]
        lab.run(
            leaf,
            "bridge vlan add dev vxlan0 vid " + vids,
            "bridge vlan add dev vxlan0 vid %s tunnel_info id %s" % (vids, vnis),
            "bridge vlan add dev %s vid %s" % (ONE.port, vids),
        )
    for name in PAIR:
        edits_ok(
            tgen.gears[name],
            [
                (
                    "merge",
                    SERVICES,
                    {"frr-services:services": {"vpls": vpls[at : at + 10]}},
                )
                for at in range(0, len(vpls), 10)
            ],
        )


def test_many_vlans_in_one_commit(tgen):
    """200 bridge domains come in one commit, on leaf1 first: leaf2 has the routes of
    leaf1 before it has the domains. It imports them, and opens none meanwhile."""
    lab.start(tgen)
    leaf = tgen.gears["leaf2"]
    path = os.path.join(leaf.gearlogdir, "zebra.log")

    def roles():
        with open(path, encoding="utf-8", errors="replace") as lines:
            return [line for line in lines if "df-change es " + ONE.esi in line]

    before = len(roles())
    vpls = [
        {
            "name": "bd%d" % vlan,
            "domain": [{"name": "dc", "evpn": {"vni": vlan + 5000}}],
        }
        for vlan in NEW
    ]
    new_vlans(tgen, vpls)

    def elected():
        out = leaf.vtysh_cmd("show bgp l2vpn evpn es-evi json detail", isjson=True)
        mine = [
            evi for evi in out if evi["esi"] == ONE.esi and evi["vni"] >= NEW[0] + 5000
        ]
        done = [
            evi
            for evi in mine
            if evi.get("election", {}).get("primary") == LO["leaf1"]
            and evi["election"].get("told") == "not forwarder"
        ]
        return len(mine), len(done)

    try:
        topotest.expect_within(
            elected, (len(NEW), len(NEW)), 60, "leaf1 forwards them all"
        )
        opened = [line for line in roles()[before:] if "for 0 of" not in line]
        assert not opened, "leaf2 opened some: %s" % opened
    finally:
        for name in PAIR:
            edits_ok(
                tgen.gears[name],
                [
                    ("remove", SERVICES + "/vpls[name='%s']" % bd["name"], None)
                    for bd in vpls
                ],
            )
            lab.run(
                tgen.gears[name],
                "bridge vlan del dev %s vid %d-%d" % (ONE.port, NEW[0], NEW[-1]),
                "bridge vlan del dev vxlan0 vid %d-%d" % (NEW[0], NEW[-1]),
            )
