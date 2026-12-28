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

import collections
import ipaddress
import json
import os
import sys

import pytest
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.evpn_df_election import HIGHEST, LOWEST, MODULO, say
from lib.mgmt_edit import edit_ok, edits_ok

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

import election_lab as lab
from election_lab import ALL, ASN, LO, NONE, ONE, OTHER, PAIR, SOON, SROS1, VLANS

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

SERVICES = "/frr-services:services"
MULTIHOMING = SERVICES + "/domain[name='dc']/evpn/multihoming/"
SEND = MULTIHOMING + "ead-evi-send"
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


@pytest.mark.parametrize(
    "influenced, send, receive",
    (
        (None, None, None),
        (True, None, None),
        (False, None, None),
        (None, "disable", None),
        (None, None, "disable"),
        (True, "enable", "enable"),
        (True, "disable", "disable"),
        (False, "enable", "enable"),
    ),
)
def test_who_says_ac_df(tgen, influenced, send, receive):
    """The route of leaf1 has the bit unless it is set not to, or this node sends no
    Ethernet A-D routes per EVI, or was told that the others send none."""
    lab.start(tgen)
    leaf = tgen.gears["leaf1"]
    multihoming = {
        name: value
        for name, value in (("ead-evi-send", send), ("ead-evi-receive", receive))
        if value
    }
    says = influenced is not False and "disable" not in (send, receive)
    try:
        if influenced is not None:
            lab.edit_segment(leaf, ONE, **{"ac-influenced": influenced})
        if multihoming:
            domain = {"name": "dc", "evpn": {"multihoming": multihoming}}
            edit_ok(
                leaf, "merge", SERVICES, {"frr-services:services": {"domain": [domain]}}
            )
        topotest.expect_within(
            lambda: lab.sent(tgen, "leaf1"),
            [say(HIGHEST, AC_DF if says else 0, lab.PREFERENCE[ONE]["leaf1"])],
            SOON,
            "the route of leaf1",
        )
        why = lab.bgp_segment(leaf)["election"].get("acDfNotSaid")
        assert bool(why) == (not says), why
        want = ports(ALL, NONE)
        if send == "disable":
            want = ports(NONE, ALL)
            lab.opened(tgen, want, "leaf2 forwards")
        lab.stays(tgen, want, "one")
    finally:
        for name in multihoming:
            edit_ok(leaf, "remove", MULTIHOMING + name)
        lab.edit_segment(leaf, ONE)


@pytest.mark.parametrize(
    "silent",
    ((), ("leaf2",), ("leaf1",), PAIR),
    ids=("both_say", "leaf1_says", "leaf2_says", "none_says"),
)
@pytest.mark.parametrize("algorithm", tuple(filter(None, lab.ALGORITHM)))
def test_ac_influenced_with_each_algorithm(tgen, algorithm, silent):
    """Each leaf lacks some VLANs at its port. Where one of them says AC-DF, the other
    one has these. Where none does, a VLAN is dark whose forwarder lacks it."""
    lab.start(tgen)
    lacks = {"leaf1": frozenset(VLANS[:4]), "leaf2": frozenset(VLANS[-3:])}
    number = lab.ALGORITHM[algorithm]
    says = {}
    try:
        for name in PAIR:
            leaf = tgen.gears[name]
            for vlan in lacks[name]:
                vlan_at_port(leaf, vlan, False)
            lab.edit_segment(
                leaf,
                ONE,
                algorithm=algorithm,
                **{"ac-influenced": False} if name in silent else {}
            )
            preference = lab.PREFERENCE[ONE][name] if number in (HIGHEST, LOWEST) else 0
            says[name] = [say(number, 0 if name in silent else AC_DF, preference)]
        want = {}
        for name, other in (PAIR, PAIR[::-1]):
            mine = lab.elected(says)[(name, "h1")] - lacks[name]
            want[(name, "h1")] = mine if silent == PAIR else mine | lacks[other]
        lab.opened(tgen, {**want, **OTHER}, "%s, not said by %s" % (algorithm, silent))
        lab.stays(tgen, {**want, **OTHER}, "at rest")
    finally:
        for name in PAIR:
            for vlan in lacks[name]:
                vlan_at_port(tgen.gears[name], vlan, True)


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


def vid_range(first, last):
    "As ip and bridge take it: a range has two ends."
    return "%d-%d" % (first, last) if last > first else str(first)


def some_at_a_time(leaf, edits, some):
    "A command has at most 128 KB, so that many edits a commit."
    for at in range(0, len(edits), some):
        edits_ok(leaf, edits[at : at + some])


def new_vlans(tgen, new):
    "VLANs of a commit at both leaves: their devices are there, bgpd is not told yet."
    vpls = [
        {
            "name": "bd%d" % vlan,
            "domain": [{"name": "dc", "evpn": {"vni": vlan + 5000}}],
        }
        for vlan in new
    ]
    vids = vid_range(new[0], new[-1])
    vnis = vid_range(new[0] + 5000, new[-1] + 5000)
    for name in PAIR:
        leaf = tgen.gears[name]
        lab.run(
            leaf,
            "bridge vlan add dev vxlan0 vid " + vids,
            "bridge vlan add dev vxlan0 vid %s tunnel_info id %s" % (vids, vnis),
            "bridge vlan add dev %s vid %s" % (ONE.port, vids),
        )
    for name in PAIR:
        some_at_a_time(
            tgen.gears[name],
            [
                (
                    "merge",
                    SERVICES,
                    {"frr-services:services": {"vpls": vpls[at : at + 10]}},
                )
                for at in range(0, len(vpls), 10)
            ],
            100,
        )


def no_new_vlans(tgen, new):
    for name in PAIR:
        some_at_a_time(
            tgen.gears[name],
            [("remove", SERVICES + "/vpls[name='bd%d']" % vlan, None) for vlan in new],
            1000,
        )
        lab.run(
            tgen.gears[name],
            "bridge vlan del dev %s vid %s" % (ONE.port, vid_range(new[0], new[-1])),
            "bridge vlan del dev vxlan0 vid " + vid_range(new[0], new[-1]),
        )


def told(leaf, new):
    "How many EVIs of ONE leaf has of new, and for how many it told zebra each word."
    out = leaf.vtysh_cmd("show bgp l2vpn evpn es-evi json detail", isjson=True)
    words = collections.Counter(
        evi["election"].get("told")
        for evi in out
        if evi["esi"] == ONE.esi and evi["vni"] - 5000 in new and "election" in evi
    )
    return dict(words)


def test_many_vlans_in_one_commit(tgen):
    """200 bridge domains come in one commit, on leaf1 first: leaf2 has the routes of
    leaf1 before it has the domains. It imports them, and opens none meanwhile."""
    lab.start(tgen)
    new = range(1001, 1201)
    leaf = tgen.gears["leaf2"]
    path = os.path.join(leaf.gearlogdir, "zebra.log")

    def roles():
        with open(path, encoding="utf-8", errors="replace") as lines:
            return [line for line in lines if "df-change es " + ONE.esi in line]

    before = len(roles())
    try:
        new_vlans(tgen, new)
        topotest.expect_within(
            lambda: told(leaf, new),
            {"not forwarder": len(new)},
            60,
            "leaf1 forwards them all",
        )
        opened = [line for line in roles()[before:] if "for 0 of" not in line]
        assert not opened, "leaf2 opened some: %s" % opened
    finally:
        no_new_vlans(tgen, new)


def test_ad_per_es_that_the_domain_does_not_import(tgen):
    """The Ethernet A-D per ES routes of leaf1 have a route target that leaf2 imports and
    leaf1 itself does not: to be out is what counts for a node's own routes."""
    lab.start(tgen)
    target = {"as2": [{"global-admin": ASN, "local-admin": 999}]}
    per_es = {"ead-es-route-target": target}
    domain = {"name": "dc", "evpn": {"multihoming": per_es}}
    imports = {"import": {**target, "auto-route-target": "always"}}
    try:
        edits_ok(
            tgen.gears["leaf2"],
            [
                (
                    "merge",
                    SERVICES
                    + "/vpls[name='bd%d']/domain[name='dc']/evpn/route-target" % vlan,
                    {"frr-services:route-target": imports},
                )
                for vlan in VLANS
            ],
        )
        edit_ok(
            tgen.gears["leaf1"],
            "merge",
            SERVICES,
            {"frr-services:services": {"domain": [domain]}},
        )
        lab.stays(tgen, ports(ALL, NONE), "leaf1 has the preference")
        for name in PAIR:
            out = tgen.gears[name].vtysh_cmd(
                "show bgp l2vpn evpn es-evi json detail", isjson=True
            )
            lacks = [
                (evi["vni"], member["originator"])
                for evi in out
                if evi["esi"] == ONE.esi
                for member in evi["election"]["members"]
                if not member["stands"]
            ]
            assert not lacks, "%s: %s" % (name, lacks)
    finally:
        edit_ok(
            tgen.gears["leaf1"],
            "remove",
            MULTIHOMING + "ead-es-route-target",
        )
        edits_ok(
            tgen.gears["leaf2"],
            [
                (
                    "remove",
                    SERVICES
                    + "/vpls[name='bd%d']/domain[name='dc']/evpn/route-target" % vlan,
                    None,
                )
                for vlan in VLANS
            ],
        )


@pytest.mark.parametrize("count", (1, 1000))
def test_how_long_two_are_open(tgen, count):
    """The port of the forwarder flaps, long after its segment came: it opens at once, and
    the other one closes when it has the routes. The time with two, and the one with
    none, are measured in one VLAN of count that the change is about."""
    lab.start(tgen)
    new = range(1001, 1001 + count)
    leaf = tgen.gears["leaf1"]
    host = tgen.gears["h1"]
    try:
        new_vlans(tgen, new)
        for name, word in (("leaf1", "forwarder"), ("leaf2", "not forwarder")):
            topotest.expect_within(
                lambda at=name: told(tgen.gears[at], new), {word: count}, 120, name
            )

        def flap():
            lab.run(host, "ip link set h1-eth0 down")
            topotest.expect_within(
                lambda: told(tgen.gears["leaf2"], new),
                {"forwarder": count},
                30,
                "leaf2",
            )
            lab.run(host, "ip link set h1-eth0 up")

        with lab.Stream(tgen, {new[-1]: new[-1] + 5000}, 2) as stream:
            topotest.expect_within(stream.steady, None, 20, "one of each before")
            before = len(stream.rounds()[new[-1]])
            flap()
            topotest.expect_within(
                lambda: stream.steady("h1-eth0"), None, 30, "leaf1 forwards again"
            )
            assert not stream.lost()
            seen = [len(ports) for ports in stream.rounds()[new[-1]][before:]]
        double = sum(count > 1 for count in seen) * stream.every
        dark = sum(count == 0 for count in seen) * stream.every
        told_ms = "%d VLANs: twice for %d ms, not at all for %d ms" % (
            count,
            double,
            dark,
        )
        topotest.logger.info(told_ms)
        print(told_ms)
        assert double < 1500, told_ms
        assert dark < 3000, told_ms
        assert told(leaf, new) == {"forwarder": count}
    finally:
        no_new_vlans(tgen, new)


@pytest.mark.parametrize("count", (1000, 3970))
def test_a_start_beside_a_forwarder(tgen, count):
    """leaf1 starts with count VLANs on the segment and takes over from leaf2, which has
    the lower preference. It waits 3 s, and none is open at both as long as leaf2 has
    read the routes of all by then. With all VLANs of a port and the sanitizer that
    depends on the load of the machine: then they are open at both for a short time
    at most. Its port is down while it is away, as that of a machine that is off, and
    comes as soon as its daemons run."""
    lab.start(tgen)
    new = range(4095 - count, 4095)
    every = 250 if count <= 1000 else 1000
    ports = {name: "h1-eth%d" % at for at, name in enumerate(PAIR)}
    host = tgen.gears["h1"]
    stopped = False
    try:
        new_vlans(tgen, new)
        for name, word in (("leaf1", "forwarder"), ("leaf2", "not forwarder")):
            topotest.expect_within(
                lambda at=name: told(tgen.gears[at], new),
                {word: count},
                120 + count // 10,
                name,
            )
        lab.run(host, "ip link set %s down" % ports["leaf1"])
        kill_router_daemons(tgen, "leaf1", ["bgpd", "zebra"], save_config=False)
        stopped = True
        topotest.expect_within(
            lambda: told(tgen.gears["leaf2"], new), {"forwarder": count}, 120, "leaf2"
        )
        with lab.Stream(tgen, {vlan: vlan + 5000 for vlan in new}, every) as stream:
            topotest.expect_within(
                lambda: stream.steady(ports["leaf2"]), None, 120, "leaf2 forwards all"
            )
            start_router_daemons(tgen, "leaf1", ["zebra", "bgpd"])
            stopped = False
            before = len(stream.rounds()[new[0]])
            lab.run(host, "ip link set %s up" % ports["leaf1"])
            topotest.expect_within(
                lambda: stream.steady(ports["leaf1"]), None, 300, "leaf1 forwards all"
            )
            assert not stream.lost()
            seen = {vlan: got[before:] for vlan, got in stream.rounds().items()}
        opened = {
            vlan: next(at for at, had in enumerate(got) if ports["leaf1"] in had)
            for vlan, got in seen.items()
        }
        both = [sum(len(had) > 1 for had in got) for got in seen.values()]
        dark = max(sum(not had for had in got) for got in seen.values())
        slow = count > 1000 and lab.has_sanitizer(tgen.gears["leaf2"])
        most = 2000 if slow else 0
        result = (
            "%d VLANs: leaf1 opened the first %d ms behind its port and the last %d ms, "
            "%d VLANs were open at both, for %d ms at most (%d are allowed), "
            "one was dark for %d ms at most"
            % (
                count,
                min(opened.values()) * stream.every,
                max(opened.values()) * stream.every,
                sum(looks > 0 for looks in both),
                max(both) * stream.every,
                most,
                dark * stream.every,
            )
        )
        topotest.logger.info(result)
        print(result)
        assert max(both) * stream.every <= most, result
    finally:
        if stopped:
            start_router_daemons(tgen, "leaf1", ["zebra", "bgpd"])
        lab.run(host, "ip link set %s up" % ports["leaf1"])
        no_new_vlans(tgen, new)
