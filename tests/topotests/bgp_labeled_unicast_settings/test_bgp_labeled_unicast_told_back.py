#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Whether r1 tells a neighbor the routes that came from it: not with allow-own-as
unlimited, which would let a withdrawn route go to and fro between the two for ever.
In labeled unicast, and in unicast beside it. bgp_allow_own_as_unlimited has the
other families.

r2 and r3 take their own AS three times, so each has its own route from r1 as well
where r1 tells it.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from settings_lib import (
    BGP,
    R1,
    SOURCES,
    allowed,
    edit,
    established,
    families,
    group,
    holds,
    paths,
    policies,
    router,
    session_up,
    start,
    there,
    wait_for,
)

# pylint: disable=C0413
from lib.mgmt_edit import edits_ok
from lib.topogen import get_topogen

pytestmark = [pytest.mark.bgpd]

ALL_SOURCES = pytest.mark.parametrize("source", SOURCES, ids=str)
HOLDERS = pytest.mark.parametrize("by_group", [False, True], ids=["neighbor", "group"])
# Why the neighbor has an update group of its own, whatever it is told: r1 gives it a
# maximum of prefixes, or takes its prefix list, or shuts the session down gracefully.
LIMIT, LIST, SHUTDOWN = "limit", "list", "shutdown"
ALONE = pytest.mark.parametrize(
    "alone", [None, LIMIT, LIST, SHUTDOWN], ids=lambda why: "alone=%s" % why
)


def setup_module(mod):
    start(mod)
    edit(("merge", BGP, {"frr-bgp:bgp": {"group": [{"name": "LOOSE"}]}}))
    # r1 takes the list where it says so (RFC 5291, which FRR has for unicast only)
    path = "%s/neighbor[address='%s']/address-family/" % (BGP, R1)
    lists = {"orf-prefix-list": {"send": True}}
    edits_ok(
        router("r3"),
        [
            ("merge", path + family, {"frr-bgp:" + family: lists})
            for family in ("ipv4-unicast", "ipv6-unicast")
        ],
    )


def teardown_module(_mod):
    get_topogen().stop_topology()


def allow(source, neighbor=None, spokes=None, loose=None, alone=None, member="SPOKES"):
    """The edits: allow-own-as of the neighbor and of the two groups, the group of the
    neighbor, and why it is alone in its update group."""
    if alone == LIST and source.number == 2:
        pytest.skip("no list of prefixes from a neighbor of labeled unicast")
    edits = families(
        source.neighbor(),
        source,
        allow_own_as=neighbor,
        advertised_prefix_limit=100 if alone == LIMIT else None,
        orf_prefix_list={"receive": True} if alone == LIST else None,
    )
    down = source.neighbor() + "/graceful-shutdown"
    if alone == SHUTDOWN:
        edits.append(("merge", down, {"frr-bgp:graceful-shutdown": True}))
    else:
        edits.append(("remove", down, None))
    edits += families(group("SPOKES"), source, allow_own_as=spokes)
    edits += families(group("LOOSE"), source, allow_own_as=loose)
    edits.append(("merge", source.neighbor() + "/group", {"frr-bgp:group": member}))
    return edits


def expect(source, told):
    "The neighbor has its own route from r1 too, or it has not. The other one hears it."

    def check():
        for prefix in (source.own, source.plain):
            back = paths(prefix, source.router, R1)
            if bool(back) != told:
                return "%s at %s from r1: %s" % (prefix, source.router, back)
        return None

    wait_for(check, "told" if told else "not told")
    holds(check, "told" if told else "not told")
    wait_for(there(source.own, "r3" if source.number == 2 else "r2"), "the other one")


@pytest.fixture(autouse=True)
def fixture_nothing_set():
    for source in SOURCES:
        edit(*allow(source))
    for source in SOURCES:
        session_up(source.address)


def taken(source, alone):
    "The session is up, and r1 takes the list of the neighbor where it has to."

    def check():
        out = router().vtysh_cmd(
            "show bgp neighbors %s json" % source.address, isjson=True
        )
        family = out[source.address].get("addressFamilyInfo", {})
        depends = family.get(source.json_family, {}).get("afDependentCap", {})
        modes = depends.get("orfPrefixList", {})
        both = modes.get("sendMode") == "received" and "recvMode" in modes
        return None if both == (alone == LIST) else modes

    wait_for(check, "the prefix list of " + source.address, 60)
    session_up(source.address)


@ALL_SOURCES
@HOLDERS
@ALONE
def test_number_to_unlimited_and_back(source, by_group, alone):
    "Each change is a commit of its own, the session stays."
    who = "spokes" if by_group else "neighbor"
    edit(*allow(source, alone=alone, **{who: 1}))
    taken(source, alone)
    expect(source, True)
    sessions = established(source.address)
    for value, told in (("unlimited", False), (1, True), ("unlimited", False)):
        edit(*allow(source, alone=alone, **{who: value}))
        expect(source, told)
    assert established(source.address) == sessions


@ALL_SOURCES
@ALONE
def test_override_of_the_group(source, alone):
    "The neighbor has a number over the group's unlimited, and loses it again."
    edit(*allow(source, spokes="unlimited", alone=alone))
    taken(source, alone)
    expect(source, False)
    edit(*allow(source, 1, spokes="unlimited", alone=alone))
    expect(source, True)
    edit(*allow(source, spokes="unlimited", alone=alone))
    expect(source, False)


@ALL_SOURCES
@ALONE
def test_move_to_another_group(source, alone):
    """The neighbor goes to a group with unlimited in a commit that also changes the
    policies, and back."""
    edit(*policies())
    edit(*allow(source, spokes=1, loose="unlimited", alone=alone))
    taken(source, alone)
    expect(source, True)
    move = allow(source, spokes=1, loose="unlimited", alone=alone, member="LOOSE")
    edit(allowed(source.own), *move)
    expect(source, False)
    back = allow(source, spokes=1, loose="unlimited", alone=alone)
    edit(allowed(), *back)
    expect(source, True)


@ALL_SOURCES
@ALONE
def test_move_and_back_at_once(source, alone):
    "The second commit comes while the table of the first one is owed or on its way."
    here = allow(source, spokes=1, loose="unlimited", alone=alone)
    there_too = allow(source, spokes=1, loose="unlimited", alone=alone, member="LOOSE")
    edit(*here)
    taken(source, alone)
    expect(source, True)
    edit(*there_too)
    edit(*here)
    expect(source, True)
    edit(*there_too)
    expect(source, False)
    edit(*here)
    edit(*there_too)
    expect(source, False)


@pytest.mark.parametrize("ip", ["ipv4", "ipv6"])
def test_show_of_labeled_unicast(ip):
    """The advertised routes of the update groups: those that r1 has from its neighbors,
    and its own network of labeled unicast. Each once, below the version of its RIB."""
    network = "10.1.1.0/24" if ip == "ipv4" else "2001:db8:1:1::/64"
    family = "%s/address-family/%s-labeled-unicast" % (BGP, ip)
    held = {"frr-bgp:%s-labeled-unicast" % ip: {"network": [{"prefix": network}]}}
    labeled, unicast = [source for source in SOURCES if source.ip == ip]
    want = [network, labeled.plain, unicast.plain]

    def shown():
        out = router().vtysh_cmd(
            "show bgp %s labeled-unicast update-groups advertised-routes" % ip
        )
        words = out.split()
        missing = [prefix for prefix in want if words.count(prefix) != 1]
        if missing:
            return "%s in:\n%s" % (missing, out)
        ribs = out.split("BGP table version is ")[1:]
        table = router().vtysh_cmd("show bgp %s unicast json" % ip, isjson=True)
        if (
            len(ribs) == 2
            and int(ribs[0].split(",")[0]) == table["tableVersion"]
            and unicast.plain in ribs[0]
            and network in ribs[1]
        ):
            return None
        return "not a version for each RIB, unicast has %s:\n%s" % (
            table["tableVersion"],
            out,
        )

    edit(("merge", family, held))
    try:
        wait_for(there(network, "r2"), "the network of r1")
        wait_for(there(unicast.plain, "r2"), "the route of r3")
        wait_for(shown, "advertised")
    finally:
        edit(("remove", family + "/network[prefix='%s']" % network, None))


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
