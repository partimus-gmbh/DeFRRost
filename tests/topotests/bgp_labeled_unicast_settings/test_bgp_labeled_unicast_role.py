#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The attribute "only to customers" (OTC, RFC 9234) on the routes of a neighbor with a
local-role. Section 5 has its procedures for IPv4 and IPv6 unicast alone: a route of
labeled unicast is not marked, not refused for a mark, and goes on with the mark that
it came with. Both families have their routes in one RIB, so a neighbor of unicast
sends the same prefixes beside it.

settings_lib.py has the network.
"""

import os
import struct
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
    edit,
    established,
    families,
    feed,
    holds,
    paths,
    router,
    start,
    wait_for,
)

# pylint: disable=C0413
from lib import bgp_evpn_inject as wire
from lib.bgp_feed import announce
from lib.policy_statements import entry, statement, written
from lib.topogen import get_topogen

pytestmark = [pytest.mark.bgpd]

LABELED, UNICAST = "10.0.0.12", "10.0.0.13"
IPS = pytest.mark.parametrize("ip", ["ipv4", "ipv6"])
# an AS that is none of a neighbor
MARK = 65099
# local-role: whether unicast marks a route without a mark, and accepts one with MARK
ROLES = {
    "customer": (True, True),
    "provider": (False, False),
    "peer": (True, False),
    "rs-server": (False, False),
    "rs-client": (True, False),
}


def setup_module(mod):
    start(mod)
    edit(
        written(statement("PREFER", entry("p", {}, {"local-preference": {"set": 200}})))
    )


def teardown_module(_mod):
    get_topogen().stop_topology()


def prefixes(ip):
    "The prefix that is sent without a mark, and the one with MARK."
    net = "10.30.%d.0/24" if ip == "ipv4" else "2001:db8:30:%d::/64"
    return net % 1, net % 2


def updates(ip, last):
    "The UPDATEs of a neighbor of the feed for the two prefixes."
    # nobody has the next hop, so each router takes the routes
    hop = "10.0.0.99" if ip == "ipv4" else "2001:db8::99"
    label = 1000 + last if last == 12 else None
    plain, marked = [
        announce(prefix, hop, label, as_path=[65000 + last]) for prefix in prefixes(ip)
    ]
    # behind the header of 19 octets: no withdrawn routes, the length of the attributes
    attrs = marked[23:] + wire.attribute(0xC0, 35, struct.pack("!I", MARK))
    body = struct.pack("!HH", 0, len(attrs)) + attrs
    return plain, wire.message(wire.UPDATE, body)


def role(neighbor, value):
    "The edit that gives a neighbor of r1 this local-role, None for no role."
    path = "%s/neighbor[address='%s']/local-role" % (BGP, neighbor)
    if value is None:
        return ("remove", path, None)
    return ("merge", path, {"frr-bgp:local-role": value})


def new_session(neighbor):
    "The session of r1 with this neighbor ends, and the next one is up."
    before = established(neighbor)
    router().vtysh_cmd("clear bgp %s" % neighbor)

    def check():
        return None if established(neighbor) > before else "no new session"

    wait_for(check, "session of " + neighbor, 60)


def marks(ip, preference=None):
    "By prefix and neighbor the mark that r1 has, for the paths with this preference."
    return [
        {
            path["peer"]["peerId"]: path.get("otc")
            for path in paths(prefix)
            if preference in (None, path.get("locPrf"))
        }
        for prefix in prefixes(ip)
    ]


def expected(value):
    "marks() where r1 has this local-role for both neighbors."
    sets, accepts = ROLES[value]
    plain = {LABELED: None, UNICAST: 65013 if sets else None}
    marked = {LABELED: MARK}
    if accepts:
        marked[UNICAST] = MARK
    return [plain, marked]


def is_so(found, want):
    "A check: found() is want."

    def check():
        got = found()
        return None if got == want else "%s instead of %s" % (got, want)

    return check


@pytest.fixture(name="speak")
def fixture_speak():
    "speak(ip, last ...): these neighbors send their two routes of ip."
    speakers = []

    def speak(ip, *lasts):
        for last in lasts:
            speakers.append(feed(last))
            speakers[-1].send(*updates(ip, last))

    yield speak
    for speaker in speakers:
        speaker.stop()
    edit(*[role(source.address, None) for source in SOURCES[::2]])
    edit(role(LABELED, None), role(UNICAST, None))


@IPS
@pytest.mark.parametrize("value", ROLES)
def test_receipt(speak, ip, value):
    "One prefix from two neighbors: each path is judged by the family it came in."
    edit(role(LABELED, value), role(UNICAST, value))
    speak(ip, 12, 13)
    check = is_so(lambda: marks(ip), expected(value))
    wait_for(check, "local-role " + value)
    holds(check, "local-role " + value)


@IPS
@pytest.mark.parametrize("value", ["provider", "peer"])
def test_stored_routes_judged_again(speak, ip, value):
    "The import policy changes, and the stored routes go through the receipt again."
    both = [source for source in SOURCES if source.ip == ip]
    holders = ["%s/neighbor[address='%s']" % (BGP, a) for a in (LABELED, UNICAST)]
    edit(role(LABELED, value), role(UNICAST, value))
    for holder, source in zip(holders, both):
        edit(*families(holder, source, keep_pre_policy_routes=True))
    try:
        speak(ip, 12, 13)
        wait_for(is_so(lambda: marks(ip), expected(value)), "as received")
        for holder, source in zip(holders, both):
            edit(*families(holder, source, import_policy=["PREFER"]))
        wait_for(is_so(lambda: marks(ip, 200), expected(value)), "judged again")
    finally:
        for holder, source in zip(holders, both):
            edit(
                *families(
                    holder, source, import_policy=None, keep_pre_policy_routes=None
                )
            )


@IPS
@pytest.mark.parametrize("onward", [None, "customer", "provider"])
def test_routes_of_labeled_unicast_go_on(speak, ip, onward):
    """r1 has the role peer for the neighbor in labeled unicast, and the role onward for
    r2 in labeled unicast and r3 in unicast, each from the start of its session. What
    goes to r3 is judged as unicast."""
    edit(role(LABELED, "peer"), role("10.0.0.2", onward), role("10.0.0.3", onward))
    for neighbor in ("10.0.0.2", "10.0.0.3"):
        new_session(neighbor)
    speak(ip, 12)

    def found():
        return [
            [path.get("otc") for path in paths(prefix, name, R1)]
            for name in ("r2", "r3")
            for prefix in prefixes(ip)
        ]

    to_r3 = {
        None: [[None], [MARK]],
        "customer": [[None], []],
        "provider": [[65001], [MARK]],
    }
    check = is_so(found, [[None], [MARK]] + to_r3[onward])
    wait_for(check, "what r2 and r3 have")
    holds(check, "what r2 and r3 have")


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
