#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2027 Robin Christ for partimus GmbH
#
"""
Two settings of how routes are written for a neighbor change while its session is up:
send-next-hop-characteristics and link-bandwidth-encoding. The routes go out again as the
setting says, no session ends, and a neighbor that had the same update group gets what it
got.

live_lib.py has the network.
"""

import ipaddress
import os
import re
import struct
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from live_lib import (
    HOPS,
    NEXT_HOP_CHARACTERISTICS,
    R1,
    R2,
    R4,
    RECEIVERS,
    edit,
    feed,
    is_so,
    neighbor,
    new_session,
    paths,
    sessions,
    sessions_up,
    setting,
    start,
    update,
    wait_for,
)
from lib import bgp_evpn_inject as wire
from lib.policy_statements import entry, statement, written
from lib.topogen import get_topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

PREFIXES = {"ipv4": "10.50.1.0/24", "ipv6": "2001:db8:50:1::/64"}
CHARACTERISTICS = "send-next-hop-characteristics"
ENCODING = "link-bandwidth-encoding"
# what the policy gives each route, in Mbit/s and as bytes per second
MEGABITS, BYTES = 10000, 10000 * 1000 * 1000 // 8
# what r2 and r4 read, both expect a float
READ_FLOAT = BYTES
READ_UINT32 = int(struct.unpack("!f", struct.pack("!I", BYTES))[0])


def setup_module(mod):
    start(mod)
    bandwidth = {"extended-community": {"link-bandwidth": {"type": "value"}}}
    bandwidth["extended-community"]["link-bandwidth"]["bandwidth"] = MEGABITS
    edit(written(statement("BANDWIDTH", entry("all", {}, bandwidth))))


def teardown_module(_mod):
    get_topogen().stop_topology()


@pytest.fixture(scope="module", autouse=True)
def fixture_speaker():
    "The feed has sent a route of each family, with the characteristics of its next hop."
    sessions_up()
    speaker = feed(13)
    for ip, prefix in PREFIXES.items():
        hop = ipaddress.ip_address(HOPS[ip]).packed
        value = struct.pack("!HBB", 1 if ip == "ipv4" else 2, 1, len(hop)) + hop
        # the router id of the next hop
        value += struct.pack("!HH", 3, 4) + ipaddress.ip_address("10.0.0.99").packed
        attribute = wire.attribute(0xC0, NEXT_HOP_CHARACTERISTICS, value)
        speaker.send(update(prefix, 65013, attribute))
    yield speaker
    speaker.stop()


def characteristics(name):
    "The next hop that the characteristics are of, for the IPv4 route of a router."
    return [
        path.get("characteristicsNextHop") for path in paths(PREFIXES["ipv4"], name, R1)
    ]


def bandwidths(name):
    "The bytes per second that a router read, by family."
    found = []
    for prefix in PREFIXES.values():
        for path in paths(prefix, name, R1):
            text = path.get("extendedCommunity", {}).get("string", "")
            found += [int(number) for number in re.findall(r"LB:\d+:(\d+)", text)]
    return found


def test_next_hop_characteristics():
    hop = HOPS["ipv4"]
    wait_for(is_so(lambda: characteristics("r2"), [None]), "r2, not set")
    wait_for(is_so(lambda: characteristics("r4"), [None]), "r4, not set")
    before = sessions()
    edit(setting(neighbor(R2), CHARACTERISTICS, True))
    wait_for(is_so(lambda: characteristics("r2"), [hop]), "r2, true")
    assert characteristics("r4") == [None]
    edit(setting(RECEIVERS, CHARACTERISTICS, True))
    wait_for(is_so(lambda: characteristics("r4"), [hop]), "r4, true at the group")
    edit(setting(neighbor(R2), CHARACTERISTICS, False))
    wait_for(is_so(lambda: characteristics("r2"), [None]), "r2, false")
    assert characteristics("r4") == [hop]
    edit(setting(RECEIVERS, CHARACTERISTICS, None))
    wait_for(is_so(lambda: characteristics("r4"), [None]), "r4, the group without it")
    edit(setting(neighbor(R2), CHARACTERISTICS, None))
    assert sessions() == before, "a session ended"


def test_link_bandwidth_encoding():
    "The policy writes the bandwidth in the encoding of the receiver."
    for ip in PREFIXES:
        family = "%s-unicast" % ip
        policy = {"frr-bgp:" + family: {"export-policy": ["BANDWIDTH"]}}
        edit(("merge", "%s/address-family/%s" % (RECEIVERS, family), policy))
    as_float, as_uint32 = [READ_FLOAT] * 2, [READ_UINT32] * 2
    wait_for(is_so(lambda: bandwidths("r2"), as_float), "r2, not set")
    wait_for(is_so(lambda: bandwidths("r4"), as_float), "r4, not set")
    before = sessions()
    edit(setting(neighbor(R2), ENCODING, "uint32"))
    wait_for(is_so(lambda: bandwidths("r2"), as_uint32), "r2, uint32")
    assert bandwidths("r4") == as_float
    edit(setting(RECEIVERS, ENCODING, "uint32"))
    wait_for(is_so(lambda: bandwidths("r4"), as_uint32), "r4, uint32 at the group")
    edit(setting(neighbor(R2), ENCODING, "ieee-floating-point"))
    wait_for(is_so(lambda: bandwidths("r2"), as_float), "r2, float")
    assert bandwidths("r4") == as_uint32
    assert sessions() == before, "a session ended"

    # from the start of the sessions, too, the two are not one update group
    new_session(R2, R4)
    wait_for(is_so(lambda: bandwidths("r2"), as_float), "r2, new session")
    wait_for(is_so(lambda: bandwidths("r4"), as_uint32), "r4, new session")


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
