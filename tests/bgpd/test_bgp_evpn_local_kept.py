# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnLocalKept(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_local_kept"


PLAIN = [
    "a host that moved away stays unannounced when the peer's route goes",
    "a host that moved away and came back is announced",
    "a peer's static route elsewhere takes the host",
    "a static host of this node stays beside a peer's higher number",
    "a static host of this node stays beside a peer's static one",
    "a static host of this node goes, a peer's static route has it",
    "a static host of this node goes, a peer's static route has it, words cross",
]
ON_A_SEGMENT = [
    "a peer's static route comes and goes, the host is announced again",
    "a peer's route is static no more, the host is announced again",
    "a peer of the segment goes to a lower number, it is a proxy's route still",
    "the host leaves this node, a peer of the segment has it with a lower number",
    "a proxy's route meets the word that the host is elsewhere",
    "the RD changes while a peer's static route is there, the host is announced behind it",
    "the routes are built again while a peer's static route is there, the host is announced behind it",
    "a peer of the segment has the host too, and its route changes",
    "the host of a peer of the segment speaks here too",
    "the RD changes while a peer's static route is there, the host is not announced",
    "a host that moved away from the segment stays unannounced",
    "a proxy's route ends when the hold does",
    "a host here is announced also when the peer of the segment goes",
]
RULES = [
    "it comes to a rest",
    "a host that no peer has is announced",
    "bgpd has nothing of a host zebra took back",
    "a host only a peer has is behind that peer",
    "a proxy's route is one of a host not heard here",
    "a host that a static route beats is not announced",
    "the path and zebra know that a peer of the segment has the host",
    "a route that took the host is not told again for it",
]

# The cases in the order the program prints them.
for stories in (PLAIN, ON_A_SEGMENT):
    for host in ("a MAC", "an address"):
        for story in stories:
            TestBgpEvpnLocalKept.okfail("evpn local kept, %s, %s" % (host, story))
for host in ("a MAC", "an address", "a MAC on a segment", "an address on a segment"):
    for rule in RULES:
        TestBgpEvpnLocalKept.okfail(
            "evpn local kept, every order of events, %s: %s" % (host, rule)
        )
TestBgpEvpnLocalKept.okfail(
    "evpn local kept, the instance ends, the host is not announced"
)
