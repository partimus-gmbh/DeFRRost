# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpModelEvpnRdWait(frrtest.TestMultiOut):
    program = "./test_bgp_model_evpn_rd_wait"


# the cases of test_bgp_model_evpn_rd_wait.c, in the order it runs them
CASES = [
    "a segment has a number",
    "a configured RD of another router-id needs no number: the segment keeps it",
    "the router-id moves the RD onto the segment's number: the segment gives way",
    "the router-id moves the RD off it: the segment stays where it is",
    "the RD leaves the number in the commit whose router-id it would meet: no move",
    "the IP-VRF wants the segment's number: it has its RD, the segment another number",
    "no router-id is known: neither has an RD, the IP-VRF shows why",
    "a router-id comes: the IP-VRF has its RD, the segment another number again",
    "the default instance without an IP-VRF shows that none is declared",
    "a segment goes behind the end of the objects: no pass",
]

for case in CASES:
    TestBgpModelEvpnRdWait.okfail(case)
