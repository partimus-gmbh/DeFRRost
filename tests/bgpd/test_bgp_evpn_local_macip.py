# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpEvpnLocalMacip(frrtest.TestMultiOut):
    program = "./test_bgp_evpn_local_macip"


# the cases of test_bgp_evpn_local_macip.c, in the order it runs them
CASES = [
    "bd100 is live with its RD",
    "an IP added with the first MAC is advertised",
    "a delete of the IP with the second MAC takes the VNI's path",
    "and withdraws the global route of the first MAC",
    "an IP added with a host MAC is no SVI address",
    "added with an SVI MAC and the SVI flag it is an SVI address",
    "added with the host MAC again it is no SVI address",
    "bd100's Ethernet tag is 0",
    "a local MAC/IP route has the key of a prefix without a tag",
    "the local IMET route has the key of a prefix without a tag",
    "bd100 has an incarnation",
    "a bridge domain made after bd100 has a larger incarnation",
    "bd100 keeps its incarnation while its VNI goes and comes back",
]

for case in CASES:
    TestBgpEvpnLocalMacip.okfail(case)
