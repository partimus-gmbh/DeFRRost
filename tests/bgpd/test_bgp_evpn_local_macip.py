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
]

for case in CASES:
    TestBgpEvpnLocalMacip.okfail(case)
