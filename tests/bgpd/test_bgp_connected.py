# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases of test_bgp_connected.c, in the order the program prints them.
class TestBgpConnected(frrtest.TestMultiOut):
    program = "./test_bgp_connected"


FAMILIES = ["IPv4", "IPv6"]

CASES = [
    "one address comes and goes",
    "two addresses come and go",
    "an address that is named again goes",
    "an address that is taken back again",
    "an address with two masks",
    "an address on two interfaces",
    "one address, the VRF is taken",
    "two addresses, the VRF is taken",
    "two addresses, the VRF is taken and comes back",
    "two addresses, the VRF comes back with a wider subnet",
    "two addresses, the instance ends with its interface elsewhere",
    "two addresses, the instance ends with its interface there",
]

ENDS = [
    "two addresses, the VRF is taken, the instance ends with its interface there",
]

for cases in (CASES, ENDS):
    for family in FAMILIES:
        for case in cases:
            TestBgpConnected.okfail("%s, %s: " % (family, case))
