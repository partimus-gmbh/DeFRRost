# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases of test_bgp_nht_vrf_link.c, in the order the program prints them.
class TestBgpNhtVrfLink(frrtest.TestMultiOut):
    program = "./test_bgp_nht_vrf_link"


CASES = [
    "a known VRF id replaced by another",
]

for case in CASES:
    TestBgpNhtVrfLink.okfail("%s: " % case)
