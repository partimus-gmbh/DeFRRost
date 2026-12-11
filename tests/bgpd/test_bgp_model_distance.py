# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpModelDistance(frrtest.TestMultiOut):
    program = "./test_bgp_model_distance"


for case in [
    "distance 30 40 50 set: IPv4 unicast given to zebra once, with 30 40 50",
    "distance 30 40 50 given again: nothing given to zebra",
    "distance 30 40 51, one value changed: IPv4 unicast given to zebra once, with 30 40 51",
    "distance removed: IPv4 unicast given to zebra once, with the defaults (0 0 0)",
    "distance removed again: nothing given to zebra",
    "distance 30 40 50 in IPv6 unicast: IPv6 unicast given to zebra once, with 30 40 50",
    "distance 30 40 50 in IPv6 unicast: IPv4 unicast keeps the defaults",
]:
    TestBgpModelDistance.okfail(case)
