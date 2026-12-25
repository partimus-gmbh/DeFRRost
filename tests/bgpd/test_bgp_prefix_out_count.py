# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpPrefixOutCount(frrtest.TestMultiOut):
    program = "./test_bgp_prefix_out_count"


# The cases in the order the program prints them.
for event in [
    "1 changes",
    "2 changes",
    "3 changes",
    "1 goes",
    "2 goes",
    "3 goes",
    "sent",
    "announced again",
    "maximum 1",
    "maximum 2",
    "no maximum",
]:
    TestBgpPrefixOutCount.okfail(
        'prefix out count, every sequence that begins with "%s"' % event
    )
