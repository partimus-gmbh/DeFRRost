# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpListenRange(frrtest.TestMultiOut):
    program = "./test_bgp_listen_range"


# The cases in the order the program prints them.
for case in [
    "an entry is added once, another group gets no same prefix",
    "the table is by group name, IPv4 before IPv6, then in the order added",
    "the lookup answers the range that holds the address",
    "overlapping ranges answer the first in the table's order",
    "overlap answers a range that contains or lies in the prefix",
    "an entry is removed by its prefix and its group only",
    "the password of a group reaches its ranges only",
    "the classic commands fill and empty the instance's table",
    "the count stays between zero and what was made",
    "a dynamic neighbor of a group gives its place back",
    "a dynamic neighbor without a group gives its place back",
]:
    TestBgpListenRange.okfail("listen range, %s" % case)
