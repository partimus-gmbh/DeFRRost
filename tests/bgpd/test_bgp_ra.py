# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpRa(frrtest.TestMultiOut):
    program = "./test_bgp_ra"


# The checks in the order the program prints them.
for check in [
    "the need is the table's for every neighbor",
    "the step is the table's for every input",
    "after a pass zebra's mark is the need",
    "a second pass sends nothing",
    "no stop where a neighbor needs them",
    "nothing is sent about an interface zebra has not reported",
    "before bgpd has settled a stop ends only its own start",
    "fault found: a neighbor that goes sends the stop itself",
    "fault found: what was told is kept when the connection is lost",
    "fault found: a report does not change what was told",
    "fault found: an interface is not absent when the connection is lost",
    "fault found: a stop for nothing before bgpd has settled",
    "fault found: a stop is not noted",
]:
    TestBgpRa.okfail(check)
