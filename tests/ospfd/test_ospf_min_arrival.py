# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2027 Robin Christ for partimus GmbH
#
import frrtest


class TestOspfMinArrival(frrtest.TestMultiOut):
    program = "./test_ospf_min_arrival"


for case in (
    "first own instance just made, a newer one comes back: made again above it",
    "later own instance just made, a newer one comes back: made again above it",
    "own instance just received: a newer one waits",
    "another router's instance just received: a newer one waits",
    "another router's instance received long ago: a newer one is taken",
):
    TestOspfMinArrival.okfail(case)
