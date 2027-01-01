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
    "own instance, a newer one comes flushed: made again above it at once",
    "own instance that waits for its refresh, a newer one comes flushed: made once",
    "own instance, one with the last number comes flushed: nothing goes above it",
    "own instance, one with the last number comes flushed: the own numbers go on",
    "an own LSA is asked for and comes flushed: not asked for again",
):
    TestOspfMinArrival.okfail(case)
