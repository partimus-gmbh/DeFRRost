# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2027 Robin Christ for partimus GmbH
#
import frrtest


class TestOspf6MinArrival(frrtest.TestMultiOut):
    program = "./test_ospf6_min_arrival"


for case in (
    "own instance just made, a newer one comes back: taken",
    "own instance just made, a newer one comes back: made again above it",
    "own instance just made, a newer one comes back at MaxAge: taken",
    "own instance just made, a newer one comes back at MaxAge: made again above it",
    "own instance just received: a newer one waits",
    "own instance just received: a newer one at MaxAge waits",
    "own instance made again above a received one: a newer one is taken",
    "another router's instance just received: a newer one waits",
    "another router's instance received long ago: a newer one is taken",
    "another router's instance received long ago, aged out now: a newer one is taken",
    "an instance at MaxAge gives way to one that lives",
    "an instance that took the place of one at MaxAge: a newer one waits",
    "own instance just made: an older one is not answered",
    "own instance made long ago: an older one is answered",
    "an own LSA is asked for, an older one comes: asked for still",
    "an own LSA is asked for and comes: not asked for again",
    "two neighbors are asked for an own LSA, one sends it: neither is asked again",
    "an own LSA comes in an own graceful restart: not asked for again",
):
    TestOspf6MinArrival.okfail(case)
