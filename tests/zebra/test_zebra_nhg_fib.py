# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraNhgFib(frrtest.TestMultiOut):
    program = "./test_zebra_nhg_fib"


# the cases of test_zebra_nhg_fib.c, in the order it runs them
CASES = [
    "a group nothing happens to is sent once",
    "a member ready while the group is on its way joins it",
    "a member ready after the group is installed joins it",
    "a member without a link leaves the others their group and joins it later",
    "a member the kernel refused once joins at the next request",
    "a member the kernel refuses leaves the others their group",
    "a member lost while the group is on its way leaves the others their group",
    "a group that loses a member is sent again without it",
    "a member only zebra lost is taken out by a request",
    "a member lost after a refused replacement asks the kernel again",
    "answers of before a flap install nothing",
    "answers of before a flap install nothing, one member",
    "an answer to a request that was not sent installs nothing",
    "an answer to the group before does not install its replacement",
    "answers to a group deleted since do not install its successor",
    "an answer that comes twice counts once",
    "what is refused for good is sent once for each who wants it",
    "a refused replacement is sent again",
    "a refused replacement is deleted in the end",
    "members refused behind a request on its way leave the group before to delete",
    "members that are not queued are sent later",
    "a device in another VRF gets no next hop",
    "a group said again is the same entry and is sent again",
    "a nexthop that another program replaces is the same entry",
    "every order of events ends with the group as it is",
    "a group read from the kernel and added again stays",
    "a group added again after its session's end stays",
    "a group added again after its delete stays",
    "the end of a session that has no group leaves the route's",
    "the end of a session that did not take the group back leaves the route's",
    "a delete of a group not taken back leaves the route's",
    "every order of holders keeps the group while it has one",
    "a kept route keeps the group of a session that ended, and nothing else",
    "an old session that ends last leaves the group of the new one",
    "the group of a synchronous session goes with it",
    "the group of a second asynchronous session goes with it",
    "a group added behind the end of its session is there for a route alone",
    "the same with graceful restart",
    "every order of two sessions: only a living one holds the group",
    "the answer to a hello tells numbers without a group",
]

for case in CASES:
    TestZebraNhgFib.okfail(case)
