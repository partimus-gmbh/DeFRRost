# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraRedistTold(frrtest.TestMultiOut):
    program = "./test_zebra_redist_told"


# the cases of test_zebra_redist_told.c, in the order it runs them
for case in (
    "the new route is taken, the old one goes later",
    "the old route goes, a new one comes",
    "the new route goes before the answer, the old one goes later",
    "the old route goes, then the new one before the answer",
    "the device of the new route goes before the answer, then the old route",
    "the device of the new route goes behind the request, the old route before that",
    "the device of the new route goes and comes before the answer, the old route goes",
    "the new route is refused, the old one stays",
    "the new route is refused, the old one goes later",
    "the new route is refused, the old one is gone",
    "a third route takes the place before the answer",
    "a third route takes the place before the answer, the two others go",
    "the new route goes, comes again and goes before the first answer",
    "the device of the only route goes",
    "the device of the only route goes and comes",
    "a client registers while the request is out",
    "a client registers while the request is out, which is refused",
    "another VRF's route is taken in the place of one of the same protocol",
    "another VRF's route of the same protocol is refused, then a client registers",
    "a new route of the same protocol is taken",
    "a new route of the same protocol is refused",
    "the request for a new route of the same protocol fails at once",
    "two new routes of the same protocol, the request for the second one fails at once",
    "two new routes of the same protocol, the second one is refused",
    "a new route of the same protocol is refused, the next one is taken",
    "a new route of the same protocol is refused, then a client registers",
    "a new route of the same protocol is refused, then it goes",
    "a new route of the same protocol is refused, the kernel had taken another one",
    "the request for the new route fails at once, the old one stays",
    "the request for the new route fails at once, the old one goes later",
    "the answer for a route comes when the request for the next one has failed at once",
    "at rest each client has what the router forwards by, in every other row",
):
    TestZebraRedistTold.okfail(case)

TestZebraRedistTold.exit_cleanly()
