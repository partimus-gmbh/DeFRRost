# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraRouteAnswers(frrtest.TestMultiOut):
    program = "./test_zebra_route_answers"


# the cases of test_zebra_route_answers.c, in the order it runs them
for mode in (
    "objects",
    "objects, the address comes later than the link",
    "nexthops in the routes",
):
    for promise in (
        "the requests come to an end",
        "zebra says installed of what the kernel has and of nothing else",
        "a route is in the kernel when one of its gateways is reachable",
        "it goes by each of its gateways that is reachable",
        "a route goes with its device while a newer request is out",
    ):
        TestZebraRouteAnswers.okfail("%s: %s" % (mode, promise))

TestZebraRouteAnswers.exit_cleanly()
