# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraRibSweep(frrtest.TestMultiOut):
    program = "./test_zebra_rib_sweep"


# the cases of test_zebra_rib_sweep.c, in the order it runs them
for mode in (
    "IPv4",
    "IPv4, installed again",
    "IPv4, replaced",
    "IPv4, the device is down",
    "IPv4, the device is down, replaced",
    "IPv6",
    "IPv6, replaced",
    "IPv6, no nexthop objects",
):
    for promise in (
        "the requests come to an end",
        "behind the sweep the kernel has no route of the earlier zebra",
        "the sweep takes no route of a client from the kernel",
        "the sweep asks for no end of a route that zebra knows to be gone",
        "the kernel has the best route of the clients when it refused none",
        "zebra says installed of what the kernel has and of nothing else",
        "no entry waits for anything in the end",
    ):
        TestZebraRibSweep.okfail("%s: %s" % (mode, promise))

TestZebraRibSweep.exit_cleanly()
