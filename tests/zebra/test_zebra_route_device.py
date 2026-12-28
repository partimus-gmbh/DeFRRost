# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraRouteDevice(frrtest.TestMultiOut):
    program = "./test_zebra_route_device"


# the cases of test_zebra_route_device.c, in the order it runs them
PROMISES = [
    "zebra says installed of what the kernel has and of nothing else",
    "a route is in the kernel when one of its devices is up",
    "a route is written only if the kernel lacks it and a device is up",
    "a route is not sent before its group",
]

REFUSED = [
    "is tried when a device of its goes",
    "is refused again, and tried once",
    "is tried when a device of its comes",
    "is left alone when another device goes",
]

WALKS = [
    "at a device's loss",
    "at a device's return",
    "for the kernel's own routes",
]

for mode in ("next hops in the routes", "next hops as objects"):
    for promise in PROMISES:
        TestZebraRouteDevice.okfail("%s: %s" % (mode, promise))
    for case in REFUSED:
        TestZebraRouteDevice.okfail("%s: a refused route %s" % (mode, case))
for walk in WALKS:
    TestZebraRouteDevice.okfail("a walk %s looks up each device once" % walk)
TestZebraRouteDevice.okfail(
    "what a walk over all routes finds is found from the device"
)
TestZebraRouteDevice.okfail("each route is on the list of its group")
