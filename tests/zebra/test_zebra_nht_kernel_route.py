# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2027 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraNhtKernelRoute(frrtest.TestMultiOut):
    program = "./test_zebra_nht_kernel_route"


# the places of test_zebra_nht_kernel_route.c, in the order it runs them
for case in (
    "the default route",
    "the default route: nobody hears of the routes beside it",
    "the default route of IPv6",
    "another prefix",
    "another prefix: nobody hears of the routes beside it",
    "another one of IPv6",
    "a prefix in a wider one",
    "one of IPv6 in a wider one",
):
    TestZebraNhtKernelRoute.okfail(case)

TestZebraNhtKernelRoute.exit_cleanly()
