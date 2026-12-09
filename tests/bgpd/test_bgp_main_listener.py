# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases of test_bgp_main_listener.c, in the order the program prints
# them.
class TestBgpMainListener(frrtest.TestMultiOut):
    program = "./test_bgp_main_listener"


TestBgpMainListener.okfail("a view alone opens no listener")
TestBgpMainListener.okfail(
    "an address that cannot be bound leaves the process and the others"
)
TestBgpMainListener.okfail(
    "the last neighbor closes the listener a failed address left open"
)
TestBgpMainListener.okfail("a later demand opens the missing address alone")
TestBgpMainListener.okfail("the last neighbor closes every address")
