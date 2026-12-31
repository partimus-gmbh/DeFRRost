# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpOwnAsAnswer(frrtest.TestMultiOut):
    program = "./test_bgp_own_as_answer"


# The checks in the order the program prints them.
for check in [
    "every short path, setting and answer at every door",
    "two grants with the same content",
    "two events in every order after a receipt",
    "a changed route with the same copy in the VPN table",
    "an attempt with the other AS while the neighbor is away",
    "two routers that allow their AS without a limit",
    "two tenants that leak to each other on several leaves",
    "each planted fault is found",
]:
    TestBgpOwnAsAnswer.okfail(check)
TestBgpOwnAsAnswer.exit_cleanly()
