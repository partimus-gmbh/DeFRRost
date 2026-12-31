# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpOwnAsGrant(frrtest.TestMultiOut):
    program = "./test_bgp_own_as_grant"


# The checks in the order the program prints them.
for check in [
    "an object stays until its last holder",
    "the same content under another name is another object",
    "an object is as it was made",
    "no list and an empty one",
    "the end finds none left",
]:
    TestBgpOwnAsGrant.okfail(check)
TestBgpOwnAsGrant.exit_cleanly()
