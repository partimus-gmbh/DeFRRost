# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpVtyReturn(frrtest.TestMultiOut):
    program = "./test_bgp_vty_return"


# Every number from the first to the last the program gives.
for code in range(-40, 5):
    TestBgpVtyReturn.okfail("code %d" % code)
for code in range(-40, 5):
    TestBgpVtyReturn.okfail("without a vty, code %d" % code)
