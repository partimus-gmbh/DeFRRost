# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpCopyCore(frrtest.TestMultiOut):
    program = "./test_bgp_copy_core"


# every order of the ten events the model enables, run from a fresh state
TestBgpCopyCore.onesimple("copy core: 86506 orders of 10 events")
TestBgpCopyCore.okfail("copy core: every order")
