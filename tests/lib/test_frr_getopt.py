# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestFrrGetopt(frrtest.TestMultiOut):
    program = "./test_frr_getopt"


TestFrrGetopt.okfail("the option for a graceful start and its time")
