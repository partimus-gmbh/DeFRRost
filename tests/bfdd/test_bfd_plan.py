# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBfdPlan(frrtest.TestMultiOut):
    program = "./test_bfd_plan"


TestBfdPlan.okfail("every fact")
TestBfdPlan.okfail("named commits")
TestBfdPlan.okfail("named sequences")
