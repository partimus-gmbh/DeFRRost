# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestIsisPolicyClauses(frrtest.TestMultiOut):
    program = "./test_isis_policy_clauses"


TestIsisPolicyClauses.okfail("the tag")
TestIsisPolicyClauses.okfail("the metric")
TestIsisPolicyClauses.okfail("what an asked policy leaves of the metric")
