# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestPimPolicyClauses(frrtest.TestMultiOut):
    program = "./test_pim_policy_clauses"


TestPimPolicyClauses.okfail("a source and a group, by family")
TestPimPolicyClauses.okfail("a list of sources and of groups, by family")
TestPimPolicyClauses.okfail("the interfaces, by name")
