# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import os

import frrtest

HERE = os.path.dirname(os.path.realpath(__file__))
os.environ["POLICY_PLACES_TBL"] = os.path.join(HERE, "../lib/test_policy_places.tbl")


class TestPimPolicyClauses(frrtest.TestMultiOut):
    program = "./test_pim_policy_clauses"


TestPimPolicyClauses.okfail("a source and a group, by family")
TestPimPolicyClauses.okfail("a list of sources and of groups, by family")
TestPimPolicyClauses.okfail("the interfaces, by name")
TestPimPolicyClauses.okfail("a row for each leaf that the check takes")
