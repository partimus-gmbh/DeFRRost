# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import os
import frrtest

# the programs run in the build tree, the tables are beside this file
HERE = os.path.dirname(os.path.abspath(__file__))
os.environ["POLICY_CASES_TBL"] = os.path.join(HERE, "test_policy_cases.tbl")


class TestPolicyModel(frrtest.TestMultiOut):
    program = "./test_policy_model"


for line in (
    "the module loads",
    "every case is taken, or refused for its reason",
    "every rule of the schema has a case",
):
    TestPolicyModel.okfail(line)
