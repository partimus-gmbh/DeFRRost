# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import os
import frrtest

# the programs run in the build tree, the tables are beside this file
HERE = os.path.dirname(os.path.abspath(__file__))
os.environ["POLICY_CASES_TBL"] = os.path.join(HERE, "test_policy_cases.tbl")
os.environ["POLICY_PLACES_TBL"] = os.path.join(HERE, "test_policy_places.tbl")


class TestPolicyCheck(frrtest.TestMultiOut):
    program = "./test_policy_check"


for line in (
    "the module loads",
    "the places and their families",
    "a row for each leaf of the schema",
    "every cell",
    "every chain is taken, or refused for its reason",
    "ways: a policy that many entries ask is walked once",
    "ways: a second way of 10 calls is taken",
    "ways: a second way of 11 calls is refused behind a short one",
):
    TestPolicyCheck.okfail(line)
