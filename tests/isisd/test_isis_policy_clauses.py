# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import os

import frrtest

HERE = os.path.dirname(os.path.realpath(__file__))
os.environ["POLICY_PLACES_TBL"] = os.path.join(HERE, "../lib/test_policy_places.tbl")


class TestIsisPolicyClauses(frrtest.TestMultiOut):
    program = "./test_isis_policy_clauses"


TestIsisPolicyClauses.okfail("the tag")
TestIsisPolicyClauses.okfail("the metric")
TestIsisPolicyClauses.okfail("what an asked policy leaves of the metric")
TestIsisPolicyClauses.okfail("a row for each leaf that the check takes")
