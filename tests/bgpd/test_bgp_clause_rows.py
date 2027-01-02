# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import os

import frrtest

HERE = os.path.dirname(os.path.abspath(__file__))
os.environ["POLICY_PLACES_TBL"] = os.path.join(HERE, "../lib/test_policy_places.tbl")


class TestBgpClauseRows(frrtest.TestMultiOut):
    program = "./test_bgp_clause_rows"


TestBgpClauseRows.okfail("a row for each leaf that the check takes")
