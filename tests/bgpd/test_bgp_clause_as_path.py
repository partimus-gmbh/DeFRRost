# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpClauseAsPath(frrtest.TestMultiOut):
    program = "./test_bgp_clause_as_path"


TestBgpClauseAsPath.okfail("exclude")
TestBgpClauseAsPath.okfail("replace")
TestBgpClauseAsPath.okfail("replace with the AS towards the neighbor")
TestBgpClauseAsPath.okfail("a route without a path")
TestBgpClauseAsPath.okfail("exclude before replace")
