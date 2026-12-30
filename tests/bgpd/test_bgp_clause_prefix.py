# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpClausePrefix(frrtest.TestMultiOut):
    program = "./test_bgp_clause_prefix"


TestBgpClausePrefix.okfail("every length of both families")
TestBgpClausePrefix.okfail("a list with the prefix of one route")
