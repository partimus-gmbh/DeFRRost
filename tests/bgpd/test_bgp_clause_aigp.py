# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpClauseAigp(frrtest.TestMultiOut):
    program = "./test_bgp_clause_aigp"


TestBgpClauseAigp.okfail("every number over every number")
TestBgpClauseAigp.okfail("behind the metric of the same entry")
