# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestOspfSummaryLsid(frrtest.TestMultiOut):
    program = "./test_ospf_summary_lsid"


for order in ["longer mask second", "shorter mask second"]:
    TestOspfSummaryLsid.okfail("%s, first network" % order)
    TestOspfSummaryLsid.okfail("%s, second network" % order)
