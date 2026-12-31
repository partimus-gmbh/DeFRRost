# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import os

import frrtest

HERE = os.path.dirname(os.path.realpath(__file__))
os.environ["POLICY_CASES_TBL"] = os.path.join(HERE, "../lib/test_policy_cases.tbl")


class TestBgpPolicyRender(frrtest.TestMultiOut):
    program = "./test_bgp_policy_render"


for what in (
    "alone: every case is committed",
    "alone: the policies of a case are those of the tree",
    "alone: nothing is left of a case that is taken away",
    "alone: every row is in a case",
    "with rpki: every case is committed",
    "with rpki: the policies of a case are those of the tree",
    "with rpki: nothing is left of a case that is taken away",
    "with rpki: every row is in a case",
    "a list of ASes that changes alone",
    "no memory is left",
):
    TestBgpPolicyRender.okfail(what)
TestBgpPolicyRender.exit_cleanly()
