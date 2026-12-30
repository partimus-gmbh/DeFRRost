# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import os

import frrtest

HERE = os.path.dirname(os.path.realpath(__file__))
os.environ["POLICY_CASES_TBL"] = os.path.join(HERE, "../lib/test_policy_cases.tbl")


class TestZebraPolicyRender(frrtest.TestMultiOut):
    program = "./test_zebra_policy_render"


for what in (
    "every case is committed",
    "the policies of a case are those of the tree",
    "nothing is left of a case that is taken away",
    "every row is in a case",
    "no memory is left",
):
    TestZebraPolicyRender.okfail(what)
TestZebraPolicyRender.exit_cleanly()
