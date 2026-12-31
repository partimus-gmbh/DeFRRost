# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import os
import frrtest

# the programs run in the build tree, the table is beside this file
HERE = os.path.dirname(os.path.abspath(__file__))
os.environ["VRRP_CASES_TBL"] = os.path.join(HERE, "test_vrrp_cases.tbl")


class TestVrrpModel(frrtest.TestMultiOut):
    program = "./test_vrrp_model"


for line in (
    "the module loads",
    "the MD-CLI owns the tree",
    "every case is accepted, or refused for its reason",
    "every rule of the schema has a case",
):
    TestVrrpModel.okfail(line)
