# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestPolicyObject(frrtest.TestMultiOut):
    program = "./test_policy_object"


for what in (
    "a held name keeps its object",
    "a reader sees the newest content",
    "a reader sees the newest remark, and none without a definition",
    "a part is not freed while it is read or its commit is open",
    "a part that is out goes at the end of its commit",
    "a part is freed once",
    "an object is present while something defines it",
    "an object does not go while it is present, held or in a commit",
    "an object goes with its definition and its last holder",
    "a part goes out from where it is and comes in where nothing is",
    "the table finds what there is, in order",
    "kinds, address families and spaces are apart",
):
    TestPolicyObject.okfail(what)
TestPolicyObject.exit_cleanly()
