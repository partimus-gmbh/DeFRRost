# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestIfNames(frrtest.TestMultiOut):
    program = "./test_if_names"


CASES = [
    "a few VRFs with an interface each",
    "the names are compared by this program's function",
    "each of a few in its VRF",
    "many VRFs with an interface each",
    "a name costs a search among all, not one in each VRF",
    "each of many in its VRF",
    "four VRFs have one name",
    "the first VRF by name",
    "the next one when that is gone",
    "then the third",
    "none is left",
    "an interface that changed its VRF",
    "the message for its VRF finds the same",
    "an interface that is gone",
    "one in a VRF without a name is not found",
    "once the VRF has a name it is",
    "no name and one that is too long",
]

for case in CASES:
    TestIfNames.okfail(case)
