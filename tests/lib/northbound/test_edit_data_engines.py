# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestNbEditDataEngines(frrtest.TestMultiOut):
    program = "./test_edit_data_engines"


# The table of test_edit_data_engines.c, in its order.
EDITS = [
    "the root with model-driven data",
    "the root with classic data",
    "the root with data of both",
    "the root without data",
    "a model-driven root",
    "a model-driven root with a classic one beside it",
    "an entry of a root list",
    "an entry of a root list with a classic root of its module",
    "a leaf below a root list",
    "a container augmented below a root list",
    "a leaf augmented below a classic root",
]

for edit in EDITS:
    TestNbEditDataEngines.okfail("the engines told, %s" % edit)
    TestNbEditDataEngines.okfail("the root outside named, %s" % edit)
    TestNbEditDataEngines.okfail("asked without a change, %s" % edit)
    TestNbEditDataEngines.okfail("made, just these engines differ, %s" % edit)
