# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestNbChoiceCases(frrtest.TestMultiOut):
    program = "./test_choice_cases"


# The writers and the items of test_choice_cases.c, in its order.
EDITS = [
    "create exclusive",
    "create",
    "modify",
    "replace",
    "modify of its top-level node",
    "replace of its top-level node",
    "a line",
]
MERGES = ["a merge", "a merge with defaults"]
ITEMS = [
    "a/n",
    "a/one",
    "a/two/t",
    "a/m1",
    "a/m2",
    "a/ml[.='3']",
    "a/ms[.='1']",
    "a/mk[k='x']/v",
    "a/none",
    "a/d1",
    "a/d2",
    "a/dc/z",
    "a/e1",
    "a/e2",
    "a/on",
    "a/ia",
    "a/ib",
    "a/ic",
    "a/ob",
    "a/l[name='x']/la",
    "a/l[name='x']/lb",
    "a/l[name='y']/lb",
    "ta",
    "tb/x",
]

for writer in EDITS + MERGES:
    for item in ITEMS:
        TestNbChoiceCases.okfail("one case, %s by %s" % (item, writer))
        if writer in EDITS:
            TestNbChoiceCases.okfail("undone, %s by %s" % (item, writer))
for writer in EDITS[4:6]:
    TestNbChoiceCases.okfail("one case, two items by %s" % writer)
    TestNbChoiceCases.okfail("refused, data of two cases by %s" % writer)
for item in ["a/n", "a/one", "a/m1"]:
    for how in ["modify", "replace", "a line", "a merge"]:
        TestNbChoiceCases.okfail("an empty container beside %s, by %s" % (item, how))
TestNbChoiceCases.okfail("enough runs")
