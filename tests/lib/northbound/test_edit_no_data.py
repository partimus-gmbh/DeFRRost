# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestNbEditNoData(frrtest.TestMultiOut):
    program = "./test_edit_no_data"


# The operations and the targets of test_edit_no_data.c, in its order.
OPERATIONS = ["create exclusive", "create", "modify", "replace"]
TARGETS = [
    "a container",
    "a nested container",
    "a presence container",
    "a list entry",
    "a root list entry",
    "a leaf",
    "a leaf that is no string",
    "a leaf-list value",
    "a value of a leaf-list the user orders",
    "anydata",
    "a root leaf",
    "a root leaf-list value",
]

for target in TARGETS:
    for operation in OPERATIONS:
        TestNbEditNoData.okfail("no data, %s of %s" % (operation, target))
    TestNbEditNoData.okfail("data with no place there, create exclusive of %s" % target)
for operation in OPERATIONS[1:]:
    TestNbEditNoData.okfail("nothing in JSON, %s of the root" % operation)
    TestNbEditNoData.okfail("nothing in XML, %s of the root" % operation)
TestNbEditNoData.okfail("nothing in JSON, create exclusive of the root")
for operation in OPERATIONS:
    TestNbEditNoData.okfail("no text, %s of a container" % operation)
    TestNbEditNoData.okfail("no text, %s of the root" % operation)
    TestNbEditNoData.okfail("an unknown format, %s of the root" % operation)
TestNbEditNoData.okfail("the key of the entry alone, create exclusive of a list entry")
TestNbEditNoData.okfail(
    "the key of the entry and a leaf, create exclusive of a list entry"
)
TestNbEditNoData.okfail("another key and a leaf, create exclusive of a list entry")
TestNbEditNoData.okfail("a value with both quotes, create exclusive of a container")
TestNbEditNoData.okfail("a value with both quotes, create exclusive of the root")
TestNbEditNoData.okfail("a key with both quotes, create exclusive of the root")
