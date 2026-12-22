# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestNbEditTreeUndo(frrtest.TestMultiOut):
    program = "./test_edit_tree_undo"


# The operations and the shapes of test_edit_tree_undo.c, in its order. A
# shape whose XPath is its data's top-level node is merged against libyang.
OPERATIONS = ["create exclusive", "create", "modify", "replace"]
SHAPES = [
    ("one leaf", False),
    ("a leaf over a default", False),
    ("a leaf-list value over the default of it", True),
    ("a user-ordered leaf-list value over the default of it", True),
    ("a leaf-list value", True),
    ("the other case of a choice", True),
    ("anydata", True),
    ("a list entry", False),
    ("a user-ordered list entry", False),
    ("nested entries, new and present", True),
    ("an entry of a root list", False),
    ("a root leaf", False),
    ("several top-level trees", True),
    ("the root", True),
    ("a leaf given twice", True),
    ("a leaf given twice in JSON", True),
    ("a leaf over a default given three times", True),
    ("a root leaf given twice", True),
    ("anydata given twice", True),
    ("a list entry given twice", True),
    ("a user-ordered list entry given twice", True),
    ("a leaf-list value given twice", True),
    ("a container given twice", True),
]

for shape, merged in SHAPES:
    for operation in OPERATIONS:
        TestNbEditTreeUndo.okfail("undone, %s of %s" % (operation, shape))
    if merged:
        TestNbEditTreeUndo.okfail("merged as libyang merges, %s" % shape)
TestNbEditTreeUndo.okfail("a replace of the root leaves just its data")
TestNbEditTreeUndo.okfail("enough runs that fail")
