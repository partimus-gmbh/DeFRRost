# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestYangChildNames(frrtest.TestMultiOut):
    program = "./test_yang_child_names"


CASES = [
    "configurations: every tree was read",
    "configurations: the readers answer what XPath finds",
    "configurations: a name takes no XPath evaluation",
    "small modules: each name in its own module",
    "small modules: each name in the other module",
    "small modules: one name in both modules",
    "small modules: the first case of a choice",
    "small modules: the second case of a choice",
    "small modules: a condition that is false",
    "small modules: a false condition of the parent",
    "small modules: XPath finds nothing in a subtree that hangs nowhere",
    "small modules: opaque nodes",
    "small modules: the input of an RPC",
    "small modules: the output of an RPC",
    "small modules: an action and a notification below configuration",
    "4,000 top-level siblings: read right",
    "4,000 top-level siblings: no XPath evaluation",
    "4,000 siblings below one node: read right",
    "4,000 siblings below one node: no XPath evaluation",
    "4,000 top-level siblings: one look for a name",
    "4,000 siblings below one node: one look for a name",
    "none is asked for: none is found",
]

for case in CASES:
    TestYangChildNames.okfail(case)
