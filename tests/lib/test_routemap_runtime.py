# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestRoutemapRuntime(frrtest.TestMultiOut):
    program = "./test_routemap_runtime"


CASES = [
    "runtime: an own clause without its rule is refused in VALIDATE",
    "runtime: a clause of another daemon is accepted and ignored",
    "runtime: the clause is taken once the rule is installed",
    "runtime: a value the rule does not compile is refused in VALIDATE, another taken",
    "runtime: set sr-te color has its rule and value",
    "runtime: its removal leaves no rule",
]

for case in CASES:
    TestRoutemapRuntime.okfail(case)
