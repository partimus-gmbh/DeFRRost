# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestRoutemapRuntime(frrtest.TestMultiOut):
    program = "./test_routemap_runtime"


CASES = [
    "runtime: a clause whose hook is registered without its rule is refused in VALIDATE",
    "runtime: a clause whose hook is not registered is accepted and ignored",
    "runtime: the clause is taken once the rule is installed",
    "runtime: a value the rule does not compile is refused in VALIDATE, another taken",
    "runtime: set sr-te color is handed to the sr-te hook, not to set_tag's",
    "runtime: its removal is handed to the sr-te hook, not to set_tag's",
]

for case in CASES:
    TestRoutemapRuntime.okfail(case)
