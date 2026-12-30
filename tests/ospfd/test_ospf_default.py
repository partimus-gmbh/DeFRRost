# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestOspfDefault(frrtest.TestMultiOut):
    program = "./test_ospf_default"


for line in ("no line", "a line without always", "always"):
    TestOspfDefault.okfail(f"two events from every state with {line}")
TestOspfDefault.okfail("every pair of events ran")
TestOspfDefault.exit_cleanly()
