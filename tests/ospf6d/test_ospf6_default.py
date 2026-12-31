# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestOspf6Default(frrtest.TestMultiOut):
    program = "./test_ospf6_default"


TestOspf6Default.okfail("the table comes before the setting")
for line in ("no line", "a line without always", "always"):
    TestOspf6Default.okfail(f"two events from every state with {line}")
TestOspf6Default.okfail("every pair of events ran")
TestOspf6Default.exit_cleanly()
