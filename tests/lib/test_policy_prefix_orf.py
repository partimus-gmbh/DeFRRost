# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestPolicyPrefixOrf(frrtest.TestMultiOut):
    program = "./test_policy_prefix_orf"


for what in (
    "the octets of a filter, all of them or none",
    "a neighbor that reads the filter takes what the set takes",
    "no name is no filter",
):
    TestPolicyPrefixOrf.okfail(what)
TestPolicyPrefixOrf.exit_cleanly()
