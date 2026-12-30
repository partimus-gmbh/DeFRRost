# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestZebraRouterPolicies(frrtest.TestMultiOut):
    program = "./test_zebra_router_policies"


for case in (
    "a list for all protocols is one setting in its order",
    "beside it the list of a protocol, for each family and filter",
    "a router without a filter has no list",
    "the policies of a table import are one text",
    "a table import without a policy has none",
):
    TestZebraRouterPolicies.okfail(case)
TestZebraRouterPolicies.exit_cleanly()
