# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestOspfPolicyLists(frrtest.TestMultiOut):
    program = "./test_ospf_policy_lists"


for case in (
    "an area with two filter-lists stays",
    "an area with one filter-list stays",
    "an area whose last filter-list goes, goes with it",
    "a filter of the interface permits",
    "a filter whose list is not defined permits no neighbor",
    "a filter of the address goes before the one of the interface",
    "a change of the interface's filter leaves the one of the address",
    "without a filter of the address the one of the interface is back",
    "without any filter every neighbor is permitted",
):
    TestOspfPolicyLists.okfail(case)
TestOspfPolicyLists.exit_cleanly()
