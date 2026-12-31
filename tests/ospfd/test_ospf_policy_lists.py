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
    "a list with a prefix and one without",
    "a filter of the interface permits",
    "a filter whose list is not defined permits no neighbor",
    "a filter whose list is empty permits no neighbor",
    "a filter of the address goes before the one of the interface",
    "a change of the interface's filter leaves the one of the address",
    "without a filter of the address the one of the interface is back",
    "without any filter every neighbor is permitted",
    "commit: a step for the policies, a hook for access lists",
    "commit: two lists of an area are one task",
    "commit: an instance that names no list has no task",
    "commit: a prefix list that nothing names does nothing",
    "commit: the list of an interface is one walk over its neighbors",
    "commit: a neighbor that the list denies now goes",
    "commit: a policy that arrives is for the routes",
    "commit: a policy that changes is for the routes",
    "commit: a prefix list in the policy is for the routes",
    "commit: an access list that nothing names does nothing",
    "commit: an access list of an area is one task",
    "commit: a policy that the policy asks arrives with it",
    "commit: a policy that the policy asks is for the routes",
    "commit: a policy and lists that go are told like a change",
):
    TestOspfPolicyLists.okfail(case)
TestOspfPolicyLists.exit_cleanly()
