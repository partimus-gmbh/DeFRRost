# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestOspf6PolicyBind(frrtest.TestMultiOut):
    program = "./test_ospf6_policy_bind"


for case in (
    "a policy that nothing names is for nobody to refuse",
    "a line that names it is refused",
    "a refused line leaves no redistribution",
    "a refused line of the default route leaves none",
    "a line that names a policy that is not there is taken",
    "a refused line leaves the redistribution that is there",
    "a commit that brings it with a metric of BGP is refused",
    "a commit that brings it with an action of ospfd is refused",
    "a commit that brings it with a condition of another place is refused",
    "a commit that brings it with what ospf6d changes is taken",
    "the default route names a policy that is not there",
    "a commit that brings it with a metric of BGP is refused for the default route",
    "the policy of the default route sets its metric",
    "a redistribution of an instance in a VRF",
    "the refusal names the VRF",
    "a commit that takes the policy of a line away is taken",
):
    TestOspf6PolicyBind.okfail(case)
TestOspf6PolicyBind.exit_cleanly()
