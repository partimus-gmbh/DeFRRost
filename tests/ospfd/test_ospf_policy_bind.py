# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestOspfPolicyBind(frrtest.TestMultiOut):
    program = "./test_ospf_policy_bind"


for case in (
    "a policy that nothing names is for nobody to refuse",
    "a line that names it is refused",
    "a refused line leaves no redistribution",
    "a refused line of the default route leaves none",
    "a line that names a policy that is not there is taken",
    "a commit that does not bring it is taken",
    "a commit that brings it with a metric of BGP is refused",
    "a commit that brings it with a next hop is refused",
    "a commit that brings it with a condition of another place is refused",
    "a commit that brings it with what ospfd changes is taken",
    "a commit that asks a policy of BGP in it is refused",
    "a policy of the default route comes",
    "the default route names it",
    "a commit that changes a route in it is refused: the default route has its own values",
    "a redistribution of an instance in a VRF",
    "the refusal names the instance and the VRF",
    "a commit that takes the policy of a line away is taken",
):
    TestOspfPolicyBind.okfail(case)
TestOspfPolicyBind.exit_cleanly()
