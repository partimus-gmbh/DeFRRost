# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestFabricdPolicyBind(frrtest.TestMultiOut):
    program = "./test_fabricd_policy_bind"


for case in (
    "an area",
    "a policy that nothing names is for nobody to refuse",
    "a line that names it is refused",
    "a refused line of the default route",
    "a line that names a policy that is not there is taken",
    "a commit that brings it with a metric of BGP is refused",
    "a commit that brings it with an action of another daemon is refused",
    "a commit that brings it with a metric is taken",
    "the default route of the other family names a policy",
    "a commit that brings that with a metric of BGP is refused",
    "an area with a long name",
    "a refusal has the whole line of an area with a long name",
    "a commit that takes the policy of a line away is taken",
):
    TestFabricdPolicyBind.okfail(case)
TestFabricdPolicyBind.exit_cleanly()
