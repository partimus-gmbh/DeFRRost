# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestPimPolicyBind(frrtest.TestMultiOut):
    program = "./test_pim_policy_bind"


for place in (
    "the filter of joins",
    "the filter of reports",
    "the filter of the proxy",
):
    for case in (
        "a policy that it does not name is not refused",
        "the binding of a policy that it can not apply is refused",
        "the binding of a policy that is not there is taken",
        "a commit that brings it with an action is refused",
        "a commit that brings it with a condition of another place is refused",
        "a commit that brings it with its own conditions is taken",
        "a commit that adds an action to it is refused",
        "a commit that takes it away is taken",
        "the binding of the other family is for the other daemon",
    ):
        TestPimPolicyBind.okfail("{}: {}".format(place, case))
TestPimPolicyBind.exit_cleanly()
