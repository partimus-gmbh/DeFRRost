# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestIsisPolicyCommit(frrtest.TestMultiOut):
    program = "./test_isis_policy_commit"


TestIsisPolicyCommit.okfail("an instance")
for place in (
    "redistribute ipv4",
    "redistribute ipv6",
    "a table of ipv4",
    "a table of ipv6",
    "default route ipv4",
    "default route ipv6",
):
    TestIsisPolicyCommit.okfail(f"{place}: the policy of the leaf")
    TestIsisPolicyCommit.okfail(f"{place}: a policy that changes alone is asked")
    TestIsisPolicyCommit.okfail(
        f"{place}: one redistribution, which goes with its entry"
    )
TestIsisPolicyCommit.okfail("remote LFA: the prefix list of each level")
TestIsisPolicyCommit.exit_cleanly()
