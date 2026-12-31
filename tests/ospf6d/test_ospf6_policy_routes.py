# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestOspf6PolicyRoutes(frrtest.TestMultiOut):
    program = "./test_ospf6_policy_routes"


for case in (
    "an accept gives the route what the policy sets",
    "a policy without a change gives the route its own values",
    "a metric of 0 is a metric, for a route that is there",
    "a metric of 0 is a metric, for a new route",
):
    TestOspf6PolicyRoutes.okfail(case)
for end in ("a reject behind the changes", "a policy that nothing defines"):
    TestOspf6PolicyRoutes.okfail(f"{end} takes the route away")
    TestOspf6PolicyRoutes.okfail(f"{end} leaves nothing for the next accept")
TestOspf6PolicyRoutes.okfail("a prefix has the source that zebra told of last, or none")
for case in (
    "an area whose lists nothing defines is configured all the same",
    "the lists of an area end with it",
):
    TestOspf6PolicyRoutes.okfail(case)
TestOspf6PolicyRoutes.exit_cleanly()
