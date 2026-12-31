# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestIsisPolicyRoutes(frrtest.TestMultiOut):
    program = "./test_isis_policy_routes"


for case in (
    "an accept gives the area what the policy sets",
    "a policy without a metric gives the area the metric of the redistribution",
    "a metric of 0 is a metric",
):
    TestIsisPolicyRoutes.okfail(case)
for end in ("a reject behind the change", "a policy that nothing defines"):
    TestIsisPolicyRoutes.okfail(f"{end} takes the route away")
    TestIsisPolicyRoutes.okfail(f"{end} leaves nothing for the next accept")
for case in (
    "a redistribution holds the policy it names, before something defines it",
    "a redistribution that names another policy holds that one alone",
    "the same name again is the same policy",
    "a redistribution that ends holds no policy",
    "one level asks for the routes when the other one ends to",
    "and has what it had, and what comes",
    "nobody asks for the routes any more",
    "the default route is asked for by itself",
    "who asks again has nothing of before",
    "nothing is left",
    "the default route is announced whatever instance it has",
    "and ends with it",
    "the one of always follows it",
    "an area that ends leaves the others what they ask for, and that alone",
    "the lists that an area names are held before they are there",
    "an area that names other lists keeps none of the first ones",
    "an area that names no list any more keeps none",
):
    TestIsisPolicyRoutes.okfail(case)
TestIsisPolicyRoutes.exit_cleanly()
