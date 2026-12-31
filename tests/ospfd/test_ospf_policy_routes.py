# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestOspfPolicyRoutes(frrtest.TestMultiOut):
    program = "./test_ospf_policy_routes"


for case in (
    "an accept gives the route what the policy sets",
    "the same accept again changes nothing",
    "a reject behind the changes leaves the route alone",
    "a policy that nothing defines leaves the route alone",
    "a metric of 0 is a metric",
    "a policy without a change gives the route its own values",
    "without a policy the route has its own values",
    "a route that loses its policy is told as changed",
    "a route without a policy is told as unchanged",
    "the same tag of zebra is nothing new under a policy that sets one",
    "a new tag of zebra is new, also the one that the policy sets",
    "without the policy the route has the new tag",
):
    TestOspfPolicyRoutes.okfail(case)
for end in (
    "an accept",
    "a reject behind the changes",
    "a policy that nothing defines",
):
    TestOspfPolicyRoutes.okfail(f"default: {end} leaves the route alone")
    TestOspfPolicyRoutes.okfail(f"default: {end} leaves the default route alone")
for case in (
    "default: an instance with a number asks the policy",
    "default: and follows an accept",
    "default: one instance of a type that accepts is enough",
    "default: the question holds no route",
    "default: no instance accepts",
):
    TestOspfPolicyRoutes.okfail(case)
TestOspfPolicyRoutes.exit_cleanly()
