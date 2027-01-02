# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestMgmtPolicy(frrtest.TestMultiOut):
    program = "./test_mgmt_policy"


for name in (
    "cli: /configure offers policy, and no route-map",
    "cli: the global mode",
    "cli: a policy is entered",
    "cli: a policy is shown",
    "cli: compare has the policy",
    "cli: the policy is committed",
    "cli: an entry goes before another one",
    "cli: compare has the new place",
    "cli: an entry goes after another one",
    "cli: an entry that is not there is no place",
    "cli: the policy is bound",
    "a policy that is bound is not deleted, the refusal has the place",
    "with its last binding the policy is deleted",
    "place: a policy is right at its place",
    "place: a commit that binds another policy checks it",
    "place: a commit that changes the policy checks its place",
    "object: a circle that nothing binds is refused",
    "object: a policy that asks itself is refused",
    "object: as many calls in one another as the engine follows are taken",
    "object: one more is refused with the policies on the way",
    "object: an AS path expression that compiles is taken",
    "object: one that does not is refused with its list",
    "object: one with a letter is refused",
    "object: an expression for communities that compiles is taken",
    "object: one that does not is refused",
    "object: one for large communities that does not is refused",
    "object: one for extended communities that does not is refused",
    "object: a list of AS numbers is named",
    "object: a list that is named is not removed, the refusal has the place",
    "object: a list of AS numbers without a member is refused",
    "alias: one for each community is taken",
    "alias: one without a value is refused",
    "alias: one for a large community without a value is refused",
    "alias: the name of a well-known community is refused",
    "alias: a name that reads as a community is refused",
    "alias: one name for a community and a large community is refused",
    "alias: two names for one community are refused",
    "alias: two names for one large community are refused",
    "alias: thousands of each are taken in time",
    "alias: a well-known community by its name and by its number is one",
):
    TestMgmtPolicy.okfail(name)
