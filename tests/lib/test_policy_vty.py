# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestPolicyVty(frrtest.TestMultiOut):
    program = "./test_policy_vty"


for what in (
    "a policy with every kind of entry",
    "the policy in JSON",
    "all policies by name",
    "a policy that is not there",
    "the places that name a policy",
    "a policy that no place names but by a copy",
    "a change that is still to be acted on names no policy",
    "the policies that nothing names",
    "the counters of the entries that a change moves",
    "an entry with another name begins anew",
    "the counters of one policy are cleared",
    "the counters of all policies are cleared",
    "a policy that was gone begins anew",
    "the entries of a prefix list",
    "the prefix list in JSON",
    "the summary and the detail of a prefix list",
    "all prefix lists that have the family or nothing",
    "a prefix list that is not there",
    "the entries that take a prefix, and the one that decides",
    "the entries below a prefix",
    "whether a prefix list takes a prefix",
    "the hits of the entries that stay",
    "the hits of the entries that cover a prefix are cleared",
    "the hits of a family are cleared",
    "the lists of MAC addresses and of communities",
    "the lists of large communities and the aliases",
    "the lists of extended communities",
    "the lists of AS numbers",
    "the command for MAC lists",
    "a list that is not there",
    "nothing is said of an empty configuration",
    "no memory is left",
):
    TestPolicyVty.okfail(what)
TestPolicyVty.exit_cleanly()
