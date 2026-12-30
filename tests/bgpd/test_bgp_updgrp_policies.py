# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpUpdgrpPolicies(frrtest.TestMultiOut):
    program = "./test_bgp_updgrp_policies"


# whether the place separates update groups
PLACES = {
    "export-policy": True,
    "unsuppress-policy": True,
    "conditional-advertisement/advertise-policy": True,
    "conditional-advertisement/condition-policy": False,
    "default-originate/policy": True,
    "export-prefix-list": True,
    "export-as-path-list": True,
    "import-policy": False,
    "allow-own-as-policy": False,
    "import-prefix-list": False,
}

for place, separates in PLACES.items():
    group = "another" if separates else "the same"
    TestBgpUpdgrpPolicies.okfail(place + ": the same name is one group")
    TestBgpUpdgrpPolicies.okfail(place + ": another name is " + group + " group")
    TestBgpUpdgrpPolicies.okfail(place + ": both move to it and are one group")
    # the policies of a condition stand together
    if not place.startswith("conditional-advertisement"):
        TestBgpUpdgrpPolicies.okfail(
            place + ": one without a name is " + group + " group"
        )
    TestBgpUpdgrpPolicies.okfail(place + ": both without one are one group")
for case in (
    "a chain that asks for no neighbor is one group",
    "the policy begins to ask while it runs: each is alone",
    "the policy asks for another neighbor: each stays alone",
    "the policy asks no more: one group again",
    "one neighbor names a chain that asks",
    "two neighbors with the same chain are not one group",
    "both name a chain that does not ask: one group",
    "the second policy of the chain asks",
    "the chain loses the policy that asks: one group",
    "a called policy asks",
    "the called policy asks no more: one group",
    "no neighbor names a policy: one group",
):
    TestBgpUpdgrpPolicies.okfail("receiver: " + case)
for case in (
    "alone for another reason: the policy is asked for nobody",
    "alone already, the policy begins to ask: with the neighbor",
    "alone already, the policy asks no more: for nobody",
    "alone for no reason any more: one group",
):
    TestBgpUpdgrpPolicies.okfail("receiver: " + case)
TestBgpUpdgrpPolicies.okfail("key: a copy is the same group")
for what in (
    "the kind of session",
    "one administrative domain",
    "the size of a message",
    "the site of origin",
    "the capability for link-local next hops, sent",
    "the capability for link-local next hops, received",
    "the receiver",
    "BGP-LS of IPv4",
    "BGP-LS of IPv6",
    "the paths sent of a prefix",
    "the interval of the updates",
    "a role",
    "an AS of its own",
    "a flag of the family",
    "a limit of the paths",
):
    TestBgpUpdgrpPolicies.okfail("key: " + what + " makes another group")
TestBgpUpdgrpPolicies.okfail("key: two encodings of one site of origin make two groups")
TestBgpUpdgrpPolicies.okfail("end: no group holds a policy that is gone")
TestBgpUpdgrpPolicies.exit_cleanly()
