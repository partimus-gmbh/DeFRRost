# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpPolicyHolders(frrtest.TestMultiOut):
    program = "./test_bgp_policy_holders"


NEIGHBOR = [
    "import-policy",
    "export-policy",
    "allow-own-as-policy",
    "unsuppress-policy",
    "conditional-advertisement/advertise-policy",
    "conditional-advertisement/condition-policy",
    "default-originate/policy",
]

INSTANCE = [
    "rib-policy",
    "network[prefix='10.1.0.0/16']/policy",
    "aggregate[prefix='10.2.0.0/16']/policy",
    "aggregate[prefix='10.3.0.0/16']/suppress-policy",
    "redistribute[protocol='static']/policy",
    "vpn-leaking/import-policy",
    "vpn-leaking/export-policy",
]


def places():
    for leaf in NEIGHBOR:
        yield "neighbor " + leaf
        yield "group " + leaf
    for leaf in INSTANCE:
        yield "instance " + leaf


for place in places():
    TestBgpPolicyHolders.okfail("users: " + place)
    TestBgpPolicyHolders.okfail("end: " + place)

TestBgpPolicyHolders.okfail(
    "shared: a policy is held until the last place that names it ends"
)

for case in ["is not there gives nothing", "comes", "changes", "goes"]:
    TestBgpPolicyHolders.okfail(
        "debug: %s %s" % ("a list that" if "gives" in case else "the list", case)
    )

for case in ["another access-list", "its end", "the end of the instance"]:
    TestBgpPolicyHolders.okfail("distance: " + case)

TestBgpPolicyHolders.exit_cleanly()
