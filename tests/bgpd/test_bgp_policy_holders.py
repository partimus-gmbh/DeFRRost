# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpPolicyHolders(frrtest.TestMultiOut):
    program = "./test_bgp_policy_holders"


NEIGHBOR = [
    "import-route-map",
    "export-route-map",
    "allow-own-as-route-map",
    "unsuppress-route-map",
    "conditional-advertisement/advertise-route-map",
    "conditional-advertisement/condition-route-map",
    "default-originate/route-map",
]

INSTANCE = [
    "rib-route-map",
    "network[prefix='10.1.0.0/16']/route-map",
    "aggregate[prefix='10.2.0.0/16']/route-map",
    "aggregate[prefix='10.3.0.0/16']/suppress-route-map",
    "redistribute[protocol='static']/route-map",
    "vpn-leaking/import-route-map",
    "vpn-leaking/export-route-map",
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

TestBgpPolicyHolders.okfail("shared: a map has a user for each place that names it")

for case in ["is not there gives nothing", "comes", "changes", "goes"]:
    TestBgpPolicyHolders.okfail(
        "debug: %s %s" % ("a list that" if "gives" in case else "the list", case)
    )

for case in ["another access-list", "its end", "the end of the instance"]:
    TestBgpPolicyHolders.okfail("distance: " + case)

TestBgpPolicyHolders.exit_cleanly()
