# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpPolicyStep(frrtest.TestMultiOut):
    program = "./test_bgp_policy_step"


PLACES = [
    "import-policy",
    "allow-own-as",
    "export-policy",
    "unsuppress-policy",
    "advertise-policy",
    "condition-policy",
    "default-originate",
    "rib-policy",
    "network",
    "aggregate",
    "suppress-policy",
    "redistribute",
    "redistribute-instance",
    "vpn-network",
    "vpn-export",
    "vpn-import",
    "type-5",
]

for place in PLACES:
    TestBgpPolicyStep.okfail("change: the policy of " + place)
for case in (
    "change: the policy of a network that is not announced",
    "change: a policy that no place names",
    "change: the policy that all others call is one act at each place",
    "change: a policy takes an AS path list",
    "change: the AS path list of a policy",
    "change: three policies of a group are one walk",
    "filter: a list that no neighbor was told is a replay",
    "filter: another list sends none",
    "filter: the list on the way out sends none",
    "filter: its own list sends it once",
    "filter: its list and the import policy are one question",
    "filter: its own list sends it where the routes are stored",
    "filter: the import policy goes through the stored routes",
    "order: the walk of the groups finds the neighbor in the one of its new policy",
    "behind: a policy that changes inside the step is another one of the walk",
    "behind: no group is walked before the outer hold ends",
    "behind: the policies of two commits in one hold are one walk",
    "behind: the next commit finds nothing of them",
):
    TestBgpPolicyStep.okfail(case)
for place in PLACES:
    # the two policies of a condition go together
    if place == "condition-policy":
        continue
    for how in ("gone", "moved"):
        TestBgpPolicyStep.okfail(how + ": the policy of " + place + " with the place")
TestBgpPolicyStep.exit_cleanly()
