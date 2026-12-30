# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpPolicyStep(frrtest.TestMultiOut):
    program = "./test_bgp_policy_step"


PLACES = [
    "import-route-map",
    "allow-own-as",
    "export-route-map",
    "unsuppress-route-map",
    "advertise-route-map",
    "condition-route-map",
    "default-originate",
    "rib-route-map",
    "network",
    "aggregate",
    "suppress-route-map",
    "redistribute",
    "redistribute-instance",
    "vpn-network",
    "vpn-export",
    "vpn-import",
    "type-5",
]

for place in PLACES:
    TestBgpPolicyStep.okfail("change: the map of " + place)
for case in (
    "change: the map of a network that is not announced",
    "change: a map that no place names",
    "change: the map that all others call is one act at each place",
    "change: three policies of a group are one walk",
    "filter: a list that no neighbor was told is a replay",
    "filter: another list sends none",
    "filter: the list on the way out sends none",
    "filter: its own list sends it once",
    "filter: its list and the import map are one question",
    "filter: its own list sends it where the routes are stored",
    "filter: the import map goes through the stored routes",
    "order: the walk of the groups finds the neighbor in the one of its new map",
    "behind: a policy that changes inside the step is another one of the walk",
    "behind: no group is walked before the outer hold ends",
    "behind: the policies of two commits in one hold are one walk",
    "behind: the next commit finds nothing of them",
):
    TestBgpPolicyStep.okfail(case)
for place in PLACES:
    # the two maps of a condition go together
    if place == "condition-route-map":
        continue
    for how in ("gone", "moved"):
        TestBgpPolicyStep.okfail(how + ": the map of " + place + " with the place")
TestBgpPolicyStep.exit_cleanly()
