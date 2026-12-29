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
]

for place in PLACES:
    TestBgpPolicyStep.okfail("change: the map of " + place)
for case in (
    "change: a map that no place names",
    "change: the map that all others call is one act at each place",
    "change: three policies of a group are one walk",
    "filter: a list that no neighbor was told is a replay",
    "filter: another list sends none",
    "filter: the list on the way out sends none",
    "filter: its own list sends it once",
    "filter: its list and the import map are one question",
    "order: the walk of the groups finds the neighbor in the one of its new map",
):
    TestBgpPolicyStep.okfail(case)
for place in PLACES:
    if place not in ("advertise-route-map", "condition-route-map"):
        TestBgpPolicyStep.okfail("gone: the map of " + place + " and the place")
TestBgpPolicyStep.exit_cleanly()
