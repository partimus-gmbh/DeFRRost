# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpUpdgrpPolicies(frrtest.TestMultiOut):
    program = "./test_bgp_updgrp_policies"


# whether the place separates update groups
PLACES = {
    "export-route-map": True,
    "unsuppress-route-map": True,
    "conditional-advertisement/advertise-route-map": True,
    "conditional-advertisement/condition-route-map": False,
    "default-originate/route-map": True,
    "export-prefix-list": True,
    "export-access-list": True,
    "export-as-path-list": True,
    "import-route-map": False,
    "allow-own-as-route-map": False,
    "import-prefix-list": False,
}

for place, separates in PLACES.items():
    group = "another" if separates else "the same"
    TestBgpUpdgrpPolicies.okfail(place + ": the same name is one group")
    TestBgpUpdgrpPolicies.okfail(place + ": another name is " + group + " group")
    TestBgpUpdgrpPolicies.okfail(place + ": both move to it and are one group")
    # the maps of a condition stand together
    if not place.startswith("conditional-advertisement"):
        TestBgpUpdgrpPolicies.okfail(
            place + ": one without a name is " + group + " group"
        )
    TestBgpUpdgrpPolicies.okfail(place + ": both without one are one group")
TestBgpUpdgrpPolicies.okfail("end: no group holds a map that is gone")
TestBgpUpdgrpPolicies.exit_cleanly()
