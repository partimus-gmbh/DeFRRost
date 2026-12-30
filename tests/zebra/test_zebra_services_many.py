# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

import frrtest


class TestZebraServicesMany(frrtest.TestMultiOut):
    program = "./test_zebra_services_many"


for name in (
    "the sets serve and stand by",
    "a pass for a set's worth of results at most",
    "the last result is seen by a pass",
    "a pass has its turn while more results come",
    "one result, one pass",
    "a commit and vrrpd do not wait for results",
    "a start",
    "the answers to the start",
    "a pass with nothing new",
    "each becomes master",
    "each device is let go",
    "a pass with nothing new, all serve",
    "a message for each address",
    "the text of each set",
    "each SVI goes down",
    "the answers to that",
    "each run ends",
    "each SVI comes up",
    "the answers behind it",
    "each becomes master behind it",
    "each device is let go once more",
    "each becomes backup",
    "the answers to the backup",
    "each set leaves",
    "the answers to the end",
    "each run ends for good",
    "each set comes back",
    "each device goes",
):
    TestZebraServicesMany.okfail(name)

for groups in ("one on an interface", "ten on an interface"):
    for name in (
        "a commit with new groups",
        "the answers to it",
        "a pass with nothing new, all wait",
        "each group becomes master",
        "a pass with nothing new, all groups serve",
        "a commit that changes no group",
        "each group becomes backup",
        "a commit without groups",
        "the answers to the last commit",
        "each run of a group ends",
    ):
        TestZebraServicesMany.okfail("%s: %s" % (groups, name))
