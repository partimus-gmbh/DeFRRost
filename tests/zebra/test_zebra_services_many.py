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
    "the addresses are in",
    "the filters are out",
    "a pass with nothing new, all serve",
    "a message for each address",
    "the text of each set",
    "each device has another name",
    "each becomes master again",
    "what followed from the names",
    "and is answered",
    "each SVI goes down",
    "the answers to that",
    "each SVI comes up",
    "each becomes master behind it",
    "the addresses are in once more",
    "the filters are out once more",
    "a pass behind it",
    "each becomes backup",
    "the answers to the backup",
    "each set leaves",
    "the answers to the end",
    "each set comes back",
    "each device goes",
):
    TestZebraServicesMany.okfail(name)
