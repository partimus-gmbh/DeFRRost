# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestPimAutorpLists(frrtest.TestMultiOut):
    program = "./test_pim_autorp_lists"


for case in (
    "a learned RP serves its groups and no others",
    "a learned list is none of the configuration",
    "an RP that is announced again has its groups all the time",
    "an RP that is announced with other groups serves these",
    "an announcement with a group that is none leaves the RP the groups it has",
    "an RP whose first announcement has a group that is none is not learned",
    "another VRF that learns the address has groups of its own",
    "an RP that goes in one VRF serves the other as before",
    "an RP that is announced no more is gone",
    "a candidate whose list nothing defines is not announced",
    "a candidate is announced with its list, also with a long name",
    "a candidate without its list is announced no more",
):
    TestPimAutorpLists.okfail(case)
TestPimAutorpLists.exit_cleanly()
