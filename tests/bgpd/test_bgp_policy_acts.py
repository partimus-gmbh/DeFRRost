# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpPolicyActs(frrtest.TestMultiOut):
    program = "./test_bgp_policy_acts"


for what in (
    "every place has its row",
    "a place that is no reader has an act, and a reader has none",
    "no act is due before the step",
    "a place that applies something else gets its act",
    "a place that applies the same gets none",
    "two places of one neighbor ask for one replay",
    "nothing is due when the commit is over",
    "a policy goes with its last binding",
    "a neighbor is told its filter when that changed, and never without need",
    "the store serves every other cause",
    "a session ends only where nothing else brings the routes",
    "a family that takes no routes asks for none",
):
    TestBgpPolicyActs.okfail(what)
TestBgpPolicyActs.exit_cleanly()
