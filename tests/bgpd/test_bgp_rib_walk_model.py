# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


class TestBgpRibWalkModel(frrtest.TestMultiOut):
    program = "./test_bgp_rib_walk_model"


# The rules in the order the program prints them.
for rule in [
    "nothing is visited twice",
    "nothing there for the whole walk is missed",
    "the walk goes forward",
    "every lock and hold is given back, also after an early exit",
    "no step lands on a destination that is gone",
    "the entry a walker holds is in its root",
    "two walks at once each keep these rules",
    "after the walks and the release event no empty entry is left",
    "every walk ends",
]:
    TestBgpRibWalkModel.okfail("rib walk model, %s" % rule)
